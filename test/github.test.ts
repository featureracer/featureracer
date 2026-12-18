import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import test from "node:test";
import type { FeatureRacerPolicy, IntelligenceSignal } from "@featureracer/core";
import {
  computeWebhookSignature,
  DeliveryDeduplicator,
  DryRunGitHubTransport,
  type IssueCommentEvent,
  parseBotCommand,
  RestGitHubTransport,
  runEngineerAndVerifyPhase,
  runIntakePhase,
  runPublishPhase,
  runSignPhase,
  verifyWebhookSignature,
} from "@featureracer/github";
import { GitHubBotHandler } from "@featureracer/github-bot/handler";
import { createBotServer, loadSignalsFromDirectory } from "@featureracer/github-bot/server";
import { generateSigningKeyPair } from "@featureracer/handoff";
import { DEFAULT_POLICY } from "@featureracer/policy";

const proposeFixture = JSON.parse(
  readFileSync(new URL("../fixtures/github/issue-comment-propose.json", import.meta.url), "utf8"),
) as IssueCommentEvent;

const approveFixture = JSON.parse(
  readFileSync(new URL("../fixtures/github/issue-comment-approve.json", import.meta.url), "utf8"),
) as IssueCommentEvent;

const unauthorizedFixture = JSON.parse(
  readFileSync(
    new URL("../fixtures/github/issue-comment-unauthorized.json", import.meta.url),
    "utf8",
  ),
) as IssueCommentEvent;

const approvedSignal = JSON.parse(
  readFileSync(
    new URL("../fixtures/intelligence/approved-rate-limit-header.json", import.meta.url),
    "utf8",
  ),
) as IntelligenceSignal;

test("parseBotCommand parses valid commands and ignores bots, edits, quotes, and code fences", () => {
  const proposed = parseBotCommand(proposeFixture);
  assert.deepEqual(proposed, {
    action: "propose",
    targetId: "intel-rate-limit-headers",
    actor: "maintainer",
    actorType: "User",
    repository: "featureracer/sandbox-demo",
    issueNumber: 42,
    commentId: 9001,
  });

  const approved = parseBotCommand(approveFixture);
  assert.equal(approved?.action, "approve");

  const botEvent = structuredClone(approveFixture);
  if (botEvent.comment?.user) {
    botEvent.comment.user.type = "Bot";
  }
  assert.equal(parseBotCommand(botEvent), null);

  const editedEvent = structuredClone(approveFixture);
  editedEvent.action = "edited";
  assert.equal(parseBotCommand(editedEvent), null);

  const quotedAndFenced = structuredClone(approveFixture);
  if (quotedAndFenced.comment) {
    quotedAndFenced.comment.body = [
      "> @featureracer approve intel-rate-limit-headers",
      "```",
      "@featureracer approve intel-rate-limit-headers",
      "```",
      "Looks interesting.",
    ].join("\n");
  }
  assert.equal(parseBotCommand(quotedAndFenced), null);
});

test("verifyWebhookSignature and DeliveryDeduplicator enforce HMAC and replay protection", () => {
  const secret = "super-secret-webhook-key";
  const body = JSON.stringify(approveFixture);
  const sig = computeWebhookSignature(body, secret);

  assert.equal(verifyWebhookSignature(body, sig, secret).valid, true);
  assert.equal(verifyWebhookSignature(`${body} `, sig, secret).valid, false);
  assert.equal(verifyWebhookSignature(body, "sha256=deadbeef", secret).valid, false);
  assert.equal(verifyWebhookSignature(body, sig, "").valid, false);

  const dedupe = new DeliveryDeduplicator(2);
  assert.equal(dedupe.checkAndRecord("deliv-1"), true);
  assert.equal(dedupe.checkAndRecord("deliv-1"), false);
  assert.equal(dedupe.checkAndRecord(undefined), false);
});

test("RestGitHubTransport blocks writes under DEFAULT_POLICY and works with fake fetch when enabled", async () => {
  const blocked = new RestGitHubTransport({ policy: DEFAULT_POLICY, token: "fake-token" });
  await assert.rejects(
    () =>
      blocked.createDraftPullRequest({
        repository: "featureracer/sandbox-demo",
        title: "feat: blocked",
        head: "featureracer/test",
        base: "main",
        body: "body",
        draft: true,
      }),
    /PRODUCTION_WRITES_DISABLED/,
  );

  const livePolicy: FeatureRacerPolicy = structuredClone(DEFAULT_POLICY);
  livePolicy.features.productionRepoWrites = true;
  let calledUrl = "";
  const allowed = new RestGitHubTransport({
    policy: livePolicy,
    token: "fake-token",
    fetchImpl: async (url) => {
      calledUrl = String(url);
      return new Response(
        JSON.stringify({
          number: 77,
          html_url: "https://github.com/featureracer/sandbox-demo/pull/77",
        }),
        { status: 201, headers: { "content-type": "application/json" } },
      );
    },
  });

  const pr = await allowed.createDraftPullRequest({
    repository: "featureracer/sandbox-demo",
    title: "feat: rate limit headers",
    head: "featureracer/run-1",
    base: "main",
    body: "Clean-room draft PR",
    draft: true,
  });
  assert.equal(pr.number, 77);
  assert.match(calledUrl, /\/repos\/featureracer\/sandbox-demo\/pulls$/);
});

test("split-phase GitHub Action runner enforces cross-job digest bindings", async () => {
  const keys = generateSigningKeyPair();
  const policy = structuredClone(DEFAULT_POLICY);
  policy.approvals.trustedKeyIds = [keys.keyId];

  const ctx = {
    repository: "featureracer/sandbox-demo",
    runId: "99999",
    actor: "maintainer",
    defaultBranch: "main",
  };

  const intakePacket = runIntakePhase({ ctx, policy, signal: approvedSignal });
  const signPacket = runSignPhase({
    ctx,
    policy,
    intakePacket,
    privateKeyPem: keys.privateKeyPem,
  });

  // Cross-actor tampering must fail binding verification
  await assert.rejects(
    () =>
      runEngineerAndVerifyPhase({
        ctx: { ...ctx, actor: "different-actor" },
        policy,
        handoffPacket: signPacket,
        publicKeyPem: keys.publicKeyPem,
        targetRepoPath: new URL("../fixtures/target-repo", import.meta.url).pathname,
      }),
    /binding/,
  );

  const verifiedPacket = await runEngineerAndVerifyPhase({
    ctx,
    policy,
    handoffPacket: signPacket,
    publicKeyPem: keys.publicKeyPem,
    targetRepoPath: new URL("../fixtures/target-repo", import.meta.url).pathname,
  });

  const transport = new DryRunGitHubTransport(policy);

  // Tampered handoff inside verification packet must fail re-verification at publish
  const decodedVerified = JSON.parse(Buffer.from(verifiedPacket, "base64").toString("utf8")) as {
    handoff: { spec: { title: string } };
  };
  decodedVerified.handoff.spec.title = "Tampered title at publish";
  const tamperedVerifiedPacket = Buffer.from(JSON.stringify(decodedVerified), "utf8").toString(
    "base64",
  );
  await assert.rejects(
    () =>
      runPublishPhase({
        ctx,
        policy,
        verificationPacket: tamperedVerifiedPacket,
        transport,
        publicKeyPem: keys.publicKeyPem,
      }),
    /Publish handoff re-verification failed/,
  );

  const pr = await runPublishPhase({
    ctx,
    policy,
    verificationPacket: verifiedPacket,
    transport,
    publicKeyPem: keys.publicKeyPem,
  });
  assert.equal(pr.dryRun, true);
  assert.equal(transport.pullRequests.length, 1);
  assert.match(transport.pullRequests[0]?.body ?? "", /Provenance & Clean-Room Attestation/);
});

test("HTTP bot server handles signed webhooks end-to-end in dry-run mode", async () => {
  const keys = generateSigningKeyPair();
  const policy = structuredClone(DEFAULT_POLICY);
  policy.approvals.trustedKeyIds = [keys.keyId];

  const signals = loadSignalsFromDirectory(
    new URL("../fixtures/intelligence", import.meta.url).pathname,
  );
  const transport = new DryRunGitHubTransport(policy);
  const handler = new GitHubBotHandler({
    policy,
    signals,
    targetRepoPath: new URL("../fixtures/target-repo", import.meta.url).pathname,
    signingKeys: keys,
    transport,
  });

  const webhookSecret = "featureracer-test-webhook-secret";
  const server = createBotServer({ handler, webhookSecret });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));

  try {
    const port = (server.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    const health = await fetch(`${baseUrl}/healthz`);
    assert.equal(health.status, 200);
    const healthJson = (await health.json()) as { transportMode: string };
    assert.equal(healthJson.transportMode, "dry_run");

    // Unsigned request rejected with 401
    const unsigned = await fetch(`${baseUrl}/webhooks/github`, {
      method: "POST",
      headers: { "x-github-event": "issue_comment", "x-github-delivery": "d-0" },
      body: JSON.stringify(proposeFixture),
    });
    assert.equal(unsigned.status, 401);

    // Valid propose
    const proposeBody = JSON.stringify(proposeFixture);
    const proposeRes = await fetch(`${baseUrl}/webhooks/github`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "issue_comment",
        "x-github-delivery": "d-1",
        "x-hub-signature-256": computeWebhookSignature(proposeBody, webhookSecret),
      },
      body: proposeBody,
    });
    assert.equal(proposeRes.status, 200);
    const proposeJson = (await proposeRes.json()) as { status: string };
    assert.equal(proposeJson.status, "proposed");

    // Replay delivery ignored
    const replayRes = await fetch(`${baseUrl}/webhooks/github`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "issue_comment",
        "x-github-delivery": "d-1",
        "x-hub-signature-256": computeWebhookSignature(proposeBody, webhookSecret),
      },
      body: proposeBody,
    });
    assert.equal(replayRes.status, 200);
    const replayJson = (await replayRes.json()) as { deduplicated?: boolean };
    assert.equal(replayJson.deduplicated, true);

    // Unauthorized approver rejected with 403
    const unauthBody = JSON.stringify(unauthorizedFixture);
    const unauthRes = await fetch(`${baseUrl}/webhooks/github`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "issue_comment",
        "x-github-delivery": "d-2",
        "x-hub-signature-256": computeWebhookSignature(unauthBody, webhookSecret),
      },
      body: unauthBody,
    });
    assert.equal(unauthRes.status, 403);

    // Authorized approver creates verified dry-run Draft PR
    const approveBody = JSON.stringify(approveFixture);
    const approveRes = await fetch(`${baseUrl}/webhooks/github`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "issue_comment",
        "x-github-delivery": "d-3",
        "x-hub-signature-256": computeWebhookSignature(approveBody, webhookSecret),
      },
      body: approveBody,
    });
    assert.equal(approveRes.status, 200);
    const approveJson = (await approveRes.json()) as { status: string; prUrl?: string };
    assert.equal(approveJson.status, "approved_and_drafted");
    assert.ok(approveJson.prUrl);
    assert.equal(transport.pullRequests.length, 1);
    assert.equal(handler.pipeline.ledger.verify().valid, true);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  }
});
