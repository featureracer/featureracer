import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { IntelligenceSignal, SignedHandoff } from "@featureracer/core";
import {
  draftCleanRoomSpec,
  draftCleanRoomSpecFromSignals,
  generateSigningKeyPair,
  sendCleanRoomMessage,
  signHandoff,
  verifyCleanRoomMessage,
  verifyHandoff,
  writeKeyPairFiles,
} from "@featureracer/handoff";
import { computePolicyDigest, DEFAULT_POLICY } from "@featureracer/policy";

const approvedSignal = JSON.parse(
  readFileSync(
    new URL("../fixtures/intelligence/approved-rate-limit-header.json", import.meta.url),
    "utf8",
  ),
) as IntelligenceSignal;

const retryGuidanceSignal = JSON.parse(
  readFileSync(
    new URL("../fixtures/intelligence/approved-retry-jitter-guidance.json", import.meta.url),
    "utf8",
  ),
) as IntelligenceSignal;

const taintedSignal = JSON.parse(
  readFileSync(
    new URL("../fixtures/intelligence/tainted-source-code-leak.json", import.meta.url),
    "utf8",
  ),
) as IntelligenceSignal;

test("draftCleanRoomSpecFromSignals merges multi-source signals without leaking tracked source labels", () => {
  const merged = draftCleanRoomSpecFromSignals(
    [approvedSignal, retryGuidanceSignal],
    DEFAULT_POLICY,
    { synthesizedAt: "2026-12-18T10:15:00.000Z" },
  );
  assert.equal(merged.provenanceRefs?.length, 2);
  assert.ok(merged.behavioralRequirements.length >= 4);
  const serialized = JSON.stringify(merged);
  assert.equal(serialized.includes("ref-gateway-alpha"), false);
  assert.equal(serialized.includes("ref-gateway-beta"), false);

  assert.throws(
    () => draftCleanRoomSpecFromSignals([approvedSignal, taintedSignal], DEFAULT_POLICY),
    /CLEAN_ROOM_TAINT/,
  );
});

test("draftCleanRoomSpec strips raw text to behavioral spec and opaque digest", () => {
  const spec = draftCleanRoomSpec(approvedSignal, DEFAULT_POLICY, {
    synthesizedAt: "2026-12-18T10:15:00.000Z",
  });
  assert.equal(spec.specId, "spec-rate-limit-headers");
  assert.equal(spec.targetModule, "src/rate-limit.js");
  assert.match(spec.provenanceRef.intelDigest, /^[0-9a-f]{64}$/);
});

test("signHandoff and verifyHandoff succeed on valid clean-room spec and fail on tampering", () => {
  const keys = generateSigningKeyPair();
  const otherKeys = generateSigningKeyPair();
  const spec = draftCleanRoomSpec(approvedSignal, DEFAULT_POLICY);
  const handoff = signHandoff({
    spec,
    approval: {
      actor: "maintainer",
      actorType: "User",
      approvedAt: "2026-12-18T10:20:00.000Z",
      reason: "Approved clean-room backlog item",
    },
    policy: DEFAULT_POLICY,
    privateKeyPem: keys.privateKeyPem,
    issuedAt: "2026-12-18T10:20:00.000Z",
    ttlSeconds: 600,
  });

  const ok = verifyHandoff({
    handoff,
    publicKeyPem: keys.publicKeyPem,
    expectedPolicyDigest: computePolicyDigest(DEFAULT_POLICY),
    trustedKeyIds: [keys.keyId],
    now: "2026-12-18T10:25:00.000Z",
  });
  assert.equal(ok.ok, true);

  // Tamper spec summary -> fails
  const tamperedSpec: SignedHandoff = structuredClone(handoff);
  tamperedSpec.spec.summary = "Tampered requirement outside approval";
  const failTamper = verifyHandoff({
    handoff: tamperedSpec,
    publicKeyPem: keys.publicKeyPem,
    now: "2026-12-18T10:25:00.000Z",
  });
  assert.equal(failTamper.ok, false);

  // Expired handoff -> fails
  const failExpired = verifyHandoff({
    handoff,
    publicKeyPem: keys.publicKeyPem,
    now: "2026-12-18T10:35:00.000Z",
  });
  assert.equal(failExpired.ok, false);

  // Wrong public key -> fails
  const failKey = verifyHandoff({
    handoff,
    publicKeyPem: otherKeys.publicKeyPem,
    now: "2026-12-18T10:25:00.000Z",
  });
  assert.equal(failKey.ok, false);

  // Untrusted keyId -> fails
  const failTrust = verifyHandoff({
    handoff,
    publicKeyPem: keys.publicKeyPem,
    trustedKeyIds: [otherKeys.keyId],
    now: "2026-12-18T10:25:00.000Z",
  });
  assert.equal(failTrust.ok, false);

  // Defense-in-depth clean-room check even on verify
  const taintedSpec = structuredClone(spec);
  taintedSpec.summary = "Copied from https://github.com/acme/repo/blob/main/x.ts";
  assert.throws(
    () =>
      signHandoff({
        spec: taintedSpec,
        approval: {
          actor: "maintainer",
          actorType: "User",
          approvedAt: "2026-12-18T10:20:00.000Z",
        },
        policy: DEFAULT_POLICY,
        privateKeyPem: keys.privateKeyPem,
      }),
    /CLEAN_ROOM_TAINT/,
  );
});

test("writeKeyPairFiles sets restrictive 0600 permissions on private key", () => {
  const dir = mkdtempSync(join(tmpdir(), "featureracer-keys-"));
  try {
    const written = writeKeyPairFiles(dir, "test-key");
    const mode = statSync(written.privateKeyPath).mode & 0o777;
    assert.equal(mode, 0o600);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CleanRoomChannel signs behavioral Q&A and blocks code, taint, or competitor mentions", () => {
  const analystKeys = generateSigningKeyPair();
  const orchestratorKeys = generateSigningKeyPair();

  const question = sendCleanRoomMessage({
    handoffId: "handoff-spec-tool-approval",
    direction: "zone_b_to_a_question",
    senderRole: "zone_b_orchestrator",
    body: "Should checkApproval return ask or deny when clearRequest has removed prior request overrides?",
    policy: DEFAULT_POLICY,
    privateKeyPem: orchestratorKeys.privateKeyPem,
  });
  assert.equal(
    verifyCleanRoomMessage({
      message: question,
      publicKeyPem: orchestratorKeys.publicKeyPem,
      expectedHandoffId: "handoff-spec-tool-approval",
      trustedKeyIds: [orchestratorKeys.keyId],
      trackedSources: DEFAULT_POLICY.intake.trackedSources,
    }).ok,
    true,
  );

  const answer = sendCleanRoomMessage({
    handoffId: "handoff-spec-tool-approval",
    direction: "zone_a_to_b_answer",
    senderRole: "zone_a_analyst",
    inReplyTo: question.messageId,
    body: "Returning ask after clearRequest ensures each new request starts with neutral default prompting.",
    policy: DEFAULT_POLICY,
    privateKeyPem: analystKeys.privateKeyPem,
  });
  assert.equal(
    verifyCleanRoomMessage({
      message: answer,
      publicKeyPem: analystKeys.publicKeyPem,
      expectedHandoffId: "handoff-spec-tool-approval",
    }).ok,
    true,
  );

  // Code block must be blocked across the two-bot wall
  assert.throws(
    () =>
      sendCleanRoomMessage({
        handoffId: "handoff-spec-tool-approval",
        direction: "zone_a_to_b_answer",
        senderRole: "zone_a_analyst",
        body: "Use ```js\nreturn 'ask';\n``` for fallback.",
        policy: DEFAULT_POLICY,
        privateKeyPem: analystKeys.privateKeyPem,
      }),
    /source code or taint/,
  );

  // Competitor mention must be blocked across the two-bot wall
  assert.throws(
    () =>
      sendCleanRoomMessage({
        handoffId: "handoff-spec-tool-approval",
        direction: "zone_a_to_b_answer",
        senderRole: "zone_a_analyst",
        body: "Behavior follows Reference API Gateway Alpha behavior.",
        policy: DEFAULT_POLICY,
        privateKeyPem: analystKeys.privateKeyPem,
      }),
    /competitor\/copy reference/,
  );

  // Tampered message body fails signature & digest check
  const tampered = structuredClone(answer);
  tampered.body = "Tampered guidance bypassing original behavior.";
  assert.equal(
    verifyCleanRoomMessage({
      message: tampered,
      publicKeyPem: analystKeys.publicKeyPem,
      expectedHandoffId: "handoff-spec-tool-approval",
    }).ok,
    false,
  );
});
