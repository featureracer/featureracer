import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { IntelligenceSignal, SignedHandoff } from "@featureracer/core";
import { draftCleanRoomSpec, generateSigningKeyPair, signHandoff } from "@featureracer/handoff";
import { DEFAULT_POLICY } from "@featureracer/policy";
import { buildProvenanceManifest, ProvenanceLedger } from "@featureracer/provenance";
import { FeatureRacerPipeline, safeGit, verifyWorkspace } from "@featureracer/runner";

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

const fixtureTargetRepo = new URL("../fixtures/target-repo", import.meta.url).pathname;

test("end-to-end clean-room pipeline engineers, tests, and verifies feature in isolated sandbox", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "featureracer-e2e-"));
  const repoCopy = join(workDir, "target-repo");
  const ledgerPath = join(workDir, "provenance.jsonl");

  try {
    cpSync(fixtureTargetRepo, repoCopy, { recursive: true });
    safeGit(repoCopy, ["init", "-b", "main"]);
    safeGit(repoCopy, ["config", "user.name", "Test User"]);
    safeGit(repoCopy, ["config", "user.email", "test@featureracer.local"]);
    safeGit(repoCopy, ["add", "."]);
    safeGit(repoCopy, ["commit", "-m", "chore: initial target repo"]);
    const baseHead = safeGit(repoCopy, ["rev-parse", "HEAD"]).trim();

    const keys = generateSigningKeyPair();
    const policy = structuredClone(DEFAULT_POLICY);
    policy.approvals.trustedKeyIds = [keys.keyId];

    const ledger = new ProvenanceLedger({ filePath: ledgerPath });
    const pipeline = new FeatureRacerPipeline({ policy, ledger });

    // Zone A: intake + spec synthesis
    const { runId, spec } = pipeline.intakeAndDraft(approvedSignal, {
      actor: "maintainer",
      signingKeyPem: keys.privateKeyPem,
    });

    // Approval + Ed25519 handoff
    const handoff = pipeline.approveAndSign({
      runId,
      spec,
      approval: {
        actor: "maintainer",
        actorType: "User",
        approvedAt: "2026-12-18T11:30:00.000Z",
        reason: "Clean-room API gateway improvement",
      },
      privateKeyPem: keys.privateKeyPem,
    });

    // Zone B: isolated engineering + independent test verification
    const execution = await pipeline.engineerAndVerify({
      runId,
      handoff,
      publicKeyPem: keys.publicKeyPem,
      targetRepoPath: repoCopy,
      provider: "synthetic",
    });

    assert.equal(execution.verificationReceipt.passed, true);
    assert.equal(execution.verificationReceipt.violations.length, 0);
    assert.equal(execution.verificationReceipt.checks.length, 1);
    assert.equal(execution.verificationReceipt.checks[0]?.passed, true);
    assert.ok(execution.patchText.includes("buildRateLimitHeaders"));

    // Confirm target repo remained completely untouched!
    assert.equal(safeGit(repoCopy, ["rev-parse", "HEAD"]).trim(), baseHead);
    assert.equal(existsSync(join(repoCopy, "src/rate-limit.js")), false);

    // Confirm provenance chain integrity
    const keyMap = new Map([[keys.keyId, keys.publicKeyPem]]);
    assert.deepEqual(ledger.verify(keyMap), { valid: true, errors: [] });
    const manifest = buildProvenanceManifest(ledger.all(), runId);
    assert.equal(manifest.entryCount, 8);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("pipeline blocks tainted intelligence and tampered handoffs before sandbox execution", async () => {
  const keys = generateSigningKeyPair();
  const ledger = new ProvenanceLedger();
  const pipeline = new FeatureRacerPipeline({ policy: DEFAULT_POLICY, ledger });

  assert.throws(() => pipeline.intakeAndDraft(taintedSignal), /CLEAN_ROOM_TAINT/);

  const { runId, spec } = pipeline.intakeAndDraft(approvedSignal);
  const handoff = pipeline.approveAndSign({
    runId,
    spec,
    approval: {
      actor: "maintainer",
      actorType: "User",
      approvedAt: "2026-12-18T11:30:00.000Z",
    },
    privateKeyPem: keys.privateKeyPem,
  });

  const tampered: SignedHandoff = structuredClone(handoff);
  tampered.spec.title = "Bypassed title";

  await assert.rejects(
    () =>
      pipeline.engineerAndVerify({
        runId,
        handoff: tampered,
        publicKeyPem: keys.publicKeyPem,
        targetRepoPath: fixtureTargetRepo,
      }),
    /Handoff verification failed/,
  );

  assert.deepEqual(ledger.verify(), { valid: true, errors: [] });
});

test("runAutomated processes multi-source signals end-to-end with private release provenance", async () => {
  const keys = generateSigningKeyPair();
  const policy = structuredClone(DEFAULT_POLICY);
  policy.approvals.trustedKeyIds = [keys.keyId];

  const ledger = new ProvenanceLedger();
  const pipeline = new FeatureRacerPipeline({ policy, ledger });
  const result = await pipeline.runAutomated({
    signals: [approvedSignal, retryGuidanceSignal],
    targetRepoPath: fixtureTargetRepo,
    signingKeys: keys,
    provider: "synthetic",
  });

  assert.equal(result.handoff.approval.actorType, "Automation");
  assert.equal(result.spec.provenanceRefs?.length, 2);
  assert.equal(result.execution.verificationReceipt.passed, true);

  const ingested = ledger.queryByRunId(result.runId).filter((e) => e.stage === "intel_ingested");
  assert.equal(ingested.length, 2);
  assert.equal(ingested[0]?.metadata?.trackedSourceId, "ref-gateway-alpha");
  assert.equal(ingested[0]?.metadata?.releaseTag, "v2.4.0");
  assert.equal(ingested[1]?.metadata?.trackedSourceId, "ref-gateway-beta");
  assert.equal(ingested[1]?.metadata?.releaseTag, "v1.9.2");
  const licenseChecks = ledger
    .queryByRunId(result.runId)
    .filter((e) => e.stage === "license_evaluated");
  assert.equal(licenseChecks.length, 2);
  assert.equal(licenseChecks[0]?.metadata?.effectiveMode, "clean_room_required");
  assert.deepEqual(ledger.verify(new Map([[keys.keyId, keys.publicKeyPem]])), {
    valid: true,
    errors: [],
  });
});

test("verifyWorkspace enforces e2eChecks, forbidPlaceholders, and requireTestsInPatch", async () => {
  const keys = generateSigningKeyPair();
  const basePolicy = structuredClone(DEFAULT_POLICY);
  basePolicy.approvals.trustedKeyIds = [keys.keyId];
  basePolicy.verification.requiredChecks = [["node", "-e", "process.exit(0)"]];
  basePolicy.verification.e2eChecks = [["node", "-e", "console.log('e2e-ok')"]];
  basePolicy.verification.forbidPlaceholders = true;
  basePolicy.verification.requireTestsInPatch = true;

  const workDir = mkdtempSync(join(tmpdir(), "fr-quality-gates-"));
  try {
    cpSync(fixtureTargetRepo, workDir, { recursive: true });
    safeGit(workDir, ["init", "-b", "main"]);
    safeGit(workDir, ["add", "-A"]);
    safeGit(workDir, [
      "-c",
      "user.name=Test",
      "-c",
      "user.email=test@example.com",
      "commit",
      "-m",
      "seed",
    ]);

    const spec = draftCleanRoomSpec(approvedSignal, basePolicy);
    const handoff = signHandoff({
      spec,
      approval: {
        actor: "featureracer-automation",
        actorType: "Automation",
        approvedAt: "2026-12-18T12:00:00.000Z",
      },
      policy: basePolicy,
      privateKeyPem: keys.privateKeyPem,
    });
    assert.ok(spec.testContract.some((line) => /End-to-end integration tests/i.test(line)));

    // 1. Placeholder stub rejected
    writeFileSync(
      join(workDir, "src/stub.rs"),
      "pub fn run() { todo!(); }\n#[test]\nfn t() {}\n",
      "utf8",
    );
    const stubOut = await verifyWorkspace({
      runId: "run-stub",
      handoff,
      workspacePath: workDir,
      policy: basePolicy,
    });
    assert.equal(stubOut.receipt.passed, false);
    assert.ok(stubOut.receipt.violations.some((v) => /Placeholder stub detected/.test(v)));

    // 2. Missing tests rejected
    writeFileSync(join(workDir, "src/stub.rs"), "pub fn run() -> u32 { 42 }\n", "utf8");
    const noTestOut = await verifyWorkspace({
      runId: "run-notest",
      handoff,
      workspacePath: workDir,
      policy: basePolicy,
    });
    assert.equal(noTestOut.receipt.passed, false);
    assert.ok(noTestOut.receipt.violations.some((v) => /unit or E2E test coverage/.test(v)));

    // 3. Real code + test passes requiredChecks AND e2eChecks
    writeFileSync(
      join(workDir, "src/stub.rs"),
      "pub fn run() -> u32 { 42 }\n#[test]\nfn run_returns_42() { assert_eq!(run(), 42); }\n",
      "utf8",
    );
    const passOut = await verifyWorkspace({
      runId: "run-pass",
      handoff,
      workspacePath: workDir,
      policy: basePolicy,
    });
    assert.equal(passOut.receipt.passed, true);
    assert.equal(passOut.receipt.checks.length, 2);
    assert.ok(passOut.receipt.checks.every((c) => c.passed));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
