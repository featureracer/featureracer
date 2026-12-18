import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import type { CleanRoomSpec, IntelligenceSignal } from "@featureracer/core";
import {
  DEFAULT_POLICY,
  evaluateAgentRun,
  evaluateApproval,
  evaluateIntelligenceIntake,
  evaluatePatch,
  evaluatePublish,
  evaluateSpecDraft,
  loadPolicyFromFile,
  parsePolicy,
} from "@featureracer/policy";

const approvedSignal = JSON.parse(
  readFileSync(
    new URL("../fixtures/intelligence/approved-rate-limit-header.json", import.meta.url),
    "utf8",
  ),
) as IntelligenceSignal;

const taintedSignal = JSON.parse(
  readFileSync(
    new URL("../fixtures/intelligence/tainted-source-code-leak.json", import.meta.url),
    "utf8",
  ),
) as IntelligenceSignal;

const scrapeSignal = JSON.parse(
  readFileSync(
    new URL("../fixtures/intelligence/unapproved-competitor-scrape.json", import.meta.url),
    "utf8",
  ),
) as IntelligenceSignal;

test("default policy loads with all live integrations disabled", () => {
  const loaded = loadPolicyFromFile(
    new URL("../config/featureracer.default.json", import.meta.url).pathname,
  );
  assert.equal(loaded.policy.features.liveCompetitorMonitoring, false);
  assert.equal(loaded.policy.features.sourceCodeResearch, false);
  assert.equal(loaded.policy.features.paidModelCalls, false);
  assert.equal(loaded.policy.features.productionRepoWrites, false);
  assert.equal(loaded.policy.features.externalCliAgents, false);
  assert.match(loaded.policyDigest, /^[0-9a-f]{64}$/);
});

test("parsePolicy rejects disabling human approval or wildcards or budget without paid calls", () => {
  const noApproval = structuredClone(DEFAULT_POLICY);
  noApproval.approvals.requireHumanApproval = false;
  assert.throws(() => parsePolicy(noApproval), /requireHumanApproval/);

  const wildcardApprover = structuredClone(DEFAULT_POLICY);
  wildcardApprover.approvals.allowedApprovers = ["*"];
  assert.throws(() => parsePolicy(wildcardApprover), /wildcards/);

  const unpaidBudget = structuredClone(DEFAULT_POLICY);
  unpaidBudget.agents.maxBudgetUsd = 5;
  assert.throws(() => parsePolicy(unpaidBudget), /maxBudgetUsd/);
});

test("intelligence intake enforces kill-switches and clean-room taint filters", () => {
  assert.equal(evaluateIntelligenceIntake(DEFAULT_POLICY, approvedSignal).allowed, true);

  const scrapeDecision = evaluateIntelligenceIntake(DEFAULT_POLICY, scrapeSignal);
  assert.equal(scrapeDecision.allowed, false);
  assert.equal(scrapeDecision.code, "LIVE_MONITORING_DISABLED");

  const taintDecision = evaluateIntelligenceIntake(DEFAULT_POLICY, taintedSignal);
  assert.equal(taintDecision.allowed, false);
  assert.equal(taintDecision.code, "CLEAN_ROOM_TAINT");

  const sourceResearchSignal: IntelligenceSignal = {
    ...approvedSignal,
    intelId: "intel-src-research",
    sourceKind: "competitor_source_code",
  };
  const srcDecision = evaluateIntelligenceIntake(DEFAULT_POLICY, sourceResearchSignal);
  assert.equal(srcDecision.allowed, false);
  assert.equal(srcDecision.code, "SOURCE_CODE_RESEARCH_DISABLED");
});

test("approval, agent run, patch, and publish policies fail closed", () => {
  const spec: CleanRoomSpec = {
    schemaVersion: "1.0.0",
    specId: "spec-rate-limit-headers",
    title: approvedSignal.title,
    summary: approvedSignal.problemStatement,
    behavioralRequirements: approvedSignal.desiredCapabilities,
    acceptanceCriteria: ["Formats RateLimit headers cleanly"],
    nonGoals: ["No runtime Redis store"],
    targetModule: "src/rate-limit.js",
    testContract: ["Unit test verifies header outputs"],
    provenanceRef: {
      intelId: approvedSignal.intelId,
      intelDigest: "a".repeat(64),
      sourceKind: approvedSignal.sourceKind,
      synthesizedAt: "2026-12-18T10:00:00.000Z",
      promptDigest: "b".repeat(64),
    },
  };

  assert.equal(evaluateSpecDraft(DEFAULT_POLICY, spec).allowed, true);
  assert.equal(evaluateApproval(DEFAULT_POLICY, "maintainer", "User", spec).allowed, true);
  assert.equal(evaluateApproval(DEFAULT_POLICY, "maintainer", "Bot", spec).allowed, false);
  assert.equal(evaluateApproval(DEFAULT_POLICY, "stranger", "User", spec).allowed, false);

  assert.equal(
    evaluateAgentRun(DEFAULT_POLICY, {
      provider: "synthetic",
      isPaid: false,
      requiresExternalCli: false,
      estimatedCostUsd: 0,
    }).allowed,
    true,
  );
  assert.equal(
    evaluateAgentRun(DEFAULT_POLICY, {
      provider: "openai-compatible",
      isPaid: true,
      requiresExternalCli: false,
      estimatedCostUsd: 0.05,
    }).allowed,
    false,
  );

  assert.equal(
    evaluatePatch(DEFAULT_POLICY, {
      files: [
        { path: ".github/workflows/pwn.yml", status: "added", bytes: 100, addedContent: "run: id" },
      ],
      diffBytes: 100,
    }).allowed,
    false,
  );

  assert.equal(
    evaluatePublish(DEFAULT_POLICY, {
      mode: "dry_run",
      repository: "featureracer/sandbox-demo",
      draft: true,
    }).allowed,
    true,
  );
  assert.equal(
    evaluatePublish(DEFAULT_POLICY, {
      mode: "live",
      repository: "featureracer/sandbox-demo",
      draft: true,
    }).allowed,
    false,
  );
});
