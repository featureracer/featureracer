import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { CleanRoomSpec, FeatureRacerPolicy, IntelligenceSignal } from "@featureracer/core";
import {
  DEFAULT_POLICY,
  evaluateAgentRun,
  evaluateApproval,
  evaluateIntelligenceIntake,
  evaluatePatch,
  evaluatePrAutomation,
  evaluatePublish,
  evaluateSpecDraft,
  loadPolicyFromFile,
  parsePolicy,
  resolveSourceLicenseRule,
  resolveTargetStack,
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

const approvalRequiredPolicy: FeatureRacerPolicy = (() => {
  const copy = structuredClone(DEFAULT_POLICY);
  copy.approvals.mode = "approval_required";
  copy.approvals.requireHumanApproval = true;
  return copy;
})();

test("default policy loads in automated mode with tracked sources and all live flags disabled", () => {
  const loaded = loadPolicyFromFile(
    new URL("../config/featureracer.default.json", import.meta.url).pathname,
  );
  assert.equal(loaded.policy.features.liveCompetitorMonitoring, false);
  assert.equal(loaded.policy.features.sourceCodeResearch, false);
  assert.equal(loaded.policy.features.paidModelCalls, false);
  assert.equal(loaded.policy.features.productionRepoWrites, false);
  assert.equal(loaded.policy.features.externalCliAgents, false);
  assert.equal(loaded.policy.approvals.mode, "automated");
  assert.equal(loaded.policy.intake.trackedSources?.length, 2);
  assert.match(loaded.policyDigest, /^[0-9a-f]{64}$/);
});

test("parsePolicy enforces approval_required, wildcard, budget, and trackedSources invariants", () => {
  const brokenApprovalMode = structuredClone(approvalRequiredPolicy);
  brokenApprovalMode.approvals.requireHumanApproval = false;
  assert.throws(() => parsePolicy(brokenApprovalMode), /requireHumanApproval/);

  const wildcardApprover = structuredClone(DEFAULT_POLICY);
  wildcardApprover.approvals.allowedApprovers = ["*"];
  assert.throws(() => parsePolicy(wildcardApprover), /wildcards/);

  const unpaidBudget = structuredClone(DEFAULT_POLICY);
  unpaidBudget.agents.maxBudgetUsd = 5;
  assert.throws(() => parsePolicy(unpaidBudget), /maxBudgetUsd/);

  const dupSources = structuredClone(DEFAULT_POLICY);
  const first = dupSources.intake.trackedSources?.[0];
  assert.ok(first);
  dupSources.intake.trackedSources = [first, structuredClone(first)];
  assert.throws(() => parsePolicy(dupSources), /Duplicate trackedSource/);

  const badLicenseRef = structuredClone(DEFAULT_POLICY);
  if (badLicenseRef.intake.trackedSources?.[0]) {
    badLicenseRef.intake.trackedSources[0].ingestionMode = "licensed_oss_reference";
  }
  assert.throws(() => parsePolicy(badLicenseRef), /licensed_oss_reference/);
});

test("intelligence intake enforces kill-switches, trackedSources, and clean-room taint filters", () => {
  assert.equal(evaluateIntelligenceIntake(DEFAULT_POLICY, approvedSignal).allowed, true);

  const unknownSource: IntelligenceSignal = {
    ...approvedSignal,
    trackedSourceId: "unregistered-source",
  };
  assert.equal(
    evaluateIntelligenceIntake(DEFAULT_POLICY, unknownSource).code,
    "TRACKED_SOURCE_UNKNOWN",
  );

  const disabledPolicy = structuredClone(DEFAULT_POLICY);
  if (disabledPolicy.intake.trackedSources?.[0]) {
    disabledPolicy.intake.trackedSources[0].enabled = false;
  }
  assert.equal(
    evaluateIntelligenceIntake(disabledPolicy, approvedSignal).code,
    "TRACKED_SOURCE_DISABLED",
  );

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

test("approval modes, downstream mention scans, agent run, patch, and publish fail closed", () => {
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

  // Downstream competitor mention denied in spec & patch
  const leakedSpec = structuredClone(spec);
  leakedSpec.summary = "Copied from Reference API Gateway Alpha";
  assert.equal(evaluateSpecDraft(DEFAULT_POLICY, leakedSpec).code, "DOWNSTREAM_COMPETITOR_MENTION");

  assert.equal(
    evaluatePatch(DEFAULT_POLICY, {
      files: [
        {
          path: "src/rate-limit.js",
          status: "added",
          bytes: 80,
          addedContent: "// Inspired by Reference API Gateway Alpha\nexport const x = 1;\n",
        },
      ],
      diffBytes: 80,
    }).code,
    "PATCH_POLICY_VIOLATION",
  );

  // Automated mode allows Automation principal & User approver, never Bot
  assert.equal(
    evaluateApproval(DEFAULT_POLICY, "featureracer-automation", "Automation", spec).allowed,
    true,
  );
  assert.equal(evaluateApproval(DEFAULT_POLICY, "maintainer", "User", spec).allowed, true);
  assert.equal(evaluateApproval(DEFAULT_POLICY, "maintainer", "Bot", spec).allowed, false);

  // Approval-required mode blocks Automation principal and unauthorized users
  assert.equal(
    evaluateApproval(approvalRequiredPolicy, "featureracer-automation", "Automation", spec).allowed,
    false,
  );
  assert.equal(evaluateApproval(approvalRequiredPolicy, "stranger", "User", spec).allowed, false);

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

test("license governance resolves always_clean_room vs license_aware and enforces attribution notices", () => {
  const mitSource = {
    sourceId: "mit-ref",
    label: "Permissive Tool",
    repoOrProductUrl: "https://example.com/mit-tool",
    licenseClass: "permissive_oss" as const,
    spdxLicense: "MIT",
    ingestionMode: "licensed_oss_reference" as const,
    enabled: true,
  };
  const bsdZeroSource = {
    ...mitSource,
    sourceId: "zerobsd-ref",
    spdxLicense: "0BSD",
  };
  const gplSource = {
    ...mitSource,
    sourceId: "gpl-ref",
    licenseClass: "copyleft_oss" as const,
    spdxLicense: "GPL-3.0-only",
    ingestionMode: "public_behavioral_only" as const,
  };
  const polyformSource = {
    ...mitSource,
    sourceId: "polyform-ref",
    licenseClass: "proprietary_or_other" as const,
    spdxLicense: "PolyForm-Noncommercial-1.0.0",
    ingestionMode: "public_behavioral_only" as const,
  };

  // always_clean_room overrides even permissive MIT
  const forcedPolicy = structuredClone(DEFAULT_POLICY);
  forcedPolicy.features.sourceCodeResearch = true;
  const forcedRule = resolveSourceLicenseRule(forcedPolicy, mitSource);
  assert.equal(forcedRule.effectiveMode, "clean_room_required");
  assert.equal(forcedRule.codeReuseAllowed, false);

  // license_aware allows MIT with mandatory attribution notice
  const awarePolicy = structuredClone(DEFAULT_POLICY);
  awarePolicy.intake.licensePolicyMode = "license_aware";
  awarePolicy.features.sourceCodeResearch = true;
  const mitRule = resolveSourceLicenseRule(awarePolicy, mitSource);
  assert.equal(mitRule.effectiveMode, "permissive_oss_reuse");
  assert.equal(mitRule.codeReuseAllowed, true);
  assert.equal(mitRule.attributionNoticeRequired, true);

  // 0BSD exempt from notice
  const zeroRule = resolveSourceLicenseRule(awarePolicy, bsdZeroSource);
  assert.equal(zeroRule.effectiveMode, "permissive_oss_reuse");
  assert.equal(zeroRule.attributionNoticeRequired, false);

  // GPL & PolyForm strictly forced clean-room
  assert.equal(
    resolveSourceLicenseRule(awarePolicy, gplSource).effectiveMode,
    "clean_room_required",
  );
  assert.equal(
    resolveSourceLicenseRule(awarePolicy, polyformSource).effectiveMode,
    "clean_room_required",
  );

  // Mixed/compound SPDX licenses (e.g. Apache-2.0 root + proprietary enterprise subpackage)
  // ALWAYS force clean-room even if mistakenly labeled permissive_oss with licensed_oss_reference.
  const mixedLicenseSource = {
    ...mitSource,
    sourceId: "mixed-enterprise-ref",
    spdxLicense: "Apache-2.0 AND LicenseRef-Enterprise",
  };
  const mixedRule = resolveSourceLicenseRule(awarePolicy, mixedLicenseSource);
  assert.equal(mixedRule.effectiveMode, "clean_room_required");
  assert.equal(mixedRule.codeReuseAllowed, false);

  // evaluatePatch requires THIRD_PARTY_NOTICES.md / NOTICE containing SPDX ID for permissive reuse
  const missingNotice = evaluatePatch(awarePolicy, {
    files: [
      { path: "src/helper.js", status: "added", bytes: 40, addedContent: "export const a = 1;\n" },
    ],
    diffBytes: 40,
    licenseContext: {
      effectiveMode: "permissive_oss_reuse",
      attributionNoticeRequired: true,
      spdxLicense: "MIT",
    },
  });
  assert.equal(missingNotice.allowed, false);
  assert.equal(missingNotice.code, "MISSING_LICENSE_ATTRIBUTION");

  const withNotice = evaluatePatch(awarePolicy, {
    files: [
      { path: "src/helper.js", status: "added", bytes: 40, addedContent: "export const a = 1;\n" },
      {
        path: "THIRD_PARTY_NOTICES.md",
        status: "added",
        bytes: 60,
        addedContent: "Includes MIT-licensed reference component (SPDX: MIT).\n",
      },
    ],
    diffBytes: 100,
    licenseContext: {
      effectiveMode: "permissive_oss_reuse",
      attributionNoticeRequired: true,
      spdxLicense: "MIT",
    },
  });
  assert.equal(withNotice.allowed, true);
});

test("prAutomation policy invariants and evaluatePrAutomation enforce fail-closed gates", () => {
  const disallowed = structuredClone(DEFAULT_POLICY);
  disallowed.approvals.mode = "approval_required";
  disallowed.approvals.requireHumanApproval = true;
  disallowed.github.prAutomation = {
    autoReview: true,
    autoFix: false,
    autoApprove: true,
    autoMerge: true,
    mergeMethod: "squash",
    maxFixAttempts: 2,
  };
  assert.throws(() => parsePolicy(disallowed), /autoApprove and autoMerge cannot be enabled/);

  const enabled = structuredClone(DEFAULT_POLICY);
  enabled.features.productionRepoWrites = true;
  enabled.github.prAutomation = {
    autoReview: true,
    autoFix: true,
    autoApprove: true,
    autoMerge: true,
    mergeMethod: "squash",
    maxFixAttempts: 2,
  };
  const { policy } = parsePolicy(enabled);
  assert.equal(
    evaluatePrAutomation(DEFAULT_POLICY, {
      mode: "live",
      repository: "featureracer/sandbox-demo",
      action: "review",
    }).code,
    "PRODUCTION_WRITES_DISABLED",
  );
  assert.equal(
    evaluatePrAutomation(DEFAULT_POLICY, {
      mode: "dry_run",
      repository: "featureracer/sandbox-demo",
      action: "fix",
    }).code,
    "PR_AUTO_FIX_DISABLED",
  );
  assert.equal(
    evaluatePrAutomation(policy, {
      mode: "live",
      repository: "featureracer/sandbox-demo",
      action: "approve",
      verificationPassed: false,
    }).code,
    "VERIFICATION_REQUIRED",
  );
  assert.equal(
    evaluatePrAutomation(policy, {
      mode: "live",
      repository: "featureracer/sandbox-demo",
      action: "merge",
      verificationPassed: true,
    }).allowed,
    true,
  );
});

test("targetProject policy validates invariants and resolves efficiency-first target stacks", () => {
  assert.equal(DEFAULT_POLICY.targetProject?.stackResolutionMode, "infer_if_empty");
  assert.equal(DEFAULT_POLICY.targetProject?.languagePreference[0], "rust");
  assert.equal(DEFAULT_POLICY.targetProject?.containerized, true);
  assert.equal(DEFAULT_POLICY.targetProject?.autoBootstrapEmptyRepo, true);

  const explicitNoLang = structuredClone(DEFAULT_POLICY);
  explicitNoLang.targetProject = {
    stackResolutionMode: "explicit",
    languagePreference: ["rust", "go"],
    containerized: true,
    autoBootstrapEmptyRepo: true,
  };
  assert.throws(() => parsePolicy(explicitNoLang), /primaryLanguage is required/);

  const dupPref = structuredClone(DEFAULT_POLICY);
  dupPref.targetProject = {
    stackResolutionMode: "infer_if_empty",
    languagePreference: ["rust", "rust"],
    containerized: true,
    autoBootstrapEmptyRepo: true,
  };
  assert.throws(() => parsePolicy(dupPref), /duplicate values/);

  const badModuleDir = structuredClone(DEFAULT_POLICY);
  badModuleDir.targetProject = {
    stackResolutionMode: "infer_if_empty",
    languagePreference: ["rust"],
    containerized: false,
    moduleDir: ".github/workflows",
    autoBootstrapEmptyRepo: false,
  };
  assert.throws(() => parsePolicy(badModuleDir), /safe workspace-relative/);

  const taintedReq = structuredClone(DEFAULT_POLICY);
  taintedReq.targetProject = {
    stackResolutionMode: "infer_if_empty",
    languagePreference: ["rust"],
    containerized: true,
    basicRequirements: ["Copy workflow design from Reference API Gateway Alpha"],
    autoBootstrapEmptyRepo: true,
  };
  assert.throws(() => parsePolicy(taintedReq), /tracked source mentions|clean-room taint/);

  const emptyDir = mkdtempSync(join(tmpdir(), "fr-stack-empty-"));
  const existingGoDir = mkdtempSync(join(tmpdir(), "fr-stack-go-"));
  try {
    writeFileSync(join(existingGoDir, "go.mod"), "module example.com/app\n\ngo 1.24\n");
    mkdirSync(join(existingGoDir, "internal"), { recursive: true });

    // Empty repo + desktop/TUI upstream cues -> efficiency inference chooses Rust and infers desktop + tui + library
    const inferredRust = resolveTargetStack({
      policy: DEFAULT_POLICY,
      targetRepoPath: emptyDir,
      upstreamHints: ["Desktop agent server and terminal console dashboard"],
    });
    assert.equal(inferredRust.language, "rust");
    assert.equal(inferredRust.resolutionSource, "upstream_efficiency_inference");
    assert.equal(inferredRust.repoHasManifest, false);
    assert.ok(inferredRust.formFactors.includes("server"));
    assert.ok(inferredRust.formFactors.includes("tui"));
    assert.ok(inferredRust.formFactors.includes("desktop"));

    // Empty repo + pure browser SPA cues -> chooses TypeScript from languagePreference
    const inferredBrowser = resolveTargetStack({
      policy: DEFAULT_POLICY,
      targetRepoPath: emptyDir,
      upstreamHints: ["React SPA browser extension component styles"],
    });
    assert.equal(inferredBrowser.language, "typescript");
    assert.equal(inferredBrowser.resolutionSource, "upstream_efficiency_inference");

    // Basic requirements specifying Python on empty repo overrides inference
    const reqPolicy = structuredClone(DEFAULT_POLICY);
    reqPolicy.targetProject = {
      stackResolutionMode: "infer_if_empty",
      languagePreference: ["rust", "go", "python"],
      containerized: true,
      basicRequirements: ["Build CLI tool in Python with HTTP webhook support"],
      autoBootstrapEmptyRepo: true,
    };
    const fromReqs = resolveTargetStack({ policy: reqPolicy, targetRepoPath: emptyDir });
    assert.equal(fromReqs.language, "python");
    assert.equal(fromReqs.resolutionSource, "basic_requirements");
    assert.ok(fromReqs.formFactors.includes("cli"));
    assert.ok(fromReqs.formFactors.includes("server"));

    // Existing go.mod repo resolves Go even with default infer_if_empty policy
    const existingGo = resolveTargetStack({
      policy: DEFAULT_POLICY,
      targetRepoPath: existingGoDir,
    });
    assert.equal(existingGo.language, "go");
    assert.equal(existingGo.resolutionSource, "existing_repo");
    assert.equal(existingGo.repoHasManifest, true);
    assert.equal(existingGo.moduleDir, "internal");

    // Explicit policy overrides existing repo detection
    const explicitPolicy = structuredClone(DEFAULT_POLICY);
    explicitPolicy.targetProject = {
      stackResolutionMode: "explicit",
      primaryLanguage: "python",
      languagePreference: ["rust", "python"],
      containerized: false,
      autoBootstrapEmptyRepo: true,
    };
    const forced = resolveTargetStack({ policy: explicitPolicy, targetRepoPath: existingGoDir });
    assert.equal(forced.language, "python");
    assert.equal(forced.resolutionSource, "explicit_policy");

    // Mobile cue infers "mobile" form factor and defaults mobileFramework to react_native
    const mobileStack = resolveTargetStack({
      policy: DEFAULT_POLICY,
      targetRepoPath: emptyDir,
      upstreamHints: ["Companion mobile app for iOS and Android notifications"],
    });
    assert.ok(mobileStack.formFactors.includes("mobile"));
    assert.equal(mobileStack.mobileFramework, "react_native");

    // Explicit mobileFramework override and verification quality flags validate cleanly
    const qualityPolicy = structuredClone(DEFAULT_POLICY);
    qualityPolicy.targetProject = {
      stackResolutionMode: "explicit",
      primaryLanguage: "rust",
      languagePreference: ["rust"],
      formFactors: ["library", "server", "mobile"],
      mobileFramework: "native_swift_kotlin",
      containerized: true,
      autoBootstrapEmptyRepo: false,
    };
    qualityPolicy.verification.e2eChecks = [["node", "--test", "apps/mobile/test"]];
    qualityPolicy.verification.requireTestsInPatch = true;
    qualityPolicy.verification.forbidPlaceholders = true;
    const parsedQuality = parsePolicy(qualityPolicy);
    assert.equal(parsedQuality.policy.targetProject?.mobileFramework, "native_swift_kotlin");
    assert.equal(parsedQuality.policy.verification.forbidPlaceholders, true);
    assert.equal(parsedQuality.policy.verification.requireTestsInPatch, true);
  } finally {
    rmSync(emptyDir, { recursive: true, force: true });
    rmSync(existingGoDir, { recursive: true, force: true });
  }
});
