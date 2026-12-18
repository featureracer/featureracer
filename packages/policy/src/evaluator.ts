import {
  type CleanRoomSpec,
  canonicalJson,
  type FeatureFlags,
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  isProtectedPath,
  type PolicyDecision,
  type ProviderName,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  validateAgainstSchema,
} from "@featureracer/core";
import type { EffectiveImplementationMode } from "./license-governance.ts";
import { computePolicyDigest } from "./loader.ts";

function allow(code: string, policyDigest: string, reasons: string[] = []): PolicyDecision {
  return { allowed: true, code, reasons, policyDigest };
}

function deny(code: string, policyDigest: string, reasons: string[]): PolicyDecision {
  return { allowed: false, code, reasons, policyDigest };
}

export function checkFeatureGate(
  policy: FeatureRacerPolicy,
  flag: keyof FeatureFlags,
): PolicyDecision {
  const policyDigest = computePolicyDigest(policy);
  if (policy.features[flag]) {
    return allow("FEATURE_ENABLED", policyDigest);
  }
  return deny("FEATURE_DISABLED", policyDigest, [`Feature flag "${flag}" is disabled by policy.`]);
}

export function evaluateIntelligenceIntake(
  policy: FeatureRacerPolicy,
  signal: unknown,
): PolicyDecision {
  const policyDigest = computePolicyDigest(policy);
  const schema = validateAgainstSchema("intelligence-signal", signal);
  if (!schema.valid) {
    return deny("INVALID_SIGNAL_SCHEMA", policyDigest, schema.errors);
  }

  const sig = signal as IntelligenceSignal;
  const bytes = Buffer.byteLength(canonicalJson(sig), "utf8");
  if (bytes > policy.intake.maxSignalBytes) {
    return deny("SIGNAL_TOO_LARGE", policyDigest, [
      `Signal size ${bytes} bytes exceeds limit ${policy.intake.maxSignalBytes}.`,
    ]);
  }

  if (sig.sourceKind === "live_web_scrape" && !policy.features.liveCompetitorMonitoring) {
    return deny("LIVE_MONITORING_DISABLED", policyDigest, [
      "liveCompetitorMonitoring is disabled by policy.",
    ]);
  }

  if (sig.sourceKind === "competitor_source_code" && !policy.features.sourceCodeResearch) {
    return deny("SOURCE_CODE_RESEARCH_DISABLED", policyDigest, [
      "sourceCodeResearch is disabled by policy.",
    ]);
  }

  if (!policy.intake.allowedSourceKinds.includes(sig.sourceKind)) {
    return deny("SOURCE_KIND_NOT_ALLOWED", policyDigest, [
      `sourceKind "${sig.sourceKind}" is not permitted by policy.intake.allowedSourceKinds.`,
    ]);
  }

  if (sig.trackedSourceId) {
    const source = policy.intake.trackedSources?.find((s) => s.sourceId === sig.trackedSourceId);
    if (!source) {
      return deny("TRACKED_SOURCE_UNKNOWN", policyDigest, [
        `trackedSourceId "${sig.trackedSourceId}" is not registered in policy.intake.trackedSources.`,
      ]);
    }
    if (!source.enabled) {
      return deny("TRACKED_SOURCE_DISABLED", policyDigest, [
        `Tracked source "${sig.trackedSourceId}" is disabled by policy.`,
      ]);
    }
    if (
      source.ingestionMode === "public_behavioral_only" &&
      sig.sourceKind === "competitor_source_code"
    ) {
      return deny("TRACKED_SOURCE_CLEAN_ROOM_ONLY", policyDigest, [
        `Tracked source "${sig.trackedSourceId}" permits public_behavioral_only ingestion.`,
      ]);
    }
  }

  const secrets = scanSecrets(sig);
  if (secrets.length > 0) {
    return deny(
      "SECRET_DETECTED",
      policyDigest,
      secrets.map((f) => `Secret (${f.rule}) detected at ${f.path}: ${f.preview}`),
    );
  }

  const taint = scanCleanRoomTaint(sig);
  if (taint.length > 0) {
    return deny(
      "CLEAN_ROOM_TAINT",
      policyDigest,
      taint.map((f) => `Clean-room taint (${f.rule}) at ${f.path}: ${f.preview}`),
    );
  }

  return allow("INTAKE_ALLOWED", policyDigest);
}

export function evaluateSpecDraft(policy: FeatureRacerPolicy, spec: unknown): PolicyDecision {
  const policyDigest = computePolicyDigest(policy);
  const schema = validateAgainstSchema("clean-room-spec", spec);
  if (!schema.valid) {
    return deny("INVALID_SPEC_SCHEMA", policyDigest, schema.errors);
  }

  const typed = spec as CleanRoomSpec;
  if (isProtectedPath(typed.targetModule)) {
    return deny("PROTECTED_TARGET_MODULE", policyDigest, [
      `Target module path "${typed.targetModule}" is protected or invalid.`,
    ]);
  }

  for (const prefix of policy.verification.forbiddenPathPrefixes) {
    if (typed.targetModule.startsWith(prefix)) {
      return deny("FORBIDDEN_TARGET_PREFIX", policyDigest, [
        `Target module "${typed.targetModule}" matches forbidden prefix "${prefix}".`,
      ]);
    }
  }

  const secrets = scanSecrets(typed);
  if (secrets.length > 0) {
    return deny(
      "SECRET_DETECTED",
      policyDigest,
      secrets.map((f) => `Secret (${f.rule}) detected at ${f.path}: ${f.preview}`),
    );
  }

  const taint = scanCleanRoomTaint(typed);
  if (taint.length > 0) {
    return deny(
      "CLEAN_ROOM_TAINT",
      policyDigest,
      taint.map((f) => `Clean-room taint (${f.rule}) at ${f.path}: ${f.preview}`),
    );
  }

  const mentions = scanDownstreamMentions(typed, policy.intake.trackedSources);
  if (mentions.length > 0) {
    return deny(
      "DOWNSTREAM_COMPETITOR_MENTION",
      policyDigest,
      mentions.map(
        (f) => `Disallowed competitor or copy reference (${f.rule}) at ${f.path}: ${f.preview}`,
      ),
    );
  }

  return allow("SPEC_ALLOWED", policyDigest);
}

export function evaluateApproval(
  policy: FeatureRacerPolicy,
  actor: string,
  actorType: string,
  spec: CleanRoomSpec,
): PolicyDecision {
  const policyDigest = computePolicyDigest(policy);
  const reasons: string[] = [];

  if (actorType === "User") {
    if (!policy.approvals.allowedApprovers.includes(actor)) {
      reasons.push(`Actor "${actor}" is not in approvals.allowedApprovers.`);
    }
  } else if (actorType === "Automation") {
    if (policy.approvals.mode !== "automated" || policy.approvals.requireHumanApproval) {
      reasons.push(
        "Automation approval is disabled because policy requires human approval (approvals.mode=approval_required).",
      );
    } else if (actor !== policy.approvals.automationPrincipal) {
      reasons.push(
        `Automation actor "${actor}" does not match approvals.automationPrincipal "${policy.approvals.automationPrincipal}".`,
      );
    }
  } else {
    reasons.push(
      `Approver "${actor}" has actorType "${actorType}"; only "User" or authorized "Automation" is allowed.`,
    );
  }
  if (reasons.length > 0) {
    return deny("APPROVAL_UNAUTHORIZED", policyDigest, reasons);
  }

  const specDecision = evaluateSpecDraft(policy, spec);
  if (!specDecision.allowed) {
    return specDecision;
  }

  return allow("APPROVAL_AUTHORIZED", policyDigest);
}

export function evaluateAgentRun(
  policy: FeatureRacerPolicy,
  request: {
    provider: ProviderName;
    isPaid: boolean;
    requiresExternalCli: boolean;
    cliBinary?: string;
    estimatedCostUsd: number;
  },
): PolicyDecision {
  const policyDigest = computePolicyDigest(policy);
  const reasons: string[] = [];

  if (!policy.agents.allowedProviders.includes(request.provider)) {
    reasons.push(`Provider "${request.provider}" is not listed in agents.allowedProviders.`);
  }
  if (request.isPaid && !policy.features.paidModelCalls) {
    reasons.push("Paid model calls are disabled (features.paidModelCalls is false).");
  }
  if (request.estimatedCostUsd < 0 || !Number.isFinite(request.estimatedCostUsd)) {
    reasons.push("Estimated cost must be a finite non-negative number.");
  } else if (request.estimatedCostUsd > policy.agents.maxBudgetUsd) {
    reasons.push(
      `Estimated cost $${request.estimatedCostUsd} exceeds maxBudgetUsd $${policy.agents.maxBudgetUsd}.`,
    );
  }
  if (request.requiresExternalCli) {
    if (!policy.features.externalCliAgents) {
      reasons.push("External CLI agents are disabled (features.externalCliAgents is false).");
    } else if (
      !request.cliBinary ||
      !policy.agents.allowedCliBinaries.includes(request.cliBinary)
    ) {
      reasons.push(
        `CLI binary "${request.cliBinary ?? ""}" is not allowlisted in agents.allowedCliBinaries.`,
      );
    }
  }

  if (reasons.length > 0) {
    return deny("AGENT_RUN_DENIED", policyDigest, reasons);
  }
  return allow("AGENT_RUN_ALLOWED", policyDigest);
}

export type PatchFileReport = {
  path: string;
  status: "added" | "modified" | "deleted" | "renamed";
  bytes: number;
  addedContent: string;
};

export type PatchLicenseContext = {
  effectiveMode: EffectiveImplementationMode;
  attributionNoticeRequired: boolean;
  spdxLicense?: string;
};

export function evaluatePatch(
  policy: FeatureRacerPolicy,
  patch: {
    files: PatchFileReport[];
    diffBytes: number;
    licenseContext?: PatchLicenseContext;
  },
): PolicyDecision {
  const policyDigest = computePolicyDigest(policy);
  const reasons: string[] = [];

  if (patch.files.length === 0) {
    reasons.push("Patch modified zero files.");
  }
  if (patch.files.length > policy.verification.maxChangedFiles) {
    reasons.push(
      `Changed file count ${patch.files.length} exceeds limit ${policy.verification.maxChangedFiles}.`,
    );
  }
  if (patch.diffBytes > policy.verification.maxDiffBytes) {
    reasons.push(
      `Diff size ${patch.diffBytes} bytes exceeds limit ${policy.verification.maxDiffBytes}.`,
    );
  }

  const isPermissiveReuse = patch.licenseContext?.effectiveMode === "permissive_oss_reuse";

  for (const file of patch.files) {
    if (isProtectedPath(file.path)) {
      reasons.push(`Modified protected path "${file.path}".`);
    }
    for (const prefix of policy.verification.forbiddenPathPrefixes) {
      if (file.path.startsWith(prefix)) {
        reasons.push(`Path "${file.path}" is inside forbidden prefix "${prefix}".`);
      }
    }
    for (const finding of scanSecrets(file.addedContent)) {
      reasons.push(`Secret (${finding.rule}) in "${file.path}": ${finding.preview}`);
    }
    if (!isPermissiveReuse) {
      for (const finding of scanCleanRoomTaint(file.addedContent, { allowSourceCode: true })) {
        reasons.push(
          `Clean-room violation (${finding.rule}) in "${file.path}": ${finding.preview}`,
        );
      }
      for (const finding of scanDownstreamMentions(
        file.addedContent,
        policy.intake.trackedSources,
      )) {
        reasons.push(
          `Downstream competitor mention (${finding.rule}) in "${file.path}": ${finding.preview}`,
        );
      }
    }
  }

  if (
    isPermissiveReuse &&
    patch.licenseContext?.attributionNoticeRequired &&
    patch.licenseContext.spdxLicense
  ) {
    const requiredSpdx = patch.licenseContext.spdxLicense;
    const hasNoticeFile = patch.files.some(
      (f) =>
        (f.path === "THIRD_PARTY_NOTICES.md" || f.path === "NOTICE") &&
        f.addedContent.includes(requiredSpdx),
    );
    if (!hasNoticeFile) {
      return deny("MISSING_LICENSE_ATTRIBUTION", policyDigest, [
        `Permissive OSS code reuse (${requiredSpdx}) requires a THIRD_PARTY_NOTICES.md or NOTICE entry containing "${requiredSpdx}".`,
      ]);
    }
  }

  if (reasons.length > 0) {
    return deny("PATCH_POLICY_VIOLATION", policyDigest, reasons);
  }
  return allow("PATCH_ALLOWED", policyDigest);
}

export function evaluatePublish(
  policy: FeatureRacerPolicy,
  request: {
    mode: "dry_run" | "live";
    repository: string;
    draft: boolean;
  },
): PolicyDecision {
  const policyDigest = computePolicyDigest(policy);

  if (!policy.github.allowedRepos.includes(request.repository)) {
    return deny("REPO_NOT_ALLOWED", policyDigest, [
      `Repository "${request.repository}" is not in github.allowedRepos.`,
    ]);
  }
  if (policy.github.draftPrOnly && !request.draft) {
    return deny("DRAFT_PR_REQUIRED", policyDigest, [
      "Policy requires draftPrOnly: true; non-draft PRs are denied.",
    ]);
  }
  if (request.mode === "dry_run") {
    return allow("DRY_RUN_PUBLISH_ALLOWED", policyDigest);
  }
  if (!policy.features.productionRepoWrites) {
    return deny("PRODUCTION_WRITES_DISABLED", policyDigest, [
      "Live repository writes are disabled (features.productionRepoWrites is false).",
    ]);
  }
  return allow("LIVE_PUBLISH_ALLOWED", policyDigest);
}

export function evaluatePrAutomation(
  policy: FeatureRacerPolicy,
  request: {
    mode: "dry_run" | "live";
    repository: string;
    action: "review" | "fix" | "approve" | "ready" | "merge";
    verificationPassed?: boolean;
  },
): PolicyDecision {
  const policyDigest = computePolicyDigest(policy);

  if (!policy.github.allowedRepos.includes(request.repository)) {
    return deny("REPO_NOT_ALLOWED", policyDigest, [
      `Repository "${request.repository}" is not in github.allowedRepos.`,
    ]);
  }
  if (request.mode === "live" && !policy.features.productionRepoWrites) {
    return deny("PRODUCTION_WRITES_DISABLED", policyDigest, [
      "Live repository writes are disabled (features.productionRepoWrites is false).",
    ]);
  }

  const auto = policy.github.prAutomation;
  if (request.action === "fix" && !auto?.autoFix) {
    return deny("PR_AUTO_FIX_DISABLED", policyDigest, [
      "Autonomous PR fix is disabled (github.prAutomation.autoFix is false).",
    ]);
  }
  if (request.action === "approve") {
    if (
      !auto?.autoApprove ||
      policy.approvals.mode !== "automated" ||
      policy.approvals.requireHumanApproval
    ) {
      return deny("PR_AUTO_APPROVE_DISABLED", policyDigest, [
        "Autonomous PR approval requires github.prAutomation.autoApprove=true under automated approval mode.",
      ]);
    }
    if (!request.verificationPassed) {
      return deny("VERIFICATION_REQUIRED", policyDigest, [
        "PR verification must pass before automated approval.",
      ]);
    }
  }
  if (request.action === "ready" || request.action === "merge") {
    if (
      !auto?.autoMerge ||
      policy.approvals.mode !== "automated" ||
      policy.approvals.requireHumanApproval
    ) {
      return deny("PR_AUTO_MERGE_DISABLED", policyDigest, [
        "Autonomous PR merge requires github.prAutomation.autoMerge=true under automated approval mode.",
      ]);
    }
    if (!request.verificationPassed) {
      return deny("VERIFICATION_REQUIRED", policyDigest, [
        "PR verification must pass before automated ready/merge.",
      ]);
    }
  }

  return allow("PR_AUTOMATION_ALLOWED", policyDigest);
}
