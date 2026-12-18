import { readFileSync } from "node:fs";
import {
  canonicalJson,
  digestValue,
  type FeatureRacerPolicy,
  isProtectedPath,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  validateAgainstSchema,
} from "@featureracer/core";
import { PERMISSIVE_SPDX_LICENSES } from "./license-governance.ts";

export function computePolicyDigest(policy: FeatureRacerPolicy): string {
  return digestValue(policy);
}

export function parsePolicy(raw: unknown): {
  policy: FeatureRacerPolicy;
  policyDigest: string;
} {
  const schemaCheck = validateAgainstSchema("policy", raw);
  if (!schemaCheck.valid) {
    throw new Error(`Invalid policy: ${schemaCheck.errors.join("; ")}`);
  }

  const policy = raw as FeatureRacerPolicy;
  const invariantErrors: string[] = [];

  if (policy.approvals.mode === "approval_required" && !policy.approvals.requireHumanApproval) {
    invariantErrors.push(
      'approvals.requireHumanApproval must be true when approvals.mode is "approval_required"',
    );
  }
  if (
    policy.approvals.mode === "approval_required" &&
    (policy.github.prAutomation?.autoApprove || policy.github.prAutomation?.autoMerge)
  ) {
    invariantErrors.push(
      "github.prAutomation.autoApprove and autoMerge cannot be enabled when approvals.mode is approval_required",
    );
  }
  if (policy.approvals.automationPrincipal.includes("*")) {
    invariantErrors.push("approvals.automationPrincipal cannot contain wildcards");
  }
  if (!policy.features.paidModelCalls && policy.agents.maxBudgetUsd > 0) {
    invariantErrors.push("agents.maxBudgetUsd must be 0 while features.paidModelCalls is false");
  }
  if (policy.approvals.allowedApprovers.some((a) => a.includes("*"))) {
    invariantErrors.push("approvals.allowedApprovers cannot contain wildcards");
  }
  if (policy.github.allowedRepos.some((r) => r.includes("*"))) {
    invariantErrors.push("github.allowedRepos cannot contain wildcards");
  }
  if (policy.github.issueHandoff) {
    const ih = policy.github.issueHandoff;
    if (ih.peerBotMention && !ih.peerBotMention.startsWith("@")) {
      invariantErrors.push('github.issueHandoff.peerBotMention must start with "@"');
    }
    if (ih.trustedPeerBotLogins?.some((login) => login.includes("*"))) {
      invariantErrors.push("github.issueHandoff.trustedPeerBotLogins cannot contain wildcards");
    }
  }
  if (policy.agents.allowedCliBinaries.some((b) => b.includes("*"))) {
    invariantErrors.push("agents.allowedCliBinaries cannot contain wildcards");
  }
  if (scanSecrets(policy).length > 0) {
    invariantErrors.push("policy configuration must not contain secret literals");
  }

  const seenSourceIds = new Set<string>();
  for (const source of policy.intake.trackedSources ?? []) {
    if (seenSourceIds.has(source.sourceId)) {
      invariantErrors.push(`Duplicate trackedSource sourceId "${source.sourceId}"`);
    }
    seenSourceIds.add(source.sourceId);

    const urlTaint = [
      ...scanCleanRoomTaint(source.repoOrProductUrl),
      ...scanCleanRoomTaint(source.publicDocsUrls ?? []),
    ];
    if (urlTaint.length > 0) {
      invariantErrors.push(
        `Tracked source "${source.sourceId}" contains disallowed source URL or taint`,
      );
    }

    if (source.ingestionMode === "licensed_oss_reference") {
      if (policy.intake.licensePolicyMode !== "license_aware") {
        invariantErrors.push(
          `Tracked source "${source.sourceId}" cannot use licensed_oss_reference when intake.licensePolicyMode is "always_clean_room"`,
        );
      }
      if (
        source.licenseClass !== "permissive_oss" ||
        !policy.features.sourceCodeResearch ||
        !source.spdxLicense ||
        !PERMISSIVE_SPDX_LICENSES.has(source.spdxLicense)
      ) {
        invariantErrors.push(
          `Tracked source "${source.sourceId}" cannot use licensed_oss_reference unless licenseClass is permissive_oss, spdxLicense is an allowlisted permissive SPDX ID, and features.sourceCodeResearch is true`,
        );
      }
    }
  }

  if (policy.targetProject) {
    const tp = policy.targetProject;
    if (tp.stackResolutionMode === "explicit" && !tp.primaryLanguage) {
      invariantErrors.push(
        'targetProject.primaryLanguage is required when targetProject.stackResolutionMode is "explicit"',
      );
    }
    if (new Set(tp.languagePreference).size !== tp.languagePreference.length) {
      invariantErrors.push("targetProject.languagePreference must not contain duplicate values");
    }
    if (tp.formFactors && new Set(tp.formFactors).size !== tp.formFactors.length) {
      invariantErrors.push("targetProject.formFactors must not contain duplicate values");
    }
    if (tp.moduleDir) {
      const normalizedDir = tp.moduleDir.replace(/\/+$/, "");
      const hasForbiddenPrefix = policy.verification.forbiddenPathPrefixes.some(
        (prefix) =>
          `${normalizedDir}/`.startsWith(prefix) || prefix.startsWith(`${normalizedDir}/`),
      );
      if (
        !normalizedDir ||
        isProtectedPath(normalizedDir) ||
        isProtectedPath(`${normalizedDir}/probe`) ||
        tp.moduleDir.includes("..") ||
        tp.moduleDir.startsWith("/") ||
        hasForbiddenPrefix
      ) {
        invariantErrors.push("targetProject.moduleDir must be a safe workspace-relative directory");
      }
    }
    if (tp.basicRequirements && tp.basicRequirements.length > 0) {
      const reqSecrets = scanSecrets(tp.basicRequirements);
      const reqTaint = scanCleanRoomTaint(tp.basicRequirements);
      const reqMentions = scanDownstreamMentions(
        { requirements: tp.basicRequirements },
        policy.intake.trackedSources,
      );
      if (reqSecrets.length > 0 || reqTaint.length > 0 || reqMentions.length > 0) {
        invariantErrors.push(
          "targetProject.basicRequirements contains disallowed secret, clean-room taint, or tracked source mentions",
        );
      }
    }
  }

  if (invariantErrors.length > 0) {
    throw new Error(`Policy invariant violation: ${invariantErrors.join("; ")}`);
  }

  // Deep clone via canonical JSON so key order and values are normalized.
  const normalized = JSON.parse(canonicalJson(policy)) as FeatureRacerPolicy;
  return {
    policy: normalized,
    policyDigest: computePolicyDigest(normalized),
  };
}

export function loadPolicyFromFile(filePath: string): {
  policy: FeatureRacerPolicy;
  policyDigest: string;
} {
  const text = readFileSync(filePath, "utf8");
  return parsePolicy(JSON.parse(text));
}
