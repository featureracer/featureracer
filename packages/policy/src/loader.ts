import { readFileSync } from "node:fs";
import {
  canonicalJson,
  digestValue,
  type FeatureRacerPolicy,
  scanSecrets,
  validateAgainstSchema,
} from "@featureracer/core";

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

  if (!policy.approvals.requireHumanApproval) {
    invariantErrors.push("approvals.requireHumanApproval must remain true");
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
  if (policy.agents.allowedCliBinaries.some((b) => b.includes("*"))) {
    invariantErrors.push("agents.allowedCliBinaries cannot contain wildcards");
  }
  if (scanSecrets(policy).length > 0) {
    invariantErrors.push("policy configuration must not contain secret literals");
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
