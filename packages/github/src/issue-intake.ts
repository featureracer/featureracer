import {
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  sanitizeForDisplay,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  type TrackedProductSource,
} from "@featureracer/core";
import { resolveTargetStack } from "@featureracer/policy";

export type IssueClassification = {
  cleanTitle: string;
  label: "enhancement" | "bug" | "question";
  clarify: boolean;
  reasons: string[];
};

function detectIssueModuleHint(
  title: string,
  targetRepoPath?: string,
  policy?: FeatureRacerPolicy,
): string {
  const stack = resolveTargetStack({ policy, targetRepoPath, upstreamHints: [title] });
  const snakeCase =
    stack.language === "rust" ||
    stack.language === "python" ||
    stack.language === "zig" ||
    stack.language === "go";
  const sep = snakeCase ? "_" : "-";
  let slug =
    title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, sep)
      .replace(/^[_-]+|[_-]+$/g, "")
      .split(/[_-]+/)
      .filter(Boolean)
      .slice(0, 4)
      .join(sep) || (snakeCase ? "issue_capability" : "issue-capability");

  if (snakeCase && !/^[a-z]/.test(slug)) {
    slug = `mod_${slug}`;
  }
  return `${stack.moduleDir}/${slug}${stack.ext}`;
}

/**
 * Classifies an inbound public issue into enhancement, bug, or question while checking
 * structure, secrets, clean-room taint, and competitor mention safety.
 */
export function classifyIssueReport(
  issue: { number?: number; title: string; body?: string | null },
  trackedSources?: readonly TrackedProductSource[],
): IssueClassification {
  const reasons: string[] = [];
  const cleanTitle = sanitizeForDisplay(issue.title)
    .replace(/^\[(bug|feature|enhancement)\]\s*/i, "")
    .replace(/[<>@]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  const body = sanitizeForDisplay((issue.body ?? "").replaceAll("\r\n", "\n")).trim();

  const lowerCombined = `${issue.title}\n${body}`;
  const isFeature =
    /^\[(feature|enhancement)\]/i.test(issue.title) ||
    /### What would success look like\?|\b(?:add|introduce|support|feature|implement|enable)\b/i.test(
      lowerCombined,
    );
  const isBug =
    /^\[bug\]/i.test(issue.title) ||
    /### Smallest reproduction|\b(?:crash|error|fail(?:ed|ing)?|broken|bug|regression)\b/i.test(
      lowerCombined,
    );
  const label: IssueClassification["label"] = isBug
    ? "bug"
    : isFeature
      ? "enhancement"
      : "question";

  if (cleanTitle.length < 8 || cleanTitle.length > 140) {
    reasons.push("Issue title must be between 8 and 140 safe characters.");
  }
  if (body.length < 12) {
    reasons.push("Issue body must describe the expected behavior or reproduction.");
  }
  if (label === "question") {
    reasons.push("Issue appears to be a question rather than an actionable feature or bug.");
  }
  if (scanSecrets({ title: issue.title, body }).length > 0) {
    reasons.push("Issue content contains a disallowed secret pattern.");
  }
  if (scanCleanRoomTaint({ title: cleanTitle, body }).length > 0) {
    reasons.push("Issue content contains disallowed source code, URLs, or taint markers.");
  }
  if (scanDownstreamMentions({ title: cleanTitle, body }, trackedSources).length > 0) {
    reasons.push("Issue content references tracked external products or copying language.");
  }

  return {
    cleanTitle,
    label,
    clarify: reasons.length > 0,
    reasons,
  };
}

/**
 * Converts a validated actionable issue into a revision-bound clean-room IntelligenceSignal.
 */
export function buildSignalFromIssue(input: {
  issue: { number?: number; title: string; body?: string | null };
  headCommitSha: string;
  targetRepoPath?: string;
  policy?: FeatureRacerPolicy;
  trackedSources?: readonly TrackedProductSource[];
}): IntelligenceSignal {
  if (!/^[a-f0-9]{40,64}$/i.test(input.headCommitSha)) {
    throw new TypeError("headCommitSha must be a 40-64 character hex revision.");
  }
  const classification = classifyIssueReport(input.issue, input.trackedSources);
  if (classification.clarify) {
    throw new Error(`Issue requires clarification: ${classification.reasons.join("; ")}`);
  }

  const issueNum = input.issue.number ?? 0;
  const slug =
    classification.cleanTitle
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || "issue";
  const intelId = `intel-issue-${issueNum}-${slug}`.slice(0, 63).replace(/-+$/g, "");
  const cleanBody = sanitizeForDisplay((input.issue.body ?? "").replaceAll("\r\n", "\n"))
    .replace(/\s+/g, " ")
    .trim();

  const lines = (input.issue.body ?? "")
    .split(/\r?\n/)
    .map((line) => line.replace(/^[-*+\d.#\s]+/, "").trim())
    .filter((line) => line.length >= 6 && !line.startsWith("_No response_"));

  const desiredCapabilities =
    lines.length > 0
      ? lines.slice(0, 6).map((line) => sanitizeForDisplay(line).slice(0, 180))
      : [`Implement ${classification.cleanTitle} with unit tests`];

  return {
    schemaVersion: "1.0.0",
    intelId,
    sourceKind: "internal_prd",
    sourceLabel: "github-issue",
    collectedAt: new Date().toISOString(),
    title: classification.cleanTitle,
    problemStatement: cleanBody.slice(0, 1500),
    desiredCapabilities,
    targetModuleHint: detectIssueModuleHint(
      classification.cleanTitle,
      input.targetRepoPath,
      input.policy,
    ),
    constraints: [`baseRevision:${input.headCommitSha.toLowerCase()}`],
  };
}
