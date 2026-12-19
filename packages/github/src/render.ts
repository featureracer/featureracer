import {
  type AgentResult,
  type CleanRoomSpec,
  canonicalJson,
  type SignedHandoff,
  sanitizeForDisplay,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  type TrackedProductSource,
  type VerificationReceipt,
} from "@featureracer/core";
import type { ProvenanceManifest } from "@featureracer/provenance";

export const SPEC_ISSUE_MARKER_PREFIX = "<!-- featureracer-spec-v1:";
const MAX_SPEC_ISSUE_VISIBLE_CHARS = 3200;

function finalizeDownstreamMarkdown(
  text: string,
  maxBytes = 16384,
  trackedSources?: readonly TrackedProductSource[],
): string {
  const clean = sanitizeForDisplay(text);
  const capped =
    Buffer.byteLength(clean, "utf8") <= maxBytes
      ? clean
      : `${clean.slice(0, Math.max(0, maxBytes - 32))}\n\n[truncated]`;
  const leaks = scanDownstreamMentions(capped, trackedSources);
  if (leaks.length > 0) {
    throw new Error(
      `Blocked downstream render due to disallowed competitor/copy mention: ${leaks.map((l) => l.rule).join(", ")}`,
    );
  }
  return capped;
}

export function renderProposalComment(input: {
  spec: CleanRoomSpec;
  policyDigest: string;
  botMention?: string;
  maxBytes?: number;
  trackedSources?: readonly TrackedProductSource[];
}): string {
  const mention = input.botMention ?? "@featureracer";
  const body = [
    `### Feature Specification Proposed: \`${input.spec.specId}\``,
    "",
    `**Title:** ${input.spec.title}`,
    `**Summary:** ${input.spec.summary}`,
    `**Target Module:** \`${input.spec.targetModule}\``,
    `**Policy Digest:** \`${input.policyDigest.slice(0, 16)}\``,
    "",
    "#### Behavioral Requirements",
    ...input.spec.behavioralRequirements.map((req) => `- ${req}`),
    "",
    "#### Acceptance Criteria",
    ...input.spec.acceptanceCriteria.map((ac) => `- ${ac}`),
    "",
    `An authorized maintainer can reply \`${mention} approve ${input.spec.provenanceRef.intelId}\` or \`${mention} reject ${input.spec.provenanceRef.intelId} <reason>\`.`,
  ].join("\n");
  return finalizeDownstreamMarkdown(body, input.maxBytes, input.trackedSources);
}

export function renderRejectionComment(input: {
  targetId: string;
  actor: string;
  reason: string;
  maxBytes?: number;
  trackedSources?: readonly TrackedProductSource[];
}): string {
  const body = [
    `### Proposal Decision Recorded: \`${input.targetId}\` Rejected`,
    "",
    `- **Actor:** \`${input.actor}\``,
    `- **Reason:** ${input.reason}`,
  ].join("\n");
  return finalizeDownstreamMarkdown(body, input.maxBytes, input.trackedSources);
}

export function renderDraftPrBody(input: {
  handoff: SignedHandoff;
  agentResult: AgentResult;
  receipt: VerificationReceipt;
  manifest: ProvenanceManifest;
  maxBytes?: number;
  trackedSources?: readonly TrackedProductSource[];
}): string {
  const checkRows = input.receipt.checks.map(
    (c) =>
      `| \`${c.command.join(" ")}\` | ${c.passed ? "PASS" : "FAIL"} | ${c.exitCode} | ${c.durationMs}ms |`,
  );
  const passedChecks = input.receipt.checks.filter((c) => c.passed).length;

  const closeRefs = [
    ...new Set(
      input.handoff.spec.acceptanceCriteria.flatMap((line) =>
        [...line.matchAll(/\bCloses\s+#(\d+)\b/gi)].map((m) => `Closes #${m[1]}`),
      ),
    ),
  ];

  const body = [
    `## ${input.handoff.spec.title}`,
    "",
    input.handoff.spec.summary,
    ...(closeRefs.length > 0 ? ["", ...closeRefs] : []),
    "",
    "### Build & Verification Receipt",
    `- **Specification:** \`${input.handoff.spec.specId}\` (\`${input.handoff.specDigest.slice(0, 16)}\`)`,
    `- **Handoff ID:** \`${input.handoff.handoffId}\` (authorized by \`${input.handoff.approval.actor}\` with key \`${input.handoff.keyId}\`)`,
    `- **Agent Provider:** \`${input.agentResult.provider}\` (\`${input.agentResult.model}\`)`,
    `- **Patch Digest:** \`${input.receipt.patchDigest.slice(0, 16)}\` (${input.receipt.diffBytes} bytes)`,
    `- **Checks:** ${passedChecks}/${input.receipt.checks.length} passed (${input.receipt.passed ? "PASSED" : "FAILED"})`,
    "",
    "### Independent Implementation Notes",
    `- Independently implemented and tested from signed specification \`${input.handoff.spec.specId}\` (\`${input.handoff.specDigest.slice(0, 16)}\`).`,
    "- Zero third-party source code or external product identifiers crossed the engineering boundary.",
    "",
    "### Verification Checks",
    "| Command | Status | Exit | Duration |",
    "| --- | --- | --- | --- |",
    ...checkRows,
    "",
    "### Changed Files",
    ...input.receipt.changedFiles.map((f) => `- \`${f.path}\` (${f.status}, ${f.bytes} bytes)`),
    "",
    input.manifest.markdown,
  ].join("\n");

  return finalizeDownstreamMarkdown(body, input.maxBytes, input.trackedSources);
}

export function renderSpecIssueBody(
  handoff: SignedHandoff,
  options?: {
    maxBytes?: number;
    trackedSources?: readonly TrackedProductSource[];
    peerBotMention?: string;
  },
): { title: string; body: string } {
  const sanitizedTitle = sanitizeForDisplay(handoff.spec.title)
    .replace(/[<>@]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  const baseTitle = sanitizedTitle || "Clean-room feature specification";
  const prefix = "[feature] ";
  const title = `${prefix}${baseTitle}`.slice(0, 140).trim();

  const headerLines = [
    "### What are you trying to get done?",
    handoff.spec.summary.trim(),
    "",
    ...handoff.spec.behavioralRequirements.map((req) => `- ${req.trim()}`),
    "",
    "### What would success look like?",
    ...handoff.spec.acceptanceCriteria.map((ac) => `- ${ac.trim()}`),
    ...handoff.spec.testContract.map((t) => `- Verification: ${t.trim()}`),
  ];

  const footerLines = [
    "",
    `Target module: \`${handoff.spec.targetModule}\``,
    `Spec ID: \`${handoff.spec.specId}\``,
  ];
  if (options?.peerBotMention) {
    footerLines.push(
      "",
      `${options.peerBotMention} Ready for independent implementation from this signed specification.`,
    );
  }

  const footerText = footerLines.join("\n");
  const maxHeaderChars = Math.max(200, MAX_SPEC_ISSUE_VISIBLE_CHARS - footerText.length - 1);
  const rawHeader = sanitizeForDisplay(headerLines.join("\n")).trim();
  const boundedHeader =
    rawHeader.length <= maxHeaderChars
      ? rawHeader
      : `${rawHeader.slice(0, Math.max(0, maxHeaderChars - 16)).trimEnd()}\n- [truncated]`;
  const visibleBody = `${boundedHeader}\n${footerText}`;

  const titleSecrets = scanSecrets(title);
  const bodySecrets = scanSecrets(visibleBody);
  if (titleSecrets.length > 0 || bodySecrets.length > 0) {
    throw new Error(
      `Blocked spec issue render due to secret pattern: ${[...titleSecrets, ...bodySecrets].map((s) => s.rule).join(", ")}`,
    );
  }

  const titleTaint = scanCleanRoomTaint(title);
  const bodyTaint = scanCleanRoomTaint(visibleBody);
  if (titleTaint.length > 0 || bodyTaint.length > 0) {
    throw new Error(
      `Blocked spec issue render due to clean-room taint: ${[...titleTaint, ...bodyTaint].map((t) => t.rule).join(", ")}`,
    );
  }

  const mentions = [
    ...scanDownstreamMentions(title, options?.trackedSources),
    ...scanDownstreamMentions(visibleBody, options?.trackedSources),
  ];
  if (mentions.length > 0) {
    throw new Error(
      `Blocked spec issue render due to disallowed competitor/copy mention: ${mentions.map((m) => m.rule).join(", ")}`,
    );
  }

  const encodedEnvelope = Buffer.from(canonicalJson(handoff), "utf8").toString("base64url");
  const fullBody = `${visibleBody}\n\n${SPEC_ISSUE_MARKER_PREFIX}${encodedEnvelope} -->`;
  const maxBytes = options?.maxBytes ?? 16384;
  if (Buffer.byteLength(fullBody, "utf8") > maxBytes) {
    throw new Error(
      `Signed spec issue body exceeds maxBytes (${Buffer.byteLength(fullBody, "utf8")} > ${maxBytes}).`,
    );
  }

  return { title, body: fullBody };
}
