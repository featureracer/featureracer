import {
  type AgentResult,
  type CleanRoomSpec,
  type SignedHandoff,
  sanitizeForDisplay,
  scanDownstreamMentions,
  type TrackedProductSource,
  type VerificationReceipt,
} from "@featureracer/core";
import type { ProvenanceManifest } from "@featureracer/provenance";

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

  const body = [
    `## ${input.handoff.spec.title}`,
    "",
    input.handoff.spec.summary,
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
