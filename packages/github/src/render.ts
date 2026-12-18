import {
  type AgentResult,
  type CleanRoomSpec,
  type SignedHandoff,
  sanitizeForDisplay,
  type VerificationReceipt,
} from "@featureracer/core";
import type { ProvenanceManifest } from "@featureracer/provenance";

function capMarkdown(text: string, maxBytes = 16384): string {
  const clean = sanitizeForDisplay(text);
  if (Buffer.byteLength(clean, "utf8") <= maxBytes) return clean;
  return `${clean.slice(0, Math.max(0, maxBytes - 32))}\n\n[truncated]`;
}

export function renderProposalComment(input: {
  spec: CleanRoomSpec;
  policyDigest: string;
  botMention?: string;
  maxBytes?: number;
}): string {
  const mention = input.botMention ?? "@featureracer";
  const body = [
    `### Clean-Room Specification Proposed: \`${input.spec.specId}\``,
    "",
    `**Title:** ${input.spec.title}`,
    `**Target Module:** \`${input.spec.targetModule}\``,
    `**Source Digest:** \`${input.spec.provenanceRef.intelDigest.slice(0, 16)}\` (\`${input.spec.provenanceRef.sourceKind}\`)`,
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
  return capMarkdown(body, input.maxBytes);
}

export function renderRejectionComment(input: {
  targetId: string;
  actor: string;
  reason: string;
  maxBytes?: number;
}): string {
  const body = [
    `### Feature Racer Decision Recorded: \`${input.targetId}\` Rejected`,
    "",
    `- **Actor:** \`${input.actor}\``,
    `- **Reason:** ${input.reason}`,
  ].join("\n");
  return capMarkdown(body, input.maxBytes);
}

export function renderDraftPrBody(input: {
  handoff: SignedHandoff;
  agentResult: AgentResult;
  receipt: VerificationReceipt;
  manifest: ProvenanceManifest;
  maxBytes?: number;
}): string {
  const checkRows = input.receipt.checks.map(
    (c) =>
      `| \`${c.command.join(" ")}\` | ${c.passed ? "PASS" : "FAIL"} | ${c.exitCode} | ${c.durationMs}ms |`,
  );

  const body = [
    `## Clean-Room Feature Draft: ${input.handoff.spec.title}`,
    "",
    `- **Handoff ID:** \`${input.handoff.handoffId}\` (signed by \`${input.handoff.approval.actor}\` with key \`${input.handoff.keyId}\`)`,
    `- **Spec Digest:** \`${input.handoff.specDigest.slice(0, 16)}\``,
    `- **Agent Provider:** \`${input.agentResult.provider}\` (\`${input.agentResult.model}\`)`,
    `- **Patch Digest:** \`${input.receipt.patchDigest.slice(0, 16)}\` (${input.receipt.diffBytes} bytes)`,
    `- **Verification Status:** ${input.receipt.passed ? "PASSED" : "FAILED"}`,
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

  return capMarkdown(body, input.maxBytes);
}
