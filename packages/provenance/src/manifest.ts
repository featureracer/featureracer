import { type ProvenanceEntry, sanitizeForDisplay, ZERO_SHA256 } from "@featureracer/core";

export type ProvenanceManifest = {
  runId: string;
  entryCount: number;
  headHash: string;
  policyDigest: string;
  stages: Array<{
    seq: number;
    stage: ProvenanceEntry["stage"];
    outcome: ProvenanceEntry["outcome"];
    actor: string;
    outputDigest: string;
    entryHash: string;
    timestamp: string;
  }>;
  markdown: string;
};

export function buildProvenanceManifest(
  entries: readonly ProvenanceEntry[],
  runId: string,
): ProvenanceManifest {
  const runEntries = entries.filter((entry) => entry.runId === runId);
  const last = runEntries[runEntries.length - 1];
  const headHash = last ? last.entryHash : ZERO_SHA256;
  const policyDigest = runEntries[0]?.policyDigest ?? ZERO_SHA256;

  const rows = runEntries.map(
    (entry) =>
      `| ${entry.seq} | \`${entry.stage}\` | ${entry.outcome} | \`${sanitizeForDisplay(entry.actor)}\` | \`${entry.outputDigest.slice(0, 12)}\` | \`${entry.entryHash.slice(0, 12)}\` |`,
  );

  const markdown = [
    "### Provenance & Clean-Room Attestation",
    "",
    `- **Run ID:** \`${sanitizeForDisplay(runId)}\``,
    `- **Policy Digest:** \`${policyDigest.slice(0, 16)}\``,
    `- **Ledger Head Hash:** \`${headHash.slice(0, 16)}\``,
    "",
    "| Seq | Stage | Outcome | Actor | Output Digest | Entry Hash |",
    "| --- | --- | --- | --- | --- | --- |",
    ...rows,
  ].join("\n");

  return {
    runId,
    entryCount: runEntries.length,
    headHash,
    policyDigest,
    stages: runEntries.map((entry) => ({
      seq: entry.seq,
      stage: entry.stage,
      outcome: entry.outcome,
      actor: entry.actor,
      outputDigest: entry.outputDigest,
      entryHash: entry.entryHash,
      timestamp: entry.timestamp,
    })),
    markdown,
  };
}
