import { sign, verify } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  assertValidSchema,
  digestValue,
  type ProvenanceEntry,
  type ProvenanceOutcome,
  type ProvenanceStage,
  validateAgainstSchema,
  ZERO_SHA256,
} from "@featureracer/core";
import { deriveKeyId, derivePublicKeyPem } from "@featureracer/handoff";

export type AppendProvenanceInput = {
  runId: string;
  stage: ProvenanceStage;
  outcome: ProvenanceOutcome;
  actor: string;
  policyDigest: string;
  inputDigests: string[];
  outputDigest: string;
  timestamp?: string;
  metadata?: Record<string, unknown>;
  signingKeyPem?: string;
};

function entryHashInput(entry: Omit<ProvenanceEntry, "entryHash" | "keyId" | "signature">) {
  return {
    schemaVersion: entry.schemaVersion,
    seq: entry.seq,
    runId: entry.runId,
    stage: entry.stage,
    outcome: entry.outcome,
    actor: entry.actor,
    timestamp: entry.timestamp,
    policyDigest: entry.policyDigest,
    inputDigests: entry.inputDigests,
    outputDigest: entry.outputDigest,
    prevHash: entry.prevHash,
    ...(entry.metadata !== undefined ? { metadata: entry.metadata } : {}),
  };
}

export function verifyLedger(
  entries: readonly ProvenanceEntry[],
  publicKeysByKeyId?: ReadonlyMap<string, string> | Record<string, string>,
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  let expectedPrevHash = ZERO_SHA256;

  const lookupKey = (keyId: string): string | undefined => {
    if (!publicKeysByKeyId) return undefined;
    if ("get" in publicKeysByKeyId && typeof publicKeysByKeyId.get === "function") {
      return publicKeysByKeyId.get(keyId);
    }
    return (publicKeysByKeyId as Record<string, string>)[keyId];
  };

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry) continue;
    const schema = validateAgainstSchema("provenance-entry", entry);
    if (!schema.valid) {
      errors.push(`Entry index ${i}: ${schema.errors.join("; ")}`);
      continue;
    }

    const expectedSeq = i + 1;
    if (entry.seq !== expectedSeq) {
      errors.push(`Entry ${i}: expected seq ${expectedSeq}, got ${entry.seq}.`);
    }
    if (entry.prevHash !== expectedPrevHash) {
      errors.push(
        `Entry seq ${entry.seq}: prevHash mismatch (expected ${expectedPrevHash}, got ${entry.prevHash}).`,
      );
    }

    const recomputed = digestValue(entryHashInput(entry));
    if (recomputed !== entry.entryHash) {
      errors.push(
        `Entry seq ${entry.seq}: entryHash mismatch (expected ${recomputed}, got ${entry.entryHash}).`,
      );
    }

    if (entry.signature !== undefined || entry.keyId !== undefined) {
      if (!entry.signature || !entry.keyId) {
        errors.push(`Entry seq ${entry.seq}: signature and keyId must both be present.`);
      } else if (publicKeysByKeyId) {
        const pubPem = lookupKey(entry.keyId);
        if (!pubPem) {
          errors.push(`Entry seq ${entry.seq}: unknown signing keyId "${entry.keyId}".`);
        } else {
          let sigOk = false;
          try {
            sigOk = verify(
              null,
              Buffer.from(entry.entryHash, "utf8"),
              pubPem,
              Buffer.from(entry.signature, "base64url"),
            );
          } catch {
            sigOk = false;
          }
          if (!sigOk) {
            errors.push(`Entry seq ${entry.seq}: Ed25519 signature verification failed.`);
          }
        }
      }
    }

    expectedPrevHash = entry.entryHash;
  }

  return { valid: errors.length === 0, errors };
}

export function loadProvenanceJsonl(filePath: string): ProvenanceEntry[] {
  if (!existsSync(filePath)) return [];
  const raw = readFileSync(filePath, "utf8");
  const lines = raw
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  return lines.map((line) => JSON.parse(line) as ProvenanceEntry);
}

export class ProvenanceLedger {
  private readonly filePath?: string;
  private readonly entries: ProvenanceEntry[];

  constructor(options?: { filePath?: string }) {
    this.filePath = options?.filePath;
    this.entries = this.filePath ? loadProvenanceJsonl(this.filePath) : [];
    const check = verifyLedger(this.entries);
    if (!check.valid) {
      throw new Error(`Corrupted provenance ledger: ${check.errors.join("; ")}`);
    }
  }

  append(input: AppendProvenanceInput): ProvenanceEntry {
    const seq = this.entries.length + 1;
    const prev = this.entries[this.entries.length - 1];
    const prevHash = prev ? prev.entryHash : ZERO_SHA256;
    const base = entryHashInput({
      schemaVersion: "1.0.0",
      seq,
      runId: input.runId,
      stage: input.stage,
      outcome: input.outcome,
      actor: input.actor,
      timestamp: input.timestamp ?? new Date().toISOString(),
      policyDigest: input.policyDigest,
      inputDigests: input.inputDigests,
      outputDigest: input.outputDigest,
      prevHash,
      metadata: input.metadata,
    });

    const entryHash = digestValue(base);
    let keyId: string | undefined;
    let signature: string | undefined;
    if (input.signingKeyPem) {
      keyId = deriveKeyId(derivePublicKeyPem(input.signingKeyPem));
      signature = sign(null, Buffer.from(entryHash, "utf8"), input.signingKeyPem).toString(
        "base64url",
      );
    }

    const entry: ProvenanceEntry = {
      ...base,
      entryHash,
      ...(keyId !== undefined ? { keyId } : {}),
      ...(signature !== undefined ? { signature } : {}),
    };

    assertValidSchema("provenance-entry", entry);

    if (this.filePath) {
      mkdirSync(dirname(this.filePath), { recursive: true });
      appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf8");
    }
    this.entries.push(entry);
    return entry;
  }

  all(): readonly ProvenanceEntry[] {
    return this.entries;
  }

  queryByRunId(runId: string): ProvenanceEntry[] {
    return this.entries.filter((entry) => entry.runId === runId);
  }

  headHash(): string {
    const last = this.entries[this.entries.length - 1];
    return last ? last.entryHash : ZERO_SHA256;
  }

  verify(publicKeysByKeyId?: ReadonlyMap<string, string> | Record<string, string>): {
    valid: boolean;
    errors: string[];
  } {
    return verifyLedger(this.entries, publicKeysByKeyId);
  }
}
