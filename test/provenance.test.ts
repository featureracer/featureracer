import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { ProvenanceEntry } from "@featureracer/core";
import { generateSigningKeyPair } from "@featureracer/handoff";
import { buildProvenanceManifest, ProvenanceLedger, verifyLedger } from "@featureracer/provenance";

const DIGEST_A = "a".repeat(64);
const DIGEST_B = "b".repeat(64);
const DIGEST_C = "c".repeat(64);
const POLICY_DIGEST = "1".repeat(64);

test("ProvenanceLedger maintains hash-chained Ed25519-signed entries and detects tampering", () => {
  const dir = mkdtempSync(join(tmpdir(), "featureracer-ledger-"));
  try {
    const ledgerPath = join(dir, "provenance.jsonl");
    const keys = generateSigningKeyPair();
    const ledger = new ProvenanceLedger({ filePath: ledgerPath });

    ledger.append({
      runId: "run-001",
      stage: "intel_ingested",
      outcome: "allowed",
      actor: "maintainer",
      policyDigest: POLICY_DIGEST,
      inputDigests: [DIGEST_A],
      outputDigest: DIGEST_A,
      signingKeyPem: keys.privateKeyPem,
    });
    ledger.append({
      runId: "run-001",
      stage: "spec_drafted",
      outcome: "passed",
      actor: "zone-a-synthesizer",
      policyDigest: POLICY_DIGEST,
      inputDigests: [DIGEST_A],
      outputDigest: DIGEST_B,
      signingKeyPem: keys.privateKeyPem,
    });
    ledger.append({
      runId: "run-001",
      stage: "patch_verified",
      outcome: "passed",
      actor: "deterministic-auditor",
      policyDigest: POLICY_DIGEST,
      inputDigests: [DIGEST_B],
      outputDigest: DIGEST_C,
      signingKeyPem: keys.privateKeyPem,
    });

    const keyMap = new Map([[keys.keyId, keys.publicKeyPem]]);
    assert.deepEqual(ledger.verify(keyMap), { valid: true, errors: [] });

    // Reload from disk and verify
    const reloaded = new ProvenanceLedger({ filePath: ledgerPath });
    assert.equal(reloaded.all().length, 3);
    assert.deepEqual(reloaded.verify(keyMap), { valid: true, errors: [] });

    // Mutate middle entry -> must fail
    const mutated = structuredClone(reloaded.all()) as ProvenanceEntry[];
    const second = mutated[1];
    assert.ok(second);
    second.actor = "evil-actor";
    assert.equal(verifyLedger(mutated, keyMap).valid, false);

    // Drop middle entry -> must fail prevHash + seq check
    const first = mutated[0];
    const third = reloaded.all()[2];
    assert.ok(first && third);
    const deleted = [first, third];
    assert.equal(verifyLedger(deleted, keyMap).valid, false);

    // Manifest renders clean summary
    const manifest = buildProvenanceManifest(reloaded.all(), "run-001");
    assert.equal(manifest.entryCount, 3);
    assert.match(manifest.markdown, /Provenance & Clean-Room Attestation/);
    assert.match(manifest.markdown, /patch_verified/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
