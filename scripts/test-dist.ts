import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const tempDir = mkdtempSync(join(tmpdir(), "featureracer-dist-smoke-"));

try {
  const policyOut = execFileSync(
    process.execPath,
    ["dist/cli.js", "policy", "check", "--config", "config/featureracer.default.json"],
    { encoding: "utf8" },
  );
  const policyJson = JSON.parse(policyOut) as { valid: boolean; features: Record<string, boolean> };
  assert.equal(policyJson.valid, true);
  assert.equal(policyJson.features.liveCompetitorMonitoring, false);
  assert.equal(policyJson.features.sourceCodeResearch, false);
  assert.equal(policyJson.features.paidModelCalls, false);
  assert.equal(policyJson.features.productionRepoWrites, false);
  assert.equal(policyJson.features.externalCliAgents, false);

  const demoOut = execFileSync(process.execPath, ["dist/cli.js", "demo", "--out", tempDir], {
    encoding: "utf8",
  });
  const demoJson = JSON.parse(demoOut) as {
    demo: string;
    approvalMode: string;
    sourceCount: number;
    checksPassed: boolean;
    provenanceChainValid: boolean;
  };
  assert.equal(demoJson.demo, "passed");
  assert.equal(demoJson.approvalMode, "automated");
  assert.equal(demoJson.sourceCount, 2);
  assert.equal(demoJson.checksPassed, true);
  assert.equal(demoJson.provenanceChainValid, true);

  const provOut = execFileSync(
    process.execPath,
    ["dist/cli.js", "provenance", "verify", "--ledger", join(tempDir, "provenance.jsonl")],
    { encoding: "utf8" },
  );
  const provJson = JSON.parse(provOut) as { valid: boolean; entryCount: number };
  assert.equal(provJson.valid, true);
  assert.ok(provJson.entryCount >= 7);

  const badArgRes = spawnSync(process.execPath, ["dist/cli.js", "policy", "check", "--bogus"], {
    encoding: "utf8",
  });
  assert.equal(badArgRes.status, 2);

  console.log("dist smoke test passed.");
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
