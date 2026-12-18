import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const tempDir = mkdtempSync(join(tmpdir(), "featureracer-dist-smoke-"));

function runActionPhase(cwd: string, envOverrides: Record<string, string>): Record<string, string> {
  const outputFile = join(
    tempDir,
    `github-output-${Object.keys(envOverrides).length}-${Date.now()}-${Math.random().toString(16).slice(2)}.txt`,
  );
  writeFileSync(outputFile, "", "utf8");
  execFileSync(process.execPath, [join(process.cwd(), "dist/action/index.js")], {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GITHUB_OUTPUT: outputFile,
      ...envOverrides,
    },
  });
  const lines = readFileSync(outputFile, "utf8")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const parsed: Record<string, string> = {};
  for (const line of lines) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      parsed[line.slice(0, idx)] = line.slice(idx + 1);
    }
  }
  return parsed;
}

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

  const demoDir = join(tempDir, "demo");
  const demoOut = execFileSync(process.execPath, ["dist/cli.js", "demo", "--out", demoDir], {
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
    ["dist/cli.js", "provenance", "verify", "--ledger", join(demoDir, "provenance.jsonl")],
    { encoding: "utf8" },
  );
  const provJson = JSON.parse(provOut) as { valid: boolean; entryCount: number };
  assert.equal(provJson.valid, true);
  assert.ok(provJson.entryCount >= 7);

  // Exercise dist/action/index.js end-to-end across all 4 split-privilege phases
  const actionStateDir = join(tempDir, "action-state");
  const initRaw = execFileSync(
    process.execPath,
    [
      "dist/cli.js",
      "init",
      "--dir",
      actionStateDir,
      "--license-mode",
      "always_clean_room",
      "--approval-mode",
      "automated",
    ],
    { encoding: "utf8" },
  );
  const initJson = JSON.parse(initRaw) as {
    configPath: string;
    publicKeyPath: string;
    privateKeyPath: string;
  };
  const policyObj = JSON.parse(readFileSync(initJson.configPath, "utf8")) as {
    github: { allowedRepos: string[] };
    verification: { requiredChecks: string[][] };
  };
  policyObj.github.allowedRepos = ["featureracer/action-smoke"];
  policyObj.verification.requiredChecks = [["node", "--test"]];
  writeFileSync(initJson.configPath, `${JSON.stringify(policyObj, null, 2)}\n`, "utf8");

  const targetRepo = join(tempDir, "target-repo");
  mkdirSync(join(targetRepo, "src"), { recursive: true });
  mkdirSync(join(targetRepo, "test"), { recursive: true });
  writeFileSync(join(targetRepo, "package.json"), '{"type":"module"}\n', "utf8");
  writeFileSync(join(targetRepo, "src/index.js"), "export const ready = true;\n", "utf8");
  writeFileSync(
    join(targetRepo, "test/base.test.js"),
    'import assert from "node:assert/strict";\nimport test from "node:test";\nimport { ready } from "../src/index.js";\ntest("base", () => { assert.equal(ready, true); });\n',
    "utf8",
  );
  const gitEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: "Feature Racer Test",
    GIT_AUTHOR_EMAIL: "test@example.com",
    GIT_COMMITTER_NAME: "Feature Racer Test",
    GIT_COMMITTER_EMAIL: "test@example.com",
  };
  execFileSync("git", ["init", "-b", "main"], { cwd: targetRepo, env: gitEnv });
  execFileSync("git", ["add", "-A"], { cwd: targetRepo, env: gitEnv });
  execFileSync("git", ["commit", "-m", "chore: initial baseline"], {
    cwd: targetRepo,
    env: gitEnv,
  });

  const eventPath = join(tempDir, "github-event.json");
  writeFileSync(eventPath, JSON.stringify({ repository: { default_branch: "main" } }), "utf8");

  const baseActionEnv = {
    GITHUB_RUN_ATTEMPT: "1",
    GITHUB_EVENT_PATH: eventPath,
    GITHUB_REPOSITORY: "featureracer/action-smoke",
    GITHUB_RUN_ID: "run-dist-action-1",
    GITHUB_ACTOR: "featureracer-automation",
    "INPUT_POLICY-PATH": initJson.configPath,
  };

  const intakeOut = runActionPhase(process.cwd(), {
    ...baseActionEnv,
    INPUT_PHASE: "intake",
    "INPUT_SIGNAL-PATH": join(
      process.cwd(),
      "fixtures/intelligence/approved-rate-limit-header.json",
    ),
  });
  assert.equal(intakeOut.has_signal, "true");
  assert.ok(intakeOut.packet && intakeOut.packet.length > 20);

  const signOut = runActionPhase(process.cwd(), {
    ...baseActionEnv,
    INPUT_PHASE: "sign",
    INPUT_PACKET: intakeOut.packet,
    "INPUT_SIGNING-KEY": readFileSync(initJson.privateKeyPath, "utf8"),
    "INPUT_ACTOR-TYPE": "Automation",
  });
  assert.ok(signOut.packet && signOut.packet.length > 20);

  const publicKeyPem = readFileSync(initJson.publicKeyPath, "utf8");
  const engineerOut = runActionPhase(process.cwd(), {
    ...baseActionEnv,
    INPUT_PHASE: "engineer",
    INPUT_PACKET: signOut.packet,
    "INPUT_PUBLIC-KEY": publicKeyPem,
    INPUT_PROVIDER: "synthetic",
    "INPUT_TARGET-REPO": targetRepo,
  });
  assert.ok(engineerOut.packet && engineerOut.packet.length > 20);

  const publishOut = runActionPhase(process.cwd(), {
    ...baseActionEnv,
    INPUT_PHASE: "publish",
    INPUT_PACKET: engineerOut.packet,
    "INPUT_PUBLIC-KEY": publicKeyPem,
  });
  assert.equal(publishOut.pr_url, "https://github.com/featureracer/action-smoke/pull/100");

  // Exercise inline policy-json + capability-title dispatch + shallow git checkout
  const shallowTargetRepo = join(tempDir, "shallow-target-repo");
  execFileSync("git", ["clone", "--depth=1", `file://${targetRepo}`, shallowTargetRepo], {
    env: gitEnv,
  });
  const dispatchEnv = {
    GITHUB_RUN_ATTEMPT: "1",
    GITHUB_EVENT_PATH: eventPath,
    GITHUB_REPOSITORY: "featureracer/action-smoke",
    GITHUB_RUN_ID: "run-dist-action-2",
    GITHUB_ACTOR: "human-dispatcher",
    "INPUT_POLICY-JSON": Buffer.from(readFileSync(initJson.configPath, "utf8"), "utf8").toString(
      "base64",
    ),
  };
  const intakeDispatch = runActionPhase(process.cwd(), {
    ...dispatchEnv,
    INPUT_PHASE: "intake",
    "INPUT_CAPABILITY-TITLE": "Event routine dispatch bus",
    "INPUT_CAPABILITY-ITEMS": "Subscribe routines|Enforce maxDepth guard",
    "INPUT_TARGET-MODULE": "src/event-routine-bus.js",
  });
  assert.equal(intakeDispatch.has_signal, "true");
  assert.ok(intakeDispatch.packet && intakeDispatch.packet.length > 20);

  const signDispatch = runActionPhase(process.cwd(), {
    ...dispatchEnv,
    INPUT_PHASE: "sign",
    INPUT_PACKET: intakeDispatch.packet,
    "INPUT_SIGNING-KEY": Buffer.from(
      readFileSync(initJson.privateKeyPath, "utf8"),
      "utf8",
    ).toString("base64"),
  });
  assert.ok(signDispatch.packet && signDispatch.packet.length > 20);
  const engineerDispatch = runActionPhase(process.cwd(), {
    ...dispatchEnv,
    INPUT_PHASE: "engineer",
    INPUT_PACKET: signDispatch.packet,
    "INPUT_PUBLIC-KEY": publicKeyPem,
    INPUT_PROVIDER: "synthetic",
    "INPUT_TARGET-REPO": shallowTargetRepo,
  });
  assert.ok(engineerDispatch.packet && engineerDispatch.packet.length > 20);
  const publishDispatch = runActionPhase(process.cwd(), {
    ...dispatchEnv,
    INPUT_PHASE: "publish",
    INPUT_PACKET: engineerDispatch.packet,
    "INPUT_PUBLIC-KEY": publicKeyPem,
    "INPUT_TARGET-REPO": shallowTargetRepo,
  });
  assert.equal(publishDispatch.pr_url, "https://github.com/featureracer/action-smoke/pull/100");
  assert.equal(publishDispatch.pr_number, "100");

  // Exercise phase=review in dry-run mode (empty open PR list exits cleanly with JSON summary)
  const reviewDispatch = runActionPhase(process.cwd(), {
    ...dispatchEnv,
    INPUT_PHASE: "review",
    "INPUT_TARGET-REPO": shallowTargetRepo,
  });
  assert.equal(reviewDispatch.review_summary, "[]");

  // Exercise phase=issue-intake cleanly
  const issueIntakeDispatch = runActionPhase(process.cwd(), {
    ...dispatchEnv,
    GITHUB_SHA: "a".repeat(64),
    INPUT_PHASE: "issue-intake",
    "INPUT_ISSUE-NUMBER": "42",
    "INPUT_ISSUE-TITLE": "[feature] Add session heartbeat timer",
    "INPUT_ISSUE-BODY":
      "### What would success look like?\nEmit periodic session heartbeat events with configurable intervals.",
    "INPUT_TARGET-REPO": shallowTargetRepo,
  });
  assert.equal(issueIntakeDispatch.issue_label, "enhancement");
  assert.equal(issueIntakeDispatch.issue_clarify, "false");
  assert.equal(issueIntakeDispatch.has_signal, "true");
  assert.ok(issueIntakeDispatch.signal_json?.includes("intel-issue-42-"));

  // Re-run attempt guard must fail closed
  const rerunRes = spawnSync(process.execPath, [join(process.cwd(), "dist/action/index.js")], {
    encoding: "utf8",
    env: {
      ...process.env,
      ...baseActionEnv,
      GITHUB_RUN_ATTEMPT: "2",
      GITHUB_OUTPUT: join(tempDir, "rerun-output.txt"),
      INPUT_PHASE: "intake",
    },
  });
  assert.notEqual(rerunRes.status, 0);

  const badArgRes = spawnSync(process.execPath, ["dist/cli.js", "policy", "check", "--bogus"], {
    encoding: "utf8",
  });
  assert.equal(badArgRes.status, 2);

  console.log("dist smoke test passed.");
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
