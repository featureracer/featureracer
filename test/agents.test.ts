import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  AgentRegistry,
  AnthropicAdapter,
  buildCliSanitizedEnv,
  ExternalCliAgentAdapter,
  OpenAICompatibleAdapter,
  SyntheticCodingAgent,
} from "@featureracer/agents";
import type { FeatureRacerPolicy, IntelligenceSignal } from "@featureracer/core";
import { draftCleanRoomSpec, generateSigningKeyPair, signHandoff } from "@featureracer/handoff";
import { DEFAULT_POLICY } from "@featureracer/policy";

const approvedSignal = JSON.parse(
  readFileSync(
    new URL("../fixtures/intelligence/approved-rate-limit-header.json", import.meta.url),
    "utf8",
  ),
) as IntelligenceSignal;

function makeSignedHandoff(policy: FeatureRacerPolicy = DEFAULT_POLICY) {
  const keys = generateSigningKeyPair();
  const spec = draftCleanRoomSpec(approvedSignal, policy);
  return signHandoff({
    spec,
    approval: {
      actor: "maintainer",
      actorType: "User",
      approvedAt: "2026-12-18T11:00:00.000Z",
    },
    policy,
    privateKeyPem: keys.privateKeyPem,
  });
}

test("paid and external CLI adapters are strictly blocked under DEFAULT_POLICY", async () => {
  const handoff = makeSignedHandoff(DEFAULT_POLICY);
  const registry = new AgentRegistry();
  registry.register(new OpenAICompatibleAdapter());
  registry.register(new AnthropicAdapter());
  registry.register(new ExternalCliAgentAdapter({ cliBinary: "/bin/echo" }));

  const dir = mkdtempSync(join(tmpdir(), "featureracer-agent-block-"));
  try {
    await assert.rejects(
      () =>
        registry.execute("openai-compatible", {
          runId: "run-openai-blocked",
          handoff,
          workspacePath: dir,
          policy: DEFAULT_POLICY,
          timeoutMs: 5000,
        }),
      /AGENT_RUN_DENIED/,
    );

    await assert.rejects(
      () =>
        registry.execute("anthropic", {
          runId: "run-anthropic-blocked",
          handoff,
          workspacePath: dir,
          policy: DEFAULT_POLICY,
          timeoutMs: 5000,
        }),
      /AGENT_RUN_DENIED/,
    );

    await assert.rejects(
      () =>
        registry.execute("external-cli", {
          runId: "run-cli-blocked",
          handoff,
          workspacePath: dir,
          policy: DEFAULT_POLICY,
          timeoutMs: 5000,
        }),
      /AGENT_RUN_DENIED/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("OpenAI-compatible and Anthropic adapters work with mocked fetch when explicitly enabled in policy", async () => {
  const paidPolicy: FeatureRacerPolicy = structuredClone(DEFAULT_POLICY);
  paidPolicy.features.paidModelCalls = true;
  paidPolicy.agents.allowedProviders = ["synthetic", "openai-compatible", "anthropic"];
  paidPolicy.agents.maxBudgetUsd = 1.0;

  const handoff = makeSignedHandoff(paidPolicy);
  const dir = mkdtempSync(join(tmpdir(), "featureracer-agent-mock-"));
  const prevOpenAi = process.env.TEST_OPENAI_KEY;
  const prevAnthropic = process.env.TEST_ANTHROPIC_KEY;
  process.env.TEST_OPENAI_KEY = "sk-test-fake-openai-key-123456";
  process.env.TEST_ANTHROPIC_KEY = "sk-ant-test-fake-key-123456";

  try {
    const openaiAdapter = new OpenAICompatibleAdapter({
      apiKeyEnvVar: "TEST_OPENAI_KEY",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    summary: "Mock OpenAI implementation",
                    files: [{ path: "src/mock-openai.js", content: "export const ok = 1;\n" }],
                  }),
                },
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });

    const anthropicAdapter = new AnthropicAdapter({
      apiKeyEnvVar: "TEST_ANTHROPIC_KEY",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  summary: "Mock Anthropic implementation",
                  files: [{ path: "src/mock-anthropic.js", content: "export const ok = 2;\n" }],
                }),
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });

    const registry = new AgentRegistry();
    registry.register(openaiAdapter);
    registry.register(anthropicAdapter);

    const r1 = await registry.execute("openai-compatible", {
      runId: "run-mock-oai",
      handoff,
      workspacePath: dir,
      policy: paidPolicy,
      timeoutMs: 5000,
    });
    assert.deepEqual(r1.changedFiles, ["src/mock-openai.js"]);

    const r2 = await registry.execute("anthropic", {
      runId: "run-mock-ant",
      handoff,
      workspacePath: dir,
      policy: paidPolicy,
      timeoutMs: 5000,
    });
    assert.deepEqual(r2.changedFiles, ["src/mock-anthropic.js"]);
  } finally {
    if (prevOpenAi === undefined) delete process.env.TEST_OPENAI_KEY;
    else process.env.TEST_OPENAI_KEY = prevOpenAi;
    if (prevAnthropic === undefined) delete process.env.TEST_ANTHROPIC_KEY;
    else process.env.TEST_ANTHROPIC_KEY = prevAnthropic;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("ExternalCliAgentAdapter strips secret env vars and SyntheticCodingAgent executes offline", async () => {
  const prevSecret = process.env.GITHUB_TOKEN;
  process.env.GITHUB_TOKEN = "ghp_secretValueThatMustNeverLeak1234";
  const dir = mkdtempSync(join(tmpdir(), "featureracer-cli-agent-"));

  try {
    const sanitized = buildCliSanitizedEnv();
    assert.equal(sanitized.GITHUB_TOKEN, undefined);

    const scriptPath = join(dir, "mock-cli-agent.mjs");
    writeFileSync(
      scriptPath,
      `#!/usr/bin/env node
if (process.env.GITHUB_TOKEN) {
  process.exit(9);
}
console.log(JSON.stringify({ summary: "CLI agent finished", changedFiles: ["src/cli-out.js"] }));
`,
      "utf8",
    );
    chmodSync(scriptPath, 0o755);

    const cliPolicy: FeatureRacerPolicy = structuredClone(DEFAULT_POLICY);
    cliPolicy.features.externalCliAgents = true;
    cliPolicy.agents.allowedProviders = ["synthetic", "external-cli"];
    cliPolicy.agents.allowedCliBinaries = [scriptPath];

    const handoff = makeSignedHandoff(cliPolicy);
    const registry = new AgentRegistry();
    registry.register(new SyntheticCodingAgent());
    registry.register(new ExternalCliAgentAdapter({ cliBinary: scriptPath }));

    const cliResult = await registry.execute("external-cli", {
      runId: "run-cli-ok",
      handoff,
      workspacePath: dir,
      policy: cliPolicy,
      timeoutMs: 5000,
    });
    assert.deepEqual(cliResult.changedFiles, ["src/cli-out.js"]);
  } finally {
    if (prevSecret === undefined) delete process.env.GITHUB_TOKEN;
    else process.env.GITHUB_TOKEN = prevSecret;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("SyntheticCodingAgent implements src/tool-approval.js with passing node:test suite", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "featureracer-tool-approval-"));
  try {
    writeFileSync(join(workDir, "package.json"), JSON.stringify({ type: "module" }), "utf8");
    const signal: IntelligenceSignal = {
      schemaVersion: "1.0.0",
      intelId: "intel-tool-approval",
      sourceKind: "synthetic_fixture",
      sourceLabel: "synthetic-test",
      collectedAt: "2026-12-18T12:00:00.000Z",
      title: "Request-scoped tool approval store",
      problemStatement: "Tool permission grants should be isolated per request and tool.",
      desiredCapabilities: [
        "Support allow-for-request, deny, and ask default states scoped per requestId and toolName",
      ],
      targetModuleHint: "src/tool-approval.js",
    };

    const keys = generateSigningKeyPair();
    const spec = draftCleanRoomSpec(signal, DEFAULT_POLICY);
    const handoff = signHandoff({
      spec,
      approval: {
        actor: "maintainer",
        actorType: "User",
        approvedAt: "2026-12-18T12:00:00.000Z",
      },
      policy: DEFAULT_POLICY,
      privateKeyPem: keys.privateKeyPem,
    });

    const registry = new AgentRegistry();
    registry.register(new SyntheticCodingAgent());
    const result = await registry.execute("synthetic", {
      runId: "run-tool-approval-test",
      handoff,
      workspacePath: workDir,
      policy: DEFAULT_POLICY,
      timeoutMs: 5000,
    });
    assert.ok(result.changedFiles.includes("src/tool-approval.js"));
    assert.ok(result.changedFiles.includes("test/tool-approval.test.js"));

    // Create src/index.js export if missing so test/tool-approval.test.js resolves ../src/index.js
    writeFileSync(
      join(workDir, "src", "index.js"),
      'export { createRequestApprovalStore } from "./tool-approval.js";\n',
      "utf8",
    );
    execFileSync(process.execPath, ["--test", join(workDir, "test", "tool-approval.test.js")], {
      cwd: workDir,
      encoding: "utf8",
      env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR },
    });
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("SyntheticCodingAgent implements runtime templates cleanly", async () => {
  const cases = [
    {
      intelId: "intel-schedule-store",
      title: "Scheduled workflow registry",
      targetModule: "src/schedule-store.js",
      exportLine: 'export { createScheduleStore } from "./schedule-store.js";',
      testPath: "test/schedule-store.test.js",
    },
    {
      intelId: "intel-context-monitor",
      title: "Per-agent context window monitor",
      targetModule: "src/context-monitor.js",
      exportLine: 'export { createContextMonitor } from "./context-monitor.js";',
      testPath: "test/context-monitor.test.js",
    },
    {
      intelId: "intel-provider-registry",
      title: "Local and custom provider registry",
      targetModule: "src/provider-registry.js",
      exportLine: 'export { createProviderRegistry } from "./provider-registry.js";',
      testPath: "test/provider-registry.test.js",
    },
    {
      intelId: "intel-event-routine-bus",
      title: "Event routine dispatch bus",
      targetModule: "src/event-routine-bus.js",
      exportLine: 'export { createEventRoutineBus } from "./event-routine-bus.js";',
      testPath: "test/event-routine-bus.test.js",
    },
    {
      intelId: "intel-scoped-token-store",
      title: "Scoped API token store",
      targetModule: "src/scoped-token-store.js",
      exportLine: 'export { createScopedTokenStore } from "./scoped-token-store.js";',
      testPath: "test/scoped-token-store.test.js",
    },
  ];

  const workDir = mkdtempSync(join(tmpdir(), "featureracer-runtime-templates-"));
  try {
    writeFileSync(join(workDir, "package.json"), JSON.stringify({ type: "module" }), "utf8");
    const keys = generateSigningKeyPair();
    const registry = new AgentRegistry();
    registry.register(new SyntheticCodingAgent());

    for (const item of cases) {
      const signal: IntelligenceSignal = {
        schemaVersion: "1.0.0",
        intelId: item.intelId,
        sourceKind: "synthetic_fixture",
        sourceLabel: "synthetic-runtime-test",
        collectedAt: "2026-12-18T12:00:00.000Z",
        title: item.title,
        problemStatement: "Provide standalone local-first runtime module.",
        desiredCapabilities: ["Implement deterministic validation and unit tests"],
        targetModuleHint: item.targetModule,
      };
      const spec = draftCleanRoomSpec(signal, DEFAULT_POLICY);
      const handoff = signHandoff({
        spec,
        approval: {
          actor: "maintainer",
          actorType: "User",
          approvedAt: "2026-12-18T12:00:00.000Z",
        },
        policy: DEFAULT_POLICY,
        privateKeyPem: keys.privateKeyPem,
      });
      const result = await registry.execute("synthetic", {
        runId: `run-${item.intelId}`,
        handoff,
        workspacePath: workDir,
        policy: DEFAULT_POLICY,
        timeoutMs: 5000,
      });
      assert.ok(result.changedFiles.includes(item.targetModule));
      assert.ok(result.changedFiles.includes(item.testPath));
    }

    writeFileSync(
      join(workDir, "src", "index.js"),
      `${cases.map((c) => c.exportLine).join("\n")}\n`,
      "utf8",
    );
    execFileSync(process.execPath, ["--test", ...cases.map((c) => join(workDir, c.testPath))], {
      cwd: workDir,
      encoding: "utf8",
      env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR },
    });
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
