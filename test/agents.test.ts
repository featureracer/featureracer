import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  AgentRegistry,
  AnthropicAdapter,
  buildCliSanitizedEnv,
  buildModelProfileCatalog,
  collectWorkspaceContext,
  ExternalCliAgentAdapter,
  extractPriorityExcerptPaths,
  OpenAICompatibleAdapter,
  SyntheticCodingAgent,
  selectModelProfile,
} from "@featureracer/agents";
import type { FeatureRacerPolicy, IntelligenceSignal } from "@featureracer/core";
import { draftCleanRoomSpec, generateSigningKeyPair, signHandoff } from "@featureracer/handoff";
import { DEFAULT_POLICY } from "@featureracer/policy";
import { FeatureRacerPipeline } from "@featureracer/runner";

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

test("model profiles, multi-turn LLM self-repair within budget, and Rust module generation work cleanly", async () => {
  // 1. Model profile catalog validation
  const catalog = buildModelProfileCatalog({
    fast: { provider: "openai-compatible", model: "gpt-4.1-mini", secretEnvVar: "OPENAI_API_KEY" },
    reasoning: {
      provider: "anthropic",
      model: "claude-sonnet-4-5",
      secretEnvVar: "ANTHROPIC_API_KEY",
    },
  });
  assert.equal(selectModelProfile(catalog, "fast").provider, "openai-compatible");
  assert.equal(selectModelProfile(catalog).provider, "synthetic");
  assert.throws(
    () =>
      buildModelProfileCatalog({
        BAD_NAME: { provider: "synthetic", model: "x" },
      }),
    /Invalid or duplicate model profile/,
  );

  // 2. Multi-turn LLM test-driven self-repair loop inside FeatureRacerPipeline
  const repairPolicy = structuredClone(DEFAULT_POLICY);
  repairPolicy.features.paidModelCalls = true;
  repairPolicy.agents.allowedProviders = ["synthetic", "openai-compatible"];
  repairPolicy.agents.maxBudgetUsd = 0.25;
  repairPolicy.verification.requiredChecks = [["node", "--test"]];

  const keys = generateSigningKeyPair();
  repairPolicy.approvals.trustedKeyIds = [keys.keyId];
  const prevOpenAiKey = process.env.OPENAI_API_KEY;
  process.env.OPENAI_API_KEY = "sk-test-repair-key-123456";

  const repairRepo = mkdtempSync(join(tmpdir(), "featureracer-llm-repair-repo-"));
  const cargoTargetDir = join(tmpdir(), "featureracer-rust-test-target");
  try {
    writeFileSync(join(repairRepo, "package.json"), '{"type":"module"}\n', "utf8");
    let turnCount = 0;
    const repairAdapter = new OpenAICompatibleAdapter({
      estimatedCostUsd: 0.05,
      fetchImpl: async (_url, init) => {
        turnCount += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          messages: Array<{ content: string }>;
        };
        if (turnCount === 1) {
          return new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    content: [
                      "```json",
                      JSON.stringify({
                        summary: "Turn 1 buggy draft",
                        files: [
                          {
                            path: "src/calc.js",
                            content: "export function add(a, b) { return a - b; }\n",
                          },
                          {
                            path: "test/calc.test.js",
                            content:
                              'import assert from "node:assert/strict";\nimport test from "node:test";\nimport { add } from "../src/calc.js";\ntest("add", () => assert.equal(add(2, 3), 5));\n',
                          },
                        ],
                      }),
                      "```",
                    ].join("\n"),
                  },
                },
              ],
            }),
            { status: 200 },
          );
        }
        const userPayload = JSON.parse(body.messages[1]?.content ?? "{}") as {
          repairContext?: { attempt: number };
        };
        assert.equal(userPayload.repairContext?.attempt, 1);
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    summary: "Turn 2 repaired draft",
                    files: [
                      {
                        path: "src/calc.js",
                        content: "export function add(a, b) { return a + b; }\n",
                      },
                    ],
                  }),
                },
              },
            ],
          }),
          { status: 200 },
        );
      },
    });

    const registry = new AgentRegistry();
    registry.register(repairAdapter);
    const pipeline = new FeatureRacerPipeline({ policy: repairPolicy });
    const signal: IntelligenceSignal = {
      schemaVersion: "1.0.0",
      intelId: "intel-llm-repair-test",
      sourceKind: "synthetic_fixture",
      sourceLabel: "repair-fixture",
      collectedAt: "2026-12-18T12:00:00.000Z",
      title: "Add calculator helper",
      problemStatement: "Provide an addition helper verified by unit tests.",
      desiredCapabilities: ["Return sum of two numbers"],
      targetModuleHint: "src/calc.js",
    };
    const { spec, handoff, execution } = await pipeline.runAutomated({
      signals: [signal],
      targetRepoPath: repairRepo,
      signingKeys: keys,
      provider: "openai-compatible",
      registry,
    });
    assert.equal(spec.targetModule, "src/calc.js");
    assert.equal(turnCount, 2);
    assert.equal(execution.verificationReceipt.passed, true);
    assert.equal(execution.agentResult.estimatedCostUsd, 0.1);
    assert.ok(handoff.handoffId.length > 0);

    // 3. SyntheticCodingAgent Rust module generation + cargo test inside a clean temp Cargo crate
    const rustDir = mkdtempSync(join(tmpdir(), "featureracer-rust-synth-"));
    try {
      mkdirSync(join(rustDir, "src"), { recursive: true });
      writeFileSync(
        join(rustDir, "Cargo.toml"),
        '[package]\nname = "lhb_synth_check"\nversion = "0.1.0"\nedition = "2021"\n',
        "utf8",
      );
      writeFileSync(join(rustDir, "src", "lib.rs"), "pub fn ready() -> bool { true }\n", "utf8");

      const rustSignal: IntelligenceSignal = {
        schemaVersion: "1.0.0",
        intelId: "intel-rust-module-test",
        sourceKind: "public_docs",
        sourceLabel: "public-release-notes",
        collectedAt: "2026-12-18T12:00:00.000Z",
        title: "Add request scoped tool approval",
        problemStatement: "Provide a clean Rust behavioral contract for tool approval scoping.",
        desiredCapabilities: ["Scope grants per request", "Expose summary metadata"],
        targetModuleHint: "src/request_scoped_approval.rs",
      };
      const rustSpec = draftCleanRoomSpec(rustSignal, DEFAULT_POLICY);
      const rustHandoff = signHandoff({
        spec: rustSpec,
        approval: {
          actor: "maintainer",
          actorType: "User",
          approvedAt: "2026-12-18T12:00:00.000Z",
        },
        policy: DEFAULT_POLICY,
        privateKeyPem: keys.privateKeyPem,
      });
      const rustRes = await new SyntheticCodingAgent().execute({
        runId: "run-rust-synth",
        handoff: rustHandoff,
        workspacePath: rustDir,
        policy: DEFAULT_POLICY,
        timeoutMs: 5000,
      });
      assert.ok(rustRes.changedFiles.includes("src/request_scoped_approval.rs"));
      assert.ok(rustRes.changedFiles.includes("src/lib.rs"));

      execFileSync("cargo", ["test"], {
        cwd: rustDir,
        encoding: "utf8",
        env: {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          TMPDIR: process.env.TMPDIR,
          CARGO_HOME: process.env.CARGO_HOME,
          RUSTUP_HOME: process.env.RUSTUP_HOME,
          CARGO_TARGET_DIR: cargoTargetDir,
        },
      });
    } finally {
      rmSync(rustDir, { recursive: true, force: true });
    }
  } finally {
    if (prevOpenAiKey === undefined) {
      delete process.env.OPENAI_API_KEY;
    } else {
      process.env.OPENAI_API_KEY = prevOpenAiKey;
    }
    rmSync(repairRepo, { recursive: true, force: true });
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

test("model profiles, multi-turn LLM self-repair within budget, and Rust module generation work cleanly", async () => {
  // 1. Model profile catalog validation
  const catalog = buildModelProfileCatalog({
    fast: { provider: "openai-compatible", model: "gpt-4.1-mini", secretEnvVar: "OPENAI_API_KEY" },
    reasoning: {
      provider: "anthropic",
      model: "claude-sonnet-4-5",
      secretEnvVar: "ANTHROPIC_API_KEY",
    },
  });
  assert.equal(selectModelProfile(catalog, "fast").provider, "openai-compatible");
  assert.equal(selectModelProfile(catalog).provider, "synthetic");
  assert.throws(
    () =>
      buildModelProfileCatalog({
        BAD_NAME: { provider: "synthetic", model: "x" },
      }),
    /Invalid or duplicate model profile/,
  );

  // 2. Multi-turn LLM test-driven self-repair loop inside FeatureRacerPipeline
  const repairPolicy = structuredClone(DEFAULT_POLICY);
  repairPolicy.features.paidModelCalls = true;
  repairPolicy.agents.allowedProviders = ["synthetic", "openai-compatible"];
  repairPolicy.agents.maxBudgetUsd = 0.25;
  repairPolicy.verification.requiredChecks = [["node", "--test"]];

  const keys = generateSigningKeyPair();
  repairPolicy.approvals.trustedKeyIds = [keys.keyId];
  const prevOpenAiKey = process.env.OPENAI_API_KEY;
  process.env.OPENAI_API_KEY = "sk-test-repair-key-123456";

  const repairRepo = mkdtempSync(join(tmpdir(), "featureracer-llm-repair-repo-"));
  const cargoTargetDir = join(tmpdir(), "featureracer-rust-test-target");
  try {
    writeFileSync(join(repairRepo, "package.json"), '{"type":"module"}\n', "utf8");
    let turnCount = 0;
    const repairAdapter = new OpenAICompatibleAdapter({
      estimatedCostUsd: 0.05,
      fetchImpl: async (_url, init) => {
        turnCount += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          messages: Array<{ content: string }>;
        };
        if (turnCount === 1) {
          return new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    content: [
                      "```json",
                      JSON.stringify({
                        summary: "Turn 1 buggy draft",
                        files: [
                          {
                            path: "src/calc.js",
                            content: "export function add(a, b) { return a - b; }\n",
                          },
                          {
                            path: "test/calc.test.js",
                            content:
                              'import assert from "node:assert/strict";\nimport test from "node:test";\nimport { add } from "../src/calc.js";\ntest("add", () => assert.equal(add(2, 3), 5));\n',
                          },
                        ],
                      }),
                      "```",
                    ].join("\n"),
                  },
                },
              ],
            }),
            { status: 200 },
          );
        }
        const userPayload = JSON.parse(body.messages[1]?.content ?? "{}") as {
          repairContext?: { attempt: number };
        };
        assert.equal(userPayload.repairContext?.attempt, 1);
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    summary: "Turn 2 repaired draft",
                    files: [
                      {
                        path: "src/calc.js",
                        content: "export function add(a, b) { return a + b; }\n",
                      },
                    ],
                  }),
                },
              },
            ],
          }),
          { status: 200 },
        );
      },
    });

    const registry = new AgentRegistry();
    registry.register(repairAdapter);
    const pipeline = new FeatureRacerPipeline({ policy: repairPolicy });
    const signal: IntelligenceSignal = {
      schemaVersion: "1.0.0",
      intelId: "intel-llm-repair-test",
      sourceKind: "synthetic_fixture",
      sourceLabel: "repair-fixture",
      collectedAt: "2026-12-18T12:00:00.000Z",
      title: "Add calculator helper",
      problemStatement: "Provide an addition helper verified by unit tests.",
      desiredCapabilities: ["Return sum of two numbers"],
      targetModuleHint: "src/calc.js",
    };
    const { spec, handoff, execution } = await pipeline.runAutomated({
      signals: [signal],
      targetRepoPath: repairRepo,
      signingKeys: keys,
      provider: "openai-compatible",
      registry,
    });
    assert.equal(spec.targetModule, "src/calc.js");
    assert.equal(turnCount, 2);
    assert.equal(execution.verificationReceipt.passed, true);
    assert.equal(execution.agentResult.estimatedCostUsd, 0.1);
    assert.ok(handoff.handoffId.length > 0);

    // 3. SyntheticCodingAgent Rust module generation + cargo test inside a clean temp Cargo crate
    const rustDir = mkdtempSync(join(tmpdir(), "featureracer-rust-synth-"));
    try {
      mkdirSync(join(rustDir, "src"), { recursive: true });
      writeFileSync(
        join(rustDir, "Cargo.toml"),
        '[package]\nname = "lhb_synth_check"\nversion = "0.1.0"\nedition = "2021"\n',
        "utf8",
      );
      writeFileSync(join(rustDir, "src", "lib.rs"), "pub fn ready() -> bool { true }\n", "utf8");

      const rustSignal: IntelligenceSignal = {
        schemaVersion: "1.0.0",
        intelId: "intel-rust-module-test",
        sourceKind: "public_docs",
        sourceLabel: "public-release-notes",
        collectedAt: "2026-12-18T12:00:00.000Z",
        title: "Add request scoped tool approval",
        problemStatement: "Provide a clean Rust behavioral contract for tool approval scoping.",
        desiredCapabilities: ["Scope grants per request", "Expose summary metadata"],
        targetModuleHint: "src/request_scoped_approval.rs",
      };
      const rustSpec = draftCleanRoomSpec(rustSignal, DEFAULT_POLICY);
      const rustHandoff = signHandoff({
        spec: rustSpec,
        approval: {
          actor: "maintainer",
          actorType: "User",
          approvedAt: "2026-12-18T12:00:00.000Z",
        },
        policy: DEFAULT_POLICY,
        privateKeyPem: keys.privateKeyPem,
      });
      const rustRes = await new SyntheticCodingAgent().execute({
        runId: "run-rust-synth",
        handoff: rustHandoff,
        workspacePath: rustDir,
        policy: DEFAULT_POLICY,
        timeoutMs: 5000,
      });
      assert.ok(rustRes.changedFiles.includes("src/request_scoped_approval.rs"));
      assert.ok(rustRes.changedFiles.includes("src/lib.rs"));

      execFileSync("cargo", ["test"], {
        cwd: rustDir,
        encoding: "utf8",
        env: {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          TMPDIR: process.env.TMPDIR,
          CARGO_HOME: process.env.CARGO_HOME,
          RUSTUP_HOME: process.env.RUSTUP_HOME,
          CARGO_TARGET_DIR: cargoTargetDir,
        },
      });
    } finally {
      rmSync(rustDir, { recursive: true, force: true });
    }
  } finally {
    if (prevOpenAiKey === undefined) {
      delete process.env.OPENAI_API_KEY;
    } else {
      process.env.OPENAI_API_KEY = prevOpenAiKey;
    }
    rmSync(repairRepo, { recursive: true, force: true });
  }
});

test("SyntheticCodingAgent bootstraps empty repository as Rust workspace from targetProject defaults", async () => {
  const keys = generateSigningKeyPair();
  const bootstrapDir = mkdtempSync(join(tmpdir(), "fr-rust-bootstrap-"));
  const cargoTargetDir = join(tmpdir(), "featureracer-rust-test-target");
  try {
    const bootPolicy = structuredClone(DEFAULT_POLICY);
    bootPolicy.targetProject = {
      stackResolutionMode: "infer_if_empty",
      languagePreference: ["rust", "go", "typescript", "javascript", "python"],
      formFactors: ["library", "server", "tui"],
      containerized: true,
      autoBootstrapEmptyRepo: true,
    };
    const bootSignal: IntelligenceSignal = {
      schemaVersion: "1.0.0",
      intelId: "intel-bootstrap-workspace-1234abcd",
      sourceKind: "public_docs",
      sourceLabel: "public-release-notes",
      collectedAt: "2026-12-18T12:00:00.000Z",
      title: "Bootstrap clean rust workspace architecture",
      problemStatement:
        "Initialize an empty repository with a self-hostable rust workspace and terminal dashboard.",
      desiredCapabilities: [
        "Scaffold clean rust workspace targeting library, server, tui",
        "Include container build configuration",
      ],
      targetModuleHint: "Cargo.toml",
    };
    const bootSpec = draftCleanRoomSpec(bootSignal, bootPolicy);
    const bootHandoff = signHandoff({
      spec: bootSpec,
      approval: {
        actor: "maintainer",
        actorType: "User",
        approvedAt: "2026-12-18T12:00:00.000Z",
      },
      policy: bootPolicy,
      privateKeyPem: keys.privateKeyPem,
    });
    const bootAgentRes = await new SyntheticCodingAgent().execute({
      runId: "run-rust-bootstrap",
      handoff: bootHandoff,
      workspacePath: bootstrapDir,
      policy: bootPolicy,
      timeoutMs: 5000,
    });
    assert.ok(bootAgentRes.changedFiles.length <= 9);
    assert.ok(bootAgentRes.changedFiles.includes("Cargo.toml"));
    assert.ok(bootAgentRes.changedFiles.includes("crates/app-core/src/lib.rs"));
    assert.ok(bootAgentRes.changedFiles.includes("crates/app-server/src/main.rs"));
    assert.ok(bootAgentRes.changedFiles.includes("crates/app-tui/src/main.rs"));
    assert.ok(bootAgentRes.changedFiles.includes("Dockerfile"));

    execFileSync("cargo", ["test", "--workspace"], {
      cwd: bootstrapDir,
      encoding: "utf8",
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        TMPDIR: process.env.TMPDIR,
        CARGO_HOME: process.env.CARGO_HOME,
        RUSTUP_HOME: process.env.RUSTUP_HOME,
        CARGO_TARGET_DIR: cargoTargetDir,
      },
    });
  } finally {
    rmSync(bootstrapDir, { recursive: true, force: true });
  }
});

test("LLM adapters retry transient 503 responses and fall back to fallbackModel", async () => {
  const paidPolicy: FeatureRacerPolicy = structuredClone(DEFAULT_POLICY);
  paidPolicy.features.paidModelCalls = true;
  paidPolicy.agents.allowedProviders = ["openai-compatible", "anthropic"];
  paidPolicy.agents.maxBudgetUsd = 5;
  const handoff = makeSignedHandoff(paidPolicy);

  const prevOpenAiKey = process.env.OPENAI_API_KEY;
  const prevAnthropicKey = process.env.ANTHROPIC_API_KEY;
  process.env.OPENAI_API_KEY = "sk-test-retry-openai";
  process.env.ANTHROPIC_API_KEY = "sk-ant-test-retry";

  const dir = mkdtempSync(join(tmpdir(), "featureracer-agent-retry-"));
  try {
    // 1. OpenAI-compatible recovers from 503 -> 503 -> 200.
    let retryCalls = 0;
    const retryAdapter = new OpenAICompatibleAdapter({
      model: "primary-model",
      retryBaseDelayMs: 1,
      fetchImpl: async () => {
        retryCalls += 1;
        if (retryCalls < 3) {
          return new Response(JSON.stringify({ error: "busy" }), { status: 503 });
        }
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    summary: "recovered",
                    files: [{ path: "src/recovered.js", content: "export const ok = true;\n" }],
                  }),
                },
              },
            ],
          }),
          { status: 200 },
        );
      },
    });
    const retryRes = await retryAdapter.execute({
      runId: "run-retry-ok",
      handoff,
      workspacePath: dir,
      policy: paidPolicy,
      timeoutMs: 10000,
    });
    assert.equal(retryCalls, 3);
    assert.equal(retryRes.model, "primary-model");

    // 2. OpenAI-compatible falls back to fallbackModel when primary stays 503.
    const seenModels: string[] = [];
    const fallbackAdapter = new OpenAICompatibleAdapter({
      model: "primary-model",
      fallbackModel: "backup-model",
      retryBaseDelayMs: 1,
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as { model?: string };
        seenModels.push(body.model ?? "");
        if (body.model === "primary-model") {
          return new Response(JSON.stringify({ error: "unavailable" }), { status: 503 });
        }
        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    summary: "fallback succeeded",
                    files: [{ path: "src/fallback.js", content: "export const fb = true;\n" }],
                  }),
                },
              },
            ],
          }),
          { status: 200 },
        );
      },
    });
    const fbRes = await fallbackAdapter.execute({
      runId: "run-fallback-ok",
      handoff,
      workspacePath: dir,
      policy: paidPolicy,
      timeoutMs: 10000,
    });
    assert.equal(fbRes.model, "backup-model");
    assert.equal(seenModels.filter((m) => m === "primary-model").length, 4);
    assert.equal(seenModels.at(-1), "backup-model");

    // 3. Anthropic recovers from 503 -> 200.
    let antCalls = 0;
    const antAdapter = new AnthropicAdapter({
      model: "claude-test",
      retryBaseDelayMs: 1,
      fetchImpl: async () => {
        antCalls += 1;
        if (antCalls === 1) {
          return new Response(JSON.stringify({ error: "overloaded" }), { status: 503 });
        }
        return new Response(
          JSON.stringify({
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  summary: "anthropic recovered",
                  files: [{ path: "src/ant.js", content: "export const ant = true;\n" }],
                }),
              },
            ],
          }),
          { status: 200 },
        );
      },
    });
    const antRes = await antAdapter.execute({
      runId: "run-ant-retry",
      handoff,
      workspacePath: dir,
      policy: paidPolicy,
      timeoutMs: 10000,
    });
    assert.equal(antCalls, 2);
    assert.equal(antRes.model, "claude-test");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    if (prevOpenAiKey === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = prevOpenAiKey;
    if (prevAnthropicKey === undefined) delete process.env.ANTHROPIC_API_KEY;
    else process.env.ANTHROPIC_API_KEY = prevAnthropicKey;
  }
});

test("LLM adapters recover from truncated JSON via automatic formatRepair retry", async () => {
  const paidPolicy: FeatureRacerPolicy = structuredClone(DEFAULT_POLICY);
  paidPolicy.features.paidModelCalls = true;
  paidPolicy.agents.allowedProviders = ["openai-compatible", "anthropic"];
  paidPolicy.agents.maxBudgetUsd = 5;
  const handoff = makeSignedHandoff(paidPolicy);

  const prevOpenAiKey = process.env.OPENAI_API_KEY;
  const prevAnthropicKey = process.env.ANTHROPIC_API_KEY;
  process.env.OPENAI_API_KEY = "sk-test-format-openai";
  process.env.ANTHROPIC_API_KEY = "sk-ant-test-format";

  const dir = mkdtempSync(join(tmpdir(), "featureracer-agent-format-"));
  try {
    const oaiBodies: Array<{ messages?: Array<{ role?: string; content?: string }> }> = [];
    const oaiAdapter = new OpenAICompatibleAdapter({
      model: "fmt-model",
      retryBaseDelayMs: 1,
      fetchImpl: async (_url, init) => {
        oaiBodies.push(JSON.parse(String(init?.body ?? "{}")));
        const content =
          oaiBodies.length === 1
            ? '{"summary":"x","files":[{"path":"src/a.js","content":"unterminated'
            : JSON.stringify({
                summary: "repaired openai output",
                files: [{ path: "src/a.js", content: "export const a = 1;\n" }],
              });
        return new Response(JSON.stringify({ choices: [{ message: { content } }] }), {
          status: 200,
        });
      },
    });
    const oaiRes = await oaiAdapter.execute({
      runId: "run-fmt-oai",
      handoff,
      workspacePath: dir,
      policy: paidPolicy,
      timeoutMs: 15000,
    });
    assert.equal(oaiBodies.length, 2);
    assert.ok(oaiBodies[1]?.messages?.[1]?.content?.includes("formatRepair"));
    assert.deepEqual(oaiRes.changedFiles, ["src/a.js"]);

    const antBodies: Array<{ messages?: Array<{ role?: string; content?: string }> }> = [];
    const antAdapter = new AnthropicAdapter({
      model: "claude-fmt",
      retryBaseDelayMs: 1,
      fetchImpl: async (_url, init) => {
        antBodies.push(JSON.parse(String(init?.body ?? "{}")));
        const text =
          antBodies.length === 1
            ? '{"summary":"x","files":[{"path":"src/b.js","content":"unterminated'
            : JSON.stringify({
                summary: "repaired anthropic output",
                files: [{ path: "src/b.js", content: "export const b = 2;\n" }],
              });
        return new Response(JSON.stringify({ content: [{ type: "text", text }] }), { status: 200 });
      },
    });
    const antRes = await antAdapter.execute({
      runId: "run-fmt-ant",
      handoff,
      workspacePath: dir,
      policy: paidPolicy,
      timeoutMs: 15000,
    });
    assert.equal(antBodies.length, 2);
    assert.ok(antBodies[1]?.messages?.[0]?.content?.includes("formatRepair"));
    assert.deepEqual(antRes.changedFiles, ["src/b.js"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    if (prevOpenAiKey === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = prevOpenAiKey;
    if (prevAnthropicKey === undefined) delete process.env.ANTHROPIC_API_KEY;
    else process.env.ANTHROPIC_API_KEY = prevAnthropicKey;
  }
});

test("collectWorkspaceContext prioritizes target module and failing files from repairContext", () => {
  const dir = mkdtempSync(join(tmpdir(), "featureracer-priority-ctx-"));
  try {
    mkdirSync(join(dir, "crates", "app-core", "src"), { recursive: true });
    const failingPath = "crates/app-core/src/custom_guard.rs";
    const targetModule = "crates/app-core/src/target_mod.rs";
    writeFileSync(join(dir, failingPath), "pub struct Guard { pub ok: bool }\n", "utf8");
    writeFileSync(join(dir, targetModule), "pub fn run() -> bool { true }\n", "utf8");

    const policy = structuredClone(DEFAULT_POLICY);
    const keys = generateSigningKeyPair();
    const spec = draftCleanRoomSpec(approvedSignal, policy);
    spec.targetModule = targetModule;
    const handoff = signHandoff({
      spec,
      approval: {
        actor: "featureracer-automation",
        actorType: "Automation",
        approvedAt: "2026-12-19T11:00:00.000Z",
      },
      policy,
      privateKeyPem: keys.privateKeyPem,
    });

    const priority = extractPriorityExcerptPaths({
      runId: "r-prio",
      handoff,
      workspacePath: dir,
      policy,
      timeoutMs: 10000,
      repairContext: {
        attempt: 1,
        previousSummary: "draft",
        failedChecks: [
          {
            command: ["cargo", "test"],
            exitCode: 101,
            outputSnippet:
              "error: expected `,`\n --> crates/app-core/src/custom_guard.rs:1:20\n --> .env:1:1\n --> ../outside.rs:1:1",
          },
        ],
        violations: ["Check failed"],
      },
    });
    assert.deepEqual(priority, [targetModule, failingPath]);
    const ctx = collectWorkspaceContext(dir, priority);
    assert.ok(ctx.excerpts[failingPath]?.includes("pub struct Guard"));
    assert.ok(ctx.excerpts[targetModule]?.includes("pub fn run"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
