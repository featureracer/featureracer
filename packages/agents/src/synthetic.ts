import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { type AgentResult, isProtectedPath } from "@featureracer/core";
import {
  type AgentExecutionRequest,
  type CodingAgentAdapter,
  loadAgentPrompt,
} from "./contract.ts";

function safeWorkspaceTarget(workspacePath: string, relativePath: string): string {
  if (isProtectedPath(relativePath)) {
    throw new Error(`Refusing protected target path "${relativePath}".`);
  }
  const absRoot = resolve(workspacePath);
  const absTarget = resolve(absRoot, relativePath);
  if (!absTarget.startsWith(`${absRoot}/`)) {
    throw new Error(`Target path escapes workspace: "${relativePath}".`);
  }
  return absTarget;
}

const RATE_LIMIT_MODULE_SOURCE = `/**
 * Formats standardized HTTP RateLimit and Retry-After response headers
 * from validated integer quota parameters.
 *
 * @param {{ limit: number; remaining: number; resetSeconds: number }} quota
 * @returns {Record<string, string>}
 */
export function buildRateLimitHeaders(quota) {
  if (!quota || typeof quota !== "object" || Array.isArray(quota)) {
    throw new TypeError("quota must be a plain object");
  }
  const { limit, remaining, resetSeconds } = quota;
  if (!Number.isInteger(limit) || limit < 0) {
    throw new RangeError("limit must be a non-negative integer");
  }
  if (!Number.isInteger(remaining) || remaining < 0 || remaining > limit) {
    throw new RangeError("remaining must be an integer between 0 and limit");
  }
  if (!Number.isInteger(resetSeconds) || resetSeconds < 0) {
    throw new RangeError("resetSeconds must be a non-negative integer");
  }

  /** @type {Record<string, string>} */
  const headers = {
    "ratelimit-limit": String(limit),
    "ratelimit-remaining": String(remaining),
    "ratelimit-reset": String(resetSeconds),
  };

  if (remaining === 0) {
    headers["retry-after"] = String(resetSeconds);
  }

  return Object.freeze(headers);
}
`;

const RATE_LIMIT_TEST_SOURCE = `import assert from "node:assert/strict";
import test from "node:test";
import { buildRateLimitHeaders } from "../src/index.js";

test("buildRateLimitHeaders emits standardized headers when quota remains", () => {
  const headers = buildRateLimitHeaders({ limit: 100, remaining: 42, resetSeconds: 30 });
  assert.deepEqual(headers, {
    "ratelimit-limit": "100",
    "ratelimit-remaining": "42",
    "ratelimit-reset": "30",
  });
  assert.equal("retry-after" in headers, false);
  assert.equal(Object.isFrozen(headers), true);
});

test("buildRateLimitHeaders adds Retry-After when remaining reaches zero", () => {
  const headers = buildRateLimitHeaders({ limit: 60, remaining: 0, resetSeconds: 17 });
  assert.deepEqual(headers, {
    "ratelimit-limit": "60",
    "ratelimit-remaining": "0",
    "ratelimit-reset": "17",
    "retry-after": "17",
  });
});

test("buildRateLimitHeaders validates non-negative integers and bounds", () => {
  assert.throws(() => buildRateLimitHeaders(null), TypeError);
  assert.throws(() => buildRateLimitHeaders({ limit: -1, remaining: 0, resetSeconds: 5 }), RangeError);
  assert.throws(() => buildRateLimitHeaders({ limit: 10, remaining: 11, resetSeconds: 5 }), RangeError);
  assert.throws(() => buildRateLimitHeaders({ limit: 10, remaining: 1, resetSeconds: 1.5 }), RangeError);
});
`;

const TOOL_APPROVAL_MODULE_SOURCE = `/**
 * Manages request-scoped tool authorization decisions without leaking permissions
 * across distinct request IDs or tool names.
 */
export function createRequestApprovalStore() {
  /** @type {Map<string, Map<string, "allow-for-request" | "deny">>} */
  const store = new Map();

  function assertNonEmptyString(value, label) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new TypeError(\`\${label} must be a non-empty string\`);
    }
    return value.trim();
  }

  function setDecision(requestId, toolName, decision) {
    const reqKey = assertNonEmptyString(requestId, "requestId");
    const toolKey = assertNonEmptyString(toolName, "toolName");
    let entries = store.get(reqKey);
    if (!entries) {
      entries = new Map();
      store.set(reqKey, entries);
    }
    entries.set(toolKey, decision);
  }

  return {
    allowForRequest(requestId, toolName) {
      setDecision(requestId, toolName, "allow-for-request");
    },

    denyForRequest(requestId, toolName) {
      setDecision(requestId, toolName, "deny");
    },

    checkApproval(requestId, toolName) {
      const reqKey = assertNonEmptyString(requestId, "requestId");
      const toolKey = assertNonEmptyString(toolName, "toolName");
      return store.get(reqKey)?.get(toolKey) ?? "ask";
    },

    clearRequest(requestId) {
      const reqKey = assertNonEmptyString(requestId, "requestId");
      store.delete(reqKey);
    },
  };
}
`;

const TOOL_APPROVAL_TEST_SOURCE = `import assert from "node:assert/strict";
import test from "node:test";
import { createRequestApprovalStore } from "../src/index.js";

test("createRequestApprovalStore defaults to ask and scopes grants per request and tool", () => {
  const approvals = createRequestApprovalStore();
  assert.equal(approvals.checkApproval("req-1", "fs.write"), "ask");

  approvals.allowForRequest("req-1", "fs.write");
  assert.equal(approvals.checkApproval("req-1", "fs.write"), "allow-for-request");
  assert.equal(approvals.checkApproval("req-1", "net.fetch"), "ask");
  assert.equal(approvals.checkApproval("req-2", "fs.write"), "ask");
});

test("createRequestApprovalStore supports deny overrides and request cleanup", () => {
  const approvals = createRequestApprovalStore();
  approvals.allowForRequest("req-9", "shell.exec");
  approvals.denyForRequest("req-9", "shell.exec");
  assert.equal(approvals.checkApproval("req-9", "shell.exec"), "deny");

  approvals.clearRequest("req-9");
  assert.equal(approvals.checkApproval("req-9", "shell.exec"), "ask");
});

test("createRequestApprovalStore rejects invalid identifiers", () => {
  const approvals = createRequestApprovalStore();
  assert.throws(() => approvals.allowForRequest("", "fs.write"), TypeError);
  assert.throws(() => approvals.checkApproval("req-1", "   "), TypeError);
  assert.throws(() => approvals.clearRequest(null), TypeError);
});
`;

const SCHEDULE_STORE_MODULE_SOURCE = `/**
 * Manages named scheduled workflow entries with strict 5-field cron validation.
 */
export function createScheduleStore() {
  /** @type {Map<string, { id: string; name: string; cron: string; task: string; enabled: boolean }>} */
  const entries = new Map();
  const CRON_FIELD_RE = /^[\\w*/,?-]+$/;

  function assertNonEmptyString(value, label) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new TypeError(\`\${label} must be a non-empty string\`);
    }
    return value.trim();
  }

  function validateCron(expr) {
    const cleaned = assertNonEmptyString(expr, "cron");
    const fields = cleaned.split(/\\s+/);
    if (fields.length !== 5 || fields.some((field) => !CRON_FIELD_RE.test(field))) {
      throw new RangeError("cron must contain 5 whitespace-separated cron fields");
    }
    return fields.join(" ");
  }

  function cloneEntry(entry) {
    return Object.freeze({ ...entry });
  }

  return {
    register(input) {
      if (!input || typeof input !== "object" || Array.isArray(input)) {
        throw new TypeError("schedule entry must be an object");
      }
      const id = assertNonEmptyString(input.id, "id");
      const name = assertNonEmptyString(input.name, "name");
      const cron = validateCron(input.cron);
      const task = assertNonEmptyString(input.task, "task");
      const enabled = input.enabled === undefined ? true : Boolean(input.enabled);
      const record = { id, name, cron, task, enabled };
      entries.set(id, record);
      return cloneEntry(record);
    },

    get(id) {
      const key = assertNonEmptyString(id, "id");
      const found = entries.get(key);
      return found ? cloneEntry(found) : null;
    },

    list() {
      return [...entries.values()].map(cloneEntry);
    },

    setEnabled(id, enabled) {
      const key = assertNonEmptyString(id, "id");
      const existing = entries.get(key);
      if (!existing) return false;
      entries.set(key, { ...existing, enabled: Boolean(enabled) });
      return true;
    },

    remove(id) {
      const key = assertNonEmptyString(id, "id");
      return entries.delete(key);
    },
  };
}
`;

const SCHEDULE_STORE_TEST_SOURCE = `import assert from "node:assert/strict";
import test from "node:test";
import { createScheduleStore } from "../src/index.js";

test("createScheduleStore registers, lists, toggles, and removes immutable entries", () => {
  const store = createScheduleStore();
  const created = store.register({
    id: "nightly-sync",
    name: "Nightly summary",
    cron: "0 2 * * *",
    task: "summarize",
  });
  assert.equal(created.enabled, true);
  assert.equal(Object.isFrozen(created), true);

  assert.equal(store.setEnabled("nightly-sync", false), true);
  assert.equal(store.get("nightly-sync")?.enabled, false);
  assert.equal(store.list().length, 1);

  assert.equal(store.remove("nightly-sync"), true);
  assert.equal(store.get("nightly-sync"), null);
  assert.equal(store.setEnabled("missing", true), false);
});

test("createScheduleStore rejects invalid cron expressions and identifiers", () => {
  const store = createScheduleStore();
  assert.throws(
    () => store.register({ id: "bad", name: "Bad", cron: "* * *", task: "noop" }),
    RangeError,
  );
  assert.throws(
    () => store.register({ id: "", name: "Bad", cron: "0 * * * *", task: "noop" }),
    TypeError,
  );
});
`;

const CONTEXT_MONITOR_MODULE_SOURCE = `/**
 * Tracks cumulative session token usage and determines compaction thresholds.
 * @param {{ maxTokens: number; warnRatio?: number; compactRatio?: number }} config
 */
export function createContextMonitor(config) {
  if (!config || typeof config !== "object" || Array.isArray(config)) {
    throw new TypeError("config must be a plain object");
  }
  const { maxTokens, warnRatio = 0.75, compactRatio = 0.9 } = config;
  if (!Number.isInteger(maxTokens) || maxTokens <= 0) {
    throw new RangeError("maxTokens must be a positive integer");
  }
  if (
    typeof warnRatio !== "number" ||
    typeof compactRatio !== "number" ||
    !Number.isFinite(warnRatio) ||
    !Number.isFinite(compactRatio) ||
    warnRatio <= 0 ||
    compactRatio <= warnRatio ||
    compactRatio > 1
  ) {
    throw new RangeError("ratios must satisfy 0 < warnRatio < compactRatio <= 1");
  }

  let usedTokens = 0;

  function computeStatus() {
    const ratio = usedTokens / maxTokens;
    const state =
      ratio >= compactRatio ? "compact_required" : ratio >= warnRatio ? "warn" : "ok";
    return Object.freeze({
      usedTokens,
      maxTokens,
      ratio,
      state,
    });
  }

  return {
    recordUsage(tokens) {
      if (!Number.isInteger(tokens) || tokens < 0) {
        throw new RangeError("tokens must be a non-negative integer");
      }
      usedTokens += tokens;
      return computeStatus();
    },

    getStatus() {
      return computeStatus();
    },

    markCompacted(newUsedTokens) {
      if (!Number.isInteger(newUsedTokens) || newUsedTokens < 0 || newUsedTokens > maxTokens) {
        throw new RangeError("newUsedTokens must be an integer between 0 and maxTokens");
      }
      usedTokens = newUsedTokens;
      return computeStatus();
    },

    reset() {
      usedTokens = 0;
      return computeStatus();
    },
  };
}
`;

const CONTEXT_MONITOR_TEST_SOURCE = `import assert from "node:assert/strict";
import test from "node:test";
import { createContextMonitor } from "../src/index.js";

test("createContextMonitor transitions across ok, warn, compact_required, and markCompacted", () => {
  const monitor = createContextMonitor({ maxTokens: 1000, warnRatio: 0.7, compactRatio: 0.9 });
  assert.equal(monitor.getStatus().state, "ok");

  assert.equal(monitor.recordUsage(700).state, "warn");
  assert.equal(monitor.recordUsage(200).state, "compact_required");
  assert.equal(monitor.markCompacted(250).state, "ok");
  assert.equal(monitor.reset().usedTokens, 0);
});

test("createContextMonitor validates config and usage bounds", () => {
  assert.throws(() => createContextMonitor(null), TypeError);
  assert.throws(() => createContextMonitor({ maxTokens: 0 }), RangeError);
  assert.throws(
    () => createContextMonitor({ maxTokens: 100, warnRatio: 0.9, compactRatio: 0.8 }),
    RangeError,
  );
  const monitor = createContextMonitor({ maxTokens: 500 });
  assert.throws(() => monitor.recordUsage(-5), RangeError);
});
`;

const PROVIDER_REGISTRY_MODULE_SOURCE = `/**
 * Manages safe model endpoint registrations permitting only HTTPS or localhost HTTP.
 */
export function createProviderRegistry() {
  /** @type {Map<string, { id: string; baseUrl: string; model: string; localOnly: boolean }>} */
  const providers = new Map();
  const LOCAL_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

  function assertNonEmptyString(value, label) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new TypeError(\`\${label} must be a non-empty string\`);
    }
    return value.trim();
  }

  function validateEndpointUrl(rawUrl) {
    const text = assertNonEmptyString(rawUrl, "baseUrl");
    let parsed;
    try {
      parsed = new URL(text);
    } catch {
      throw new TypeError("baseUrl must be a valid URL");
    }
    if (parsed.username || parsed.password) {
      throw new TypeError("baseUrl must not embed credentials");
    }
    if (parsed.protocol === "https:") {
      return parsed.toString().replace(/\\/+$/, "");
    }
    if (parsed.protocol === "http:" && LOCAL_HOSTS.has(parsed.hostname)) {
      return parsed.toString().replace(/\\/+$/, "");
    }
    throw new TypeError("baseUrl must use https:// or http://localhost / http://127.0.0.1");
  }

  function cloneProvider(entry) {
    return Object.freeze({ ...entry });
  }

  return {
    register(input) {
      if (!input || typeof input !== "object" || Array.isArray(input)) {
        throw new TypeError("provider config must be an object");
      }
      const id = assertNonEmptyString(input.id, "id");
      const baseUrl = validateEndpointUrl(input.baseUrl);
      const model = assertNonEmptyString(input.model, "model");
      const localOnly = Boolean(input.localOnly);
      const entry = { id, baseUrl, model, localOnly };
      providers.set(id, entry);
      return cloneProvider(entry);
    },

    get(id) {
      const key = assertNonEmptyString(id, "id");
      const found = providers.get(key);
      return found ? cloneProvider(found) : null;
    },

    list() {
      return [...providers.values()].map(cloneProvider);
    },

    remove(id) {
      const key = assertNonEmptyString(id, "id");
      return providers.delete(key);
    },
  };
}
`;

const PROVIDER_REGISTRY_TEST_SOURCE = `import assert from "node:assert/strict";
import test from "node:test";
import { createProviderRegistry } from "../src/index.js";

test("createProviderRegistry accepts https and localhost endpoints and rejects insecure remote http", () => {
  const registry = createProviderRegistry();
  const local = registry.register({
    id: "local-lm",
    baseUrl: "http://127.0.0.1:11434/v1/",
    model: "local-model",
    localOnly: true,
  });
  assert.equal(local.baseUrl, "http://127.0.0.1:11434/v1");
  assert.equal(Object.isFrozen(local), true);

  registry.register({
    id: "hosted-compat",
    baseUrl: "https://api.example.com/v1",
    model: "compat-v1",
  });
  assert.equal(registry.list().length, 2);
  assert.equal(registry.get("hosted-compat")?.localOnly, false);
  assert.equal(registry.remove("local-lm"), true);
  assert.equal(registry.get("local-lm"), null);

  assert.throws(
    () =>
      registry.register({
        id: "insecure",
        baseUrl: "http://remote.example.com/v1",
        model: "x",
      }),
    TypeError,
  );
  const credentialUrl = new URL("https://api.example.com/v1");
  credentialUrl.username = "demo";
  credentialUrl.password = "demo";
  assert.throws(
    () =>
      registry.register({
        id: "creds",
        baseUrl: credentialUrl.toString(),
        model: "x",
      }),
    TypeError,
  );
});
`;

type SyntheticTemplate = {
  exportLine: string;
  moduleSource: string;
  testPath: string;
  testSource: string;
};

const SYNTHETIC_TEMPLATES: Record<string, SyntheticTemplate> = {
  "src/rate-limit.js": {
    exportLine: 'export { buildRateLimitHeaders } from "./rate-limit.js";',
    moduleSource: RATE_LIMIT_MODULE_SOURCE,
    testPath: "test/rate-limit.test.js",
    testSource: RATE_LIMIT_TEST_SOURCE,
  },
  "src/tool-approval.js": {
    exportLine: 'export { createRequestApprovalStore } from "./tool-approval.js";',
    moduleSource: TOOL_APPROVAL_MODULE_SOURCE,
    testPath: "test/tool-approval.test.js",
    testSource: TOOL_APPROVAL_TEST_SOURCE,
  },
  "src/schedule-store.js": {
    exportLine: 'export { createScheduleStore } from "./schedule-store.js";',
    moduleSource: SCHEDULE_STORE_MODULE_SOURCE,
    testPath: "test/schedule-store.test.js",
    testSource: SCHEDULE_STORE_TEST_SOURCE,
  },
  "src/context-monitor.js": {
    exportLine: 'export { createContextMonitor } from "./context-monitor.js";',
    moduleSource: CONTEXT_MONITOR_MODULE_SOURCE,
    testPath: "test/context-monitor.test.js",
    testSource: CONTEXT_MONITOR_TEST_SOURCE,
  },
  "src/provider-registry.js": {
    exportLine: 'export { createProviderRegistry } from "./provider-registry.js";',
    moduleSource: PROVIDER_REGISTRY_MODULE_SOURCE,
    testPath: "test/provider-registry.test.js",
    testSource: PROVIDER_REGISTRY_TEST_SOURCE,
  },
};

export class SyntheticCodingAgent implements CodingAgentAdapter {
  readonly provider = "synthetic" as const;
  readonly model = "synthetic-clean-room-v1";
  readonly isPaid = false;
  readonly requiresExternalCli = false;

  estimateCostUsd(): number {
    return 0;
  }

  async execute(request: AgentExecutionRequest): Promise<AgentResult> {
    const start = Date.now();
    const prompt = loadAgentPrompt("feature-engineer.md");
    const spec = request.handoff.spec;
    const changedFiles: string[] = [];

    const resolvedKey =
      spec.targetModule === "src/rate-limit.js" || spec.title.toLowerCase().includes("ratelimit")
        ? "src/rate-limit.js"
        : spec.targetModule;
    const template = SYNTHETIC_TEMPLATES[resolvedKey];

    if (template) {
      const targetRel = spec.targetModule;
      const targetAbs = safeWorkspaceTarget(request.workspacePath, targetRel);
      mkdirSync(dirname(targetAbs), { recursive: true });
      writeFileSync(targetAbs, template.moduleSource, "utf8");
      changedFiles.push(targetRel);

      const indexRel = "src/index.js";
      const indexAbs = safeWorkspaceTarget(request.workspacePath, indexRel);
      if (existsSync(indexAbs)) {
        const currentIndex = readFileSync(indexAbs, "utf8");
        if (!currentIndex.includes(template.exportLine)) {
          const updated = `${currentIndex.trimEnd()}\n${template.exportLine}\n`;
          writeFileSync(indexAbs, updated, "utf8");
          changedFiles.push(indexRel);
        }
      }

      const testAbs = safeWorkspaceTarget(request.workspacePath, template.testPath);
      mkdirSync(dirname(testAbs), { recursive: true });
      writeFileSync(testAbs, template.testSource, "utf8");
      changedFiles.push(template.testPath);
    } else {
      const targetRel = spec.targetModule;
      const targetAbs = safeWorkspaceTarget(request.workspacePath, targetRel);
      mkdirSync(dirname(targetAbs), { recursive: true });
      const moduleCode = [
        "/**",
        ` * Clean-room implementation for ${spec.specId}.`,
        " * @returns {{ specId: string; status: string; requirements: number }}",
        " */",
        "export function describeFeatureContract() {",
        "  return {",
        `    specId: ${JSON.stringify(spec.specId)},`,
        '    status: "implemented",',
        `    requirements: ${spec.behavioralRequirements.length},`,
        "  };",
        "}",
        "",
      ].join("\n");
      writeFileSync(targetAbs, moduleCode, "utf8");
      changedFiles.push(targetRel);

      const safeBase = spec.specId.replace(/[^a-z0-9-]/gi, "-");
      const testRel = join("test", `${safeBase}.test.js`);
      const testAbs = safeWorkspaceTarget(request.workspacePath, testRel);
      mkdirSync(dirname(testAbs), { recursive: true });
      const testCode = [
        'import assert from "node:assert/strict";',
        'import test from "node:test";',
        `import { describeFeatureContract } from "../${targetRel}";`,
        "",
        `test("${spec.specId} contract passes", () => {`,
        "  const info = describeFeatureContract();",
        `  assert.equal(info.specId, ${JSON.stringify(spec.specId)});`,
        '  assert.equal(info.status, "implemented");',
        "});",
        "",
      ].join("\n");
      writeFileSync(testAbs, testCode, "utf8");
      changedFiles.push(testRel);
    }

    const durationMs = Math.max(1, Date.now() - start);
    return {
      schemaVersion: "1.0.0",
      runId: request.runId,
      handoffId: request.handoff.handoffId,
      specDigest: request.handoff.specDigest,
      provider: this.provider,
      model: this.model,
      promptDigest: prompt.digest,
      summary: `Independently implemented ${spec.specId} (${changedFiles.join(", ")}) solely from signed clean-room specification.`,
      changedFiles,
      estimatedCostUsd: 0,
      durationMs,
      completedAt: new Date().toISOString(),
    };
  }
}
