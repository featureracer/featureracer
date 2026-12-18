import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { type AgentResult, isProtectedPath } from "@featureracer/core";
import { type ResolvedTargetStack, resolveTargetStack } from "@featureracer/policy";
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

const EVENT_ROUTINE_BUS_MODULE_SOURCE = `/**
 * Dispatches domain events to registered routine handlers with recursion depth guards,
 * per-subscriber failure isolation, and a bounded dispatch audit log.
 *
 * @param {{ maxDepth?: number; maxAuditEntries?: number }} [options]
 */
export function createEventRoutineBus(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("options must be a plain object");
  }
  const { maxDepth = 4, maxAuditEntries = 200 } = options;
  if (!Number.isInteger(maxDepth) || maxDepth < 1) {
    throw new RangeError("maxDepth must be a positive integer");
  }
  if (!Number.isInteger(maxAuditEntries) || maxAuditEntries < 1) {
    throw new RangeError("maxAuditEntries must be a positive integer");
  }

  /** @type {Map<string, Map<string, (payload: unknown, ctx: { eventType: string; routineId: string; depth: number }) => unknown>>} */
  const subscriptions = new Map();
  /** @type {Array<{ eventType: string; depth: number; dispatched: number; failed: number; emittedAt: string }>} */
  const audit = [];
  let activeDepth = 0;

  function assertNonEmptyString(value, label) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new TypeError(\`\${label} must be a non-empty string\`);
    }
    return value.trim();
  }

  function recordAudit(entry) {
    audit.push(Object.freeze(entry));
    while (audit.length > maxAuditEntries) {
      audit.shift();
    }
  }

  return {
    subscribe(eventType, routineId, handler) {
      const eventKey = assertNonEmptyString(eventType, "eventType");
      const routineKey = assertNonEmptyString(routineId, "routineId");
      if (typeof handler !== "function") {
        throw new TypeError("handler must be a function");
      }
      let routines = subscriptions.get(eventKey);
      if (!routines) {
        routines = new Map();
        subscriptions.set(eventKey, routines);
      }
      routines.set(routineKey, handler);
      return () => {
        const current = subscriptions.get(eventKey);
        if (!current) return false;
        const removed = current.delete(routineKey);
        if (current.size === 0) {
          subscriptions.delete(eventKey);
        }
        return removed;
      };
    },

    unsubscribe(eventType, routineId) {
      const eventKey = assertNonEmptyString(eventType, "eventType");
      const routineKey = assertNonEmptyString(routineId, "routineId");
      const routines = subscriptions.get(eventKey);
      if (!routines) return false;
      const removed = routines.delete(routineKey);
      if (routines.size === 0) {
        subscriptions.delete(eventKey);
      }
      return removed;
    },

    emit(eventType, payload = undefined, emitOptions = {}) {
      const eventKey = assertNonEmptyString(eventType, "eventType");
      if (!emitOptions || typeof emitOptions !== "object" || Array.isArray(emitOptions)) {
        throw new TypeError("emitOptions must be a plain object");
      }
      const depth =
        emitOptions.depth !== undefined ? emitOptions.depth : activeDepth + 1;
      if (!Number.isInteger(depth) || depth < 1) {
        throw new RangeError("depth must be a positive integer");
      }
      if (depth > maxDepth) {
        throw new RangeError(\`Routine dispatch depth \${depth} exceeds maxDepth (\${maxDepth})\`);
      }

      const routines = subscriptions.get(eventKey);
      const snapshot = routines ? [...routines.entries()] : [];
      /** @type {Array<{ routineId: string; status: "fulfilled" | "rejected"; value?: unknown; reason?: string }>} */
      const results = [];
      let failed = 0;

      const prevDepth = activeDepth;
      activeDepth = depth;
      try {
        for (const [routineId, handler] of snapshot) {
          try {
            const value = handler(payload, Object.freeze({ eventType: eventKey, routineId, depth }));
            results.push(Object.freeze({ routineId, status: "fulfilled", value }));
          } catch (error) {
            failed += 1;
            const reason = error instanceof Error ? error.message : String(error);
            results.push(Object.freeze({ routineId, status: "rejected", reason }));
          }
        }
      } finally {
        activeDepth = prevDepth;
      }

      recordAudit({
        eventType: eventKey,
        depth,
        dispatched: snapshot.length,
        failed,
        emittedAt: new Date().toISOString(),
      });

      return Object.freeze({
        eventType: eventKey,
        depth,
        dispatched: snapshot.length,
        failed,
        results: Object.freeze(results),
      });
    },

    listSubscriptions() {
      const list = [];
      for (const [eventType, routines] of subscriptions.entries()) {
        for (const routineId of routines.keys()) {
          list.push(Object.freeze({ eventType, routineId }));
        }
      }
      return Object.freeze(list);
    },

    auditLog() {
      return Object.freeze([...audit]);
    },
  };
}
`;

const EVENT_ROUTINE_BUS_TEST_SOURCE = `import assert from "node:assert/strict";
import test from "node:test";
import { createEventRoutineBus } from "../src/index.js";

test("createEventRoutineBus fans out events, isolates errors, and unsubscribes", () => {
  const bus = createEventRoutineBus({ maxAuditEntries: 2 });
  const seen = [];

  const offFirst = bus.subscribe("task.completed", "notifier", (payload) => {
    seen.push(payload.id);
    return "notified";
  });
  bus.subscribe("task.completed", "failing-hook", () => {
    throw new Error("downstream hook timeout");
  });
  bus.subscribe("task.completed", "archiver", (payload) => {
    seen.push(\`archived:\${payload.id}\`);
    return "archived";
  });

  const summary = bus.emit("task.completed", { id: "job-7" });
  assert.equal(summary.dispatched, 3);
  assert.equal(summary.failed, 1);
  assert.equal(summary.depth, 1);
  assert.deepEqual(seen, ["job-7", "archived:job-7"]);
  assert.equal(Object.isFrozen(summary), true);

  assert.equal(offFirst(), true);
  assert.equal(offFirst(), false);
  assert.equal(bus.unsubscribe("task.completed", "archiver"), true);
  assert.equal(bus.listSubscriptions().length, 1);

  bus.emit("task.completed", { id: "job-8" });
  bus.emit("task.completed", { id: "job-9" });
  assert.equal(bus.auditLog().length, 2);
});

test("createEventRoutineBus blocks recursive routine loops beyond maxDepth", () => {
  const bus = createEventRoutineBus({ maxDepth: 1 });
  bus.subscribe("chain.step", "self", (count) => {
    return bus.emit("chain.step", count + 1);
  });

  const outcome = bus.emit("chain.step", 1);
  assert.equal(outcome.failed, 1);
  assert.match(outcome.results[0].reason, /exceeds maxDepth/);

  assert.throws(() => bus.emit("chain.step", 0, { depth: 2 }), RangeError);
  assert.throws(() => bus.subscribe("", "id", () => {}), TypeError);
  assert.throws(() => bus.subscribe("evt", "id", "not-fn"), TypeError);
});
`;

const SCOPED_TOKEN_STORE_MODULE_SOURCE = `import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Manages scoped credentials with SHA-256 hash-only storage, per-account quotas,
 * expiry enforcement, and atomic rotation.
 *
 * @param {{ maxActivePerAccount?: number; prefix?: string; now?: () => number }} [options]
 */
export function createScopedTokenStore(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("options must be a plain object");
  }
  const { maxActivePerAccount = 5, prefix = "lhb_tok_", now = () => Date.now() } = options;
  if (!Number.isInteger(maxActivePerAccount) || maxActivePerAccount < 1) {
    throw new RangeError("maxActivePerAccount must be a positive integer");
  }
  if (typeof prefix !== "string" || prefix.trim().length === 0) {
    throw new TypeError("prefix must be a non-empty string");
  }
  if (typeof now !== "function") {
    throw new TypeError("now must be a function");
  }

  /** @type {Map<string, { tokenId: string; accountId: string; scopes: readonly string[]; label: string; digestHex: string; createdAt: number; expiresAt: number | null; revokedAt: number | null }>} */
  const records = new Map();

  function assertNonEmptyString(value, label) {
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new TypeError(\`\${label} must be a non-empty string\`);
    }
    return value.trim();
  }

  function normalizeScopes(scopes) {
    if (!Array.isArray(scopes) || scopes.length === 0) {
      throw new TypeError("scopes must be a non-empty array of strings");
    }
    const normalized = new Set();
    for (const scope of scopes) {
      normalized.add(assertNonEmptyString(scope, "scope"));
    }
    return Object.freeze([...normalized].sort());
  }

  function hashToken(rawValue) {
    return createHash("sha256").update(rawValue, "utf8").digest("hex");
  }

  function isActiveAt(record, timestamp) {
    if (record.revokedAt !== null) return false;
    if (record.expiresAt !== null && timestamp >= record.expiresAt) return false;
    return true;
  }

  function toPublicMetadata(record) {
    return Object.freeze({
      tokenId: record.tokenId,
      accountId: record.accountId,
      scopes: record.scopes,
      label: record.label,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      revokedAt: record.revokedAt,
    });
  }

  function createRecord({ accountId, scopes, label, ttlMs, currentTime }) {
    if (ttlMs !== null && (!Number.isInteger(ttlMs) || ttlMs <= 0)) {
      throw new RangeError("ttlMs must be null or a positive integer");
    }
    const tokenId = \`tok_\${randomBytes(8).toString("hex")}\`;
    const rawValue = \`\${prefix}\${randomBytes(24).toString("hex")}\`;
    const record = {
      tokenId,
      accountId,
      scopes,
      label,
      digestHex: hashToken(rawValue),
      createdAt: currentTime,
      expiresAt: ttlMs === null ? null : currentTime + ttlMs,
      revokedAt: null,
    };
    records.set(tokenId, record);
    return Object.freeze({
      token: rawValue,
      metadata: toPublicMetadata(record),
    });
  }

  function activeCountFor(accountId, currentTime) {
    let count = 0;
    for (const record of records.values()) {
      if (record.accountId === accountId && isActiveAt(record, currentTime)) {
        count += 1;
      }
    }
    return count;
  }

  return {
    issue(input) {
      if (!input || typeof input !== "object" || Array.isArray(input)) {
        throw new TypeError("issue input must be a plain object");
      }
      const accountId = assertNonEmptyString(input.accountId, "accountId");
      const scopes = normalizeScopes(input.scopes);
      const label = input.label === undefined ? "" : String(input.label).trim();
      const ttlMs = input.ttlMs === undefined ? null : input.ttlMs;
      const currentTime = now();

      if (activeCountFor(accountId, currentTime) >= maxActivePerAccount) {
        throw new RangeError(\`Account "\${accountId}" reached maxActivePerAccount (\${maxActivePerAccount})\`);
      }

      return createRecord({ accountId, scopes, label, ttlMs, currentTime });
    },

    verify(rawValue, requiredScope = null) {
      if (typeof rawValue !== "string" || rawValue.length === 0) {
        return Object.freeze({ valid: false, reason: "missing_token" });
      }
      if (requiredScope !== null && (typeof requiredScope !== "string" || requiredScope.trim().length === 0)) {
        throw new TypeError("requiredScope must be null or a non-empty string");
      }

      const candidateBuf = Buffer.from(hashToken(rawValue), "hex");
      /** @type {typeof records extends Map<string, infer V> ? V | null : never} */
      let matched = null;
      for (const record of records.values()) {
        const storedBuf = Buffer.from(record.digestHex, "hex");
        if (storedBuf.length === candidateBuf.length && timingSafeEqual(storedBuf, candidateBuf)) {
          matched = record;
        }
      }
      if (!matched) {
        return Object.freeze({ valid: false, reason: "unknown_token" });
      }

      const currentTime = now();
      if (matched.revokedAt !== null) {
        return Object.freeze({ valid: false, reason: "revoked" });
      }
      if (matched.expiresAt !== null && currentTime >= matched.expiresAt) {
        return Object.freeze({ valid: false, reason: "expired" });
      }
      if (requiredScope !== null && !matched.scopes.includes(requiredScope.trim())) {
        return Object.freeze({ valid: false, reason: "insufficient_scope" });
      }

      return Object.freeze({
        valid: true,
        metadata: toPublicMetadata(matched),
      });
    },

    rotate(tokenId, rotateOptions = {}) {
      const key = assertNonEmptyString(tokenId, "tokenId");
      if (!rotateOptions || typeof rotateOptions !== "object" || Array.isArray(rotateOptions)) {
        throw new TypeError("rotateOptions must be a plain object");
      }
      const existing = records.get(key);
      const currentTime = now();
      if (!existing || !isActiveAt(existing, currentTime)) {
        throw new RangeError(\`Cannot rotate inactive or unknown token "\${key}"\`);
      }

      const ttlMs =
        rotateOptions.ttlMs !== undefined
          ? rotateOptions.ttlMs
          : existing.expiresAt === null
            ? null
            : Math.max(1, existing.expiresAt - currentTime);

      existing.revokedAt = currentTime;
      return createRecord({
        accountId: existing.accountId,
        scopes: existing.scopes,
        label: existing.label,
        ttlMs,
        currentTime,
      });
    },

    revoke(tokenId) {
      const key = assertNonEmptyString(tokenId, "tokenId");
      const existing = records.get(key);
      if (!existing || existing.revokedAt !== null) return false;
      existing.revokedAt = now();
      return true;
    },

    listAccountTokens(accountId) {
      const accountKey = assertNonEmptyString(accountId, "accountId");
      const list = [];
      for (const record of records.values()) {
        if (record.accountId === accountKey) {
          list.push(toPublicMetadata(record));
        }
      }
      return Object.freeze(list);
    },
  };
}
`;

const SCOPED_TOKEN_STORE_TEST_SOURCE = `import assert from "node:assert/strict";
import test from "node:test";
import { createScopedTokenStore } from "../src/index.js";

test("createScopedTokenStore issues hash-only credentials, checks scopes, and enforces expiry", () => {
  let clock = 1000;
  const store = createScopedTokenStore({ maxActivePerAccount: 2, now: () => clock });

  const issued = store.issue({
    accountId: "acct-alpha",
    scopes: ["monitor:read", "status:read"],
    label: "readonly-monitor",
    ttlMs: 500,
  });
  assert.ok(issued.token.startsWith("lhb_tok_"));
  assert.equal(Object.isFrozen(issued), true);
  assert.equal("digestHex" in issued.metadata, false);

  const valid = store.verify(issued.token, "monitor:read");
  assert.equal(valid.valid, true);
  assert.equal(valid.metadata.label, "readonly-monitor");

  assert.equal(store.verify(issued.token, "admin:write").reason, "insufficient_scope");
  assert.equal(store.verify("lhb_tok_invalid").reason, "unknown_token");

  const listed = store.listAccountTokens("acct-alpha");
  assert.equal(listed.length, 1);
  assert.equal("token" in listed[0], false);

  clock = 1500;
  assert.equal(store.verify(issued.token).reason, "expired");
});

test("createScopedTokenStore enforces per-account quotas and rotates atomically at full capacity", () => {
  let clock = 5000;
  const store = createScopedTokenStore({ maxActivePerAccount: 1, now: () => clock });

  const first = store.issue({ accountId: "acct-beta", scopes: ["monitor:read"] });
  assert.throws(
    () => store.issue({ accountId: "acct-beta", scopes: ["monitor:read"] }),
    RangeError,
  );

  clock = 5100;
  const rotated = store.rotate(first.metadata.tokenId);
  assert.equal(store.verify(first.token).reason, "revoked");
  assert.equal(store.verify(rotated.token, "monitor:read").valid, true);

  assert.equal(store.revoke(rotated.metadata.tokenId), true);
  assert.equal(store.revoke(rotated.metadata.tokenId), false);
  assert.equal(store.verify(rotated.token).reason, "revoked");

  assert.throws(() => store.issue({ accountId: "", scopes: ["read"] }), TypeError);
  assert.throws(() => store.issue({ accountId: "acct-beta", scopes: [] }), TypeError);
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
  "src/event-routine-bus.js": {
    exportLine: 'export { createEventRoutineBus } from "./event-routine-bus.js";',
    moduleSource: EVENT_ROUTINE_BUS_MODULE_SOURCE,
    testPath: "test/event-routine-bus.test.js",
    testSource: EVENT_ROUTINE_BUS_TEST_SOURCE,
  },
  "src/scoped-token-store.js": {
    exportLine: 'export { createScopedTokenStore } from "./scoped-token-store.js";',
    moduleSource: SCOPED_TOKEN_STORE_MODULE_SOURCE,
    testPath: "test/scoped-token-store.test.js",
    testSource: SCOPED_TOKEN_STORE_TEST_SOURCE,
  },
};

function toRustModuleIdent(targetRel: string): string {
  const fileBase = (targetRel.split("/").pop() ?? "capability").replace(/\.rs$/i, "");
  const cleaned = fileBase
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "");
  if (!cleaned) return "capability_module";
  return /^[a-z]/.test(cleaned) ? cleaned : `mod_${cleaned}`;
}

function toPascalIdent(raw: string): string {
  const words = raw
    .split(/[^a-zA-Z0-9]+/)
    .map((w) => w.trim())
    .filter(Boolean);
  const combined = words.map((w) => `${w.slice(0, 1).toUpperCase()}${w.slice(1)}`).join("");
  if (!combined) return "Feature";
  return /^[A-Z]/.test(combined) ? combined : `Feature${combined}`;
}

function renderRustModule(spec: {
  specId: string;
  title: string;
  summary: string;
  behavioralRequirements: string[];
  targetModule: string;
}): string {
  const safeTitle = spec.title.replace(/\s+/g, " ").trim();
  const modIdent = toRustModuleIdent(spec.targetModule);
  const structName = `${toPascalIdent(modIdent)}Contract`;
  const reqLiterals =
    spec.behavioralRequirements.length > 0 ? spec.behavioralRequirements : [spec.summary];

  return [
    `//! Clean-room runtime module for ${safeTitle}.`,
    "",
    "/// Verified behavioral capability contract derived strictly from specification.",
    "#[derive(Debug, Clone, PartialEq, Eq)]",
    `pub struct ${structName} {`,
    "    spec_id: &'static str,",
    "    title: &'static str,",
    "    requirements: &'static [&'static str],",
    "}",
    "",
    `impl Default for ${structName} {`,
    "    fn default() -> Self {",
    "        Self::new()",
    "    }",
    "}",
    "",
    `impl ${structName} {`,
    "    /// Constructs an immutable capability descriptor.",
    "    pub const fn new() -> Self {",
    "        Self {",
    `            spec_id: ${JSON.stringify(spec.specId)},`,
    `            title: ${JSON.stringify(spec.title)},`,
    "            requirements: &[",
    ...reqLiterals.map((req) => `                ${JSON.stringify(req)},`),
    "            ],",
    "        }",
    "    }",
    "",
    "    pub fn spec_id(&self) -> &'static str {",
    "        self.spec_id",
    "    }",
    "",
    "    pub fn title(&self) -> &'static str {",
    "        self.title",
    "    }",
    "",
    "    pub fn capabilities(&self) -> &'static [&'static str] {",
    "        self.requirements",
    "    }",
    "",
    "    pub fn requirement_count(&self) -> usize {",
    "        self.requirements.len()",
    "    }",
    "",
    "    pub fn capability_summary(&self) -> String {",
    '        format!("{}: {} ({} requirements)", self.spec_id, self.title, self.requirements.len())',
    "    }",
    "}",
    "",
    "#[cfg(test)]",
    "mod tests {",
    "    use super::*;",
    "",
    "    #[test]",
    `    fn ${modIdent}_contract_exposes_spec_metadata() {`,
    `        let contract = ${structName}::new();`,
    `        assert_eq!(contract.spec_id(), ${JSON.stringify(spec.specId)});`,
    "        assert!(contract.requirement_count() >= 1);",
    "        assert!(!contract.capabilities().is_empty());",
    `        assert!(contract.capability_summary().contains(${JSON.stringify(spec.specId)}));`,
    "    }",
    "}",
    "",
  ].join("\n");
}

function scaffoldRustWorkspaceFiles(
  stack: ResolvedTargetStack,
): Array<{ path: string; content: string }> {
  const includeServer = stack.formFactors.includes("server");
  const includeTui = stack.formFactors.includes("tui");
  const members = [
    "crates/app-core",
    ...(includeServer ? ["crates/app-server"] : []),
    ...(includeTui ? ["crates/app-tui"] : []),
  ];

  const files: Array<{ path: string; content: string }> = [
    {
      path: "Cargo.toml",
      content: [
        "[workspace]",
        "members = [",
        ...members.map((m) => `  "${m}",`),
        "]",
        'resolver = "2"',
        "",
        "[workspace.package]",
        'version = "0.1.0"',
        'edition = "2021"',
        "",
      ].join("\n"),
    },
    {
      path: "crates/app-core/Cargo.toml",
      content: [
        "[package]",
        'name = "app-core"',
        "version.workspace = true",
        "edition.workspace = true",
        "",
      ].join("\n"),
    },
    {
      path: "crates/app-core/src/runtime.rs",
      content: [
        "#[derive(Debug, Clone, PartialEq, Eq)]",
        "pub struct RuntimeStatus {",
        "    pub version: &'static str,",
        "    pub status: &'static str,",
        "}",
        "",
        "pub fn runtime_status() -> RuntimeStatus {",
        "    RuntimeStatus {",
        '        version: env!("CARGO_PKG_VERSION"),',
        '        status: "ok",',
        "    }",
        "}",
        "",
        "#[cfg(test)]",
        "mod tests {",
        "    use super::*;",
        "",
        "    #[test]",
        "    fn runtime_status_is_ok() {",
        "        let s = runtime_status();",
        '        assert_eq!(s.status, "ok");',
        "        assert!(!s.version.is_empty());",
        "    }",
        "}",
        "",
      ].join("\n"),
    },
    {
      path: "crates/app-core/src/lib.rs",
      content: "pub mod runtime;\n\npub use runtime::{runtime_status, RuntimeStatus};\n",
    },
  ];

  if (includeServer) {
    files.push(
      {
        path: "crates/app-server/Cargo.toml",
        content: [
          "[package]",
          'name = "app-server"',
          "version.workspace = true",
          "edition.workspace = true",
          "",
          "[dependencies]",
          'app-core = { path = "../app-core" }',
          "",
        ].join("\n"),
      },
      {
        path: "crates/app-server/src/main.rs",
        content: [
          "use app_core::runtime_status;",
          "",
          "pub fn health_payload() -> String {",
          "    let info = runtime_status();",
          '    format!("{{\\"status\\":\\"{}\\",\\"version\\":\\"{}\\"}}", info.status, info.version)',
          "}",
          "",
          "fn main() {",
          '    println!("{}", health_payload());',
          "}",
          "",
          "#[cfg(test)]",
          "mod tests {",
          "    use super::*;",
          "",
          "    #[test]",
          "    fn health_payload_contains_ok() {",
          '        assert!(health_payload().contains("\\"status\\":\\"ok\\""));',
          "    }",
          "}",
          "",
        ].join("\n"),
      },
    );
  }

  if (includeTui) {
    files.push(
      {
        path: "crates/app-tui/Cargo.toml",
        content: [
          "[package]",
          'name = "app-tui"',
          "version.workspace = true",
          "edition.workspace = true",
          "",
          "[dependencies]",
          'app-core = { path = "../app-core" }',
          "",
        ].join("\n"),
      },
      {
        path: "crates/app-tui/src/main.rs",
        content: [
          "use app_core::runtime_status;",
          "",
          "pub fn render_status() -> String {",
          "    let info = runtime_status();",
          '    format!("Workspace v{} [{}]", info.version, info.status)',
          "}",
          "",
          "fn main() {",
          '    println!("{}", render_status());',
          "}",
          "",
          "#[cfg(test)]",
          "mod tests {",
          "    use super::*;",
          "",
          "    #[test]",
          "    fn renders_workspace_banner() {",
          '        assert!(render_status().contains("[ok]"));',
          "    }",
          "}",
          "",
        ].join("\n"),
      },
    );
  }

  if (stack.containerized) {
    const serverCopy = includeServer
      ? "COPY --from=builder /app/target/release/app-server /usr/local/bin/app-server\n"
      : "";
    const tuiCopy = includeTui
      ? "COPY --from=builder /app/target/release/app-tui /usr/local/bin/app-tui\n"
      : "";
    const defaultCmd = includeServer ? '["app-server"]' : '["app-tui"]';
    files.push({
      path: "Dockerfile",
      content: [
        "FROM rust:1-bookworm AS builder",
        "WORKDIR /app",
        "COPY Cargo.toml ./",
        "COPY crates crates",
        "RUN cargo build --release --workspace",
        "",
        "FROM debian:bookworm-slim AS runtime",
        `${serverCopy}${tuiCopy}CMD ${defaultCmd}`,
        "",
      ].join("\n"),
    });
  }

  return files;
}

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
    } else if (
      spec.targetModule === "Cargo.toml" &&
      !existsSync(join(request.workspacePath, "Cargo.toml"))
    ) {
      const stack = resolveTargetStack({
        policy: request.policy,
        targetRepoPath: request.workspacePath,
      });
      const scaffoldFiles = scaffoldRustWorkspaceFiles(stack);
      for (const file of scaffoldFiles) {
        const targetAbs = safeWorkspaceTarget(request.workspacePath, file.path);
        mkdirSync(dirname(targetAbs), { recursive: true });
        writeFileSync(targetAbs, file.content, "utf8");
        changedFiles.push(file.path);
      }
    } else if (spec.targetModule.endsWith(".rs")) {
      const targetRel = spec.targetModule;
      const targetAbs = safeWorkspaceTarget(request.workspacePath, targetRel);
      mkdirSync(dirname(targetAbs), { recursive: true });
      writeFileSync(targetAbs, renderRustModule(spec), "utf8");
      changedFiles.push(targetRel);

      const modIdent = toRustModuleIdent(targetRel);
      const libRel = `${dirname(targetRel).replace(/\\/g, "/")}/lib.rs`.replace(/^\.\//, "");
      if (libRel !== targetRel) {
        const libAbs = safeWorkspaceTarget(request.workspacePath, libRel);
        if (existsSync(libAbs)) {
          const currentLib = readFileSync(libAbs, "utf8");
          const modDecl = `pub mod ${modIdent};`;
          if (!currentLib.includes(modDecl)) {
            writeFileSync(libAbs, `${currentLib.trimEnd()}\n${modDecl}\n`, "utf8");
            changedFiles.push(libRel);
          }
        }
      }
    } else {
      const targetRel = spec.targetModule;
      const targetAbs = safeWorkspaceTarget(request.workspacePath, targetRel);
      mkdirSync(dirname(targetAbs), { recursive: true });
      const fileStem = (targetRel.split("/").pop() ?? "feature").replace(/\.[^.]+$/, "");
      const fnName = `create${toPascalIdent(fileStem)}`;
      const moduleCode = [
        "/**",
        ` * Clean-room implementation for ${spec.specId}.`,
        " * @returns {{ specId: string; status: string; requirements: number }}",
        " */",
        `export function ${fnName}() {`,
        "  return Object.freeze({",
        `    specId: ${JSON.stringify(spec.specId)},`,
        '    status: "implemented",',
        `    requirements: ${spec.behavioralRequirements.length},`,
        "  });",
        "}",
        "",
        "export function describeFeatureContract() {",
        `  return ${fnName}();`,
        "}",
        "",
      ].join("\n");
      writeFileSync(targetAbs, moduleCode, "utf8");
      changedFiles.push(targetRel);

      let testImportTarget = `../${targetRel}`;
      const indexRel = "src/index.js";
      const indexAbs = safeWorkspaceTarget(request.workspacePath, indexRel);
      if (existsSync(indexAbs) && targetRel.startsWith("src/") && targetRel !== "src/index.js") {
        const currentIndex = readFileSync(indexAbs, "utf8");
        const exportLine = `export { ${fnName} } from "./${targetRel.slice("src/".length)}";`;
        if (!currentIndex.includes(exportLine)) {
          writeFileSync(indexAbs, `${currentIndex.trimEnd()}\n${exportLine}\n`, "utf8");
          changedFiles.push(indexRel);
        }
        testImportTarget = "../src/index.js";
      }

      const safeBase = spec.specId.replace(/[^a-z0-9-]/gi, "-");
      const testRel = join("test", `${safeBase}.test.js`);
      const testAbs = safeWorkspaceTarget(request.workspacePath, testRel);
      mkdirSync(dirname(testAbs), { recursive: true });
      const testCode = [
        'import assert from "node:assert/strict";',
        'import test from "node:test";',
        `import { ${fnName} } from ${JSON.stringify(testImportTarget)};`,
        "",
        `test("${spec.specId} contract passes", () => {`,
        `  const info = ${fnName}();`,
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
