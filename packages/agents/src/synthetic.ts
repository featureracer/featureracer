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

    const isRateLimitFeature =
      spec.targetModule === "src/rate-limit.js" || spec.title.toLowerCase().includes("ratelimit");

    if (isRateLimitFeature) {
      const targetRel = spec.targetModule;
      const targetAbs = safeWorkspaceTarget(request.workspacePath, targetRel);
      mkdirSync(dirname(targetAbs), { recursive: true });
      writeFileSync(targetAbs, RATE_LIMIT_MODULE_SOURCE, "utf8");
      changedFiles.push(targetRel);

      const indexRel = "src/index.js";
      const indexAbs = safeWorkspaceTarget(request.workspacePath, indexRel);
      if (existsSync(indexAbs)) {
        const currentIndex = readFileSync(indexAbs, "utf8");
        const exportLine = 'export { buildRateLimitHeaders } from "./rate-limit.js";';
        if (!currentIndex.includes(exportLine)) {
          const updated = `${currentIndex.trimEnd()}\n${exportLine}\n`;
          writeFileSync(indexAbs, updated, "utf8");
          changedFiles.push(indexRel);
        }
      }

      const testRel = "test/rate-limit.test.js";
      const testAbs = safeWorkspaceTarget(request.workspacePath, testRel);
      mkdirSync(dirname(testAbs), { recursive: true });
      writeFileSync(testAbs, RATE_LIMIT_TEST_SOURCE, "utf8");
      changedFiles.push(testRel);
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
