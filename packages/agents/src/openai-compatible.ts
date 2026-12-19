import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { type AgentResult, isProtectedPath, sanitizeForDisplay } from "@featureracer/core";
import { resolveTargetStack } from "@featureracer/policy";
import {
  type AgentExecutionRequest,
  type CodingAgentAdapter,
  loadAgentPrompt,
} from "./contract.ts";

export type FileEditProposal = {
  summary: string;
  files: Array<{ path: string; content: string }>;
};

export type WorkspaceContextSummary = {
  language: "rust" | "javascript" | "unknown";
  files: string[];
  excerpts: Record<string, string>;
};

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "coverage", "target"]);
const CONTEXT_EXCERPT_RE =
  /^(?:Cargo\.toml|package\.json|apps\/mobile\/package\.json|apps\/mobile\/App\.tsx|crates\/[^/]+\/Cargo\.toml|crates\/[^/]+\/src\/(?:lib|main|runtime)\.rs|crates\/[^/]+\/tests\/[^/]+\.rs|src\/(?:lib|main)\.rs|src\/index\.(?:js|ts)|apps\/mobile\/src\/[^/]+\.ts|apps\/mobile\/test\/[^/]+\.ts)$/;
const MAX_EXCERPT_FILES = 12;
const MAX_EXCERPT_FILE_BYTES = 6144;
const MAX_TOTAL_EXCERPT_BYTES = 32 * 1024;
const ERROR_FILE_PATH_RE =
  /(?:^|[\s"'`(>])([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+\.(?:rs|ts|tsx|js|jsx|mjs|cjs|json|toml))(?::\d+|[\s"'`),]|$)/gm;

/**
 * Extracts prioritized workspace-relative file paths (target module and files named in repair errors).
 */
export function extractPriorityExcerptPaths(request: AgentExecutionRequest): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  const add = (raw: string | undefined): void => {
    if (!raw) return;
    const normalized = raw.replace(/^\.\//, "").trim();
    if (!normalized || normalized.startsWith("/") || normalized.includes("..")) return;
    if (isProtectedPath(normalized) || seen.has(normalized)) return;
    seen.add(normalized);
    found.push(normalized);
  };
  add(request.handoff.spec.targetModule);
  const repair = request.repairContext;
  if (repair) {
    const blobs = [
      ...repair.violations,
      ...repair.failedChecks.map((check) => check.outputSnippet),
    ];
    for (const blob of blobs) {
      for (const match of blob.matchAll(ERROR_FILE_PATH_RE)) {
        add(match[1]);
      }
    }
  }
  return found;
}

/**
 * Strips optional markdown code fences and parses a coding agent's FileEditProposal JSON.
 */
export function parseEditProposalJson(rawText: string): FileEditProposal {
  const trimmed = rawText.trim();
  const fencedMatch = /^```(?:json)?\s*\n([\s\S]*?)\n```$/i.exec(trimmed);
  const candidate = fencedMatch?.[1] ? fencedMatch[1].trim() : trimmed;
  const parsed = JSON.parse(candidate) as FileEditProposal;
  if (!parsed || typeof parsed.summary !== "string" || !Array.isArray(parsed.files)) {
    throw new Error("Invalid edit proposal JSON from model provider.");
  }
  return parsed;
}

/**
 * Collects a bounded, secret-free summary of target workspace files for coding agents.
 */
export function collectWorkspaceContext(
  workspacePath: string,
  priorityPaths?: readonly string[],
): WorkspaceContextSummary {
  const absRoot = resolve(workspacePath);
  const files: string[] = [];

  function walk(relDir: string): void {
    if (files.length >= 100) return;
    const absDir = relDir ? join(absRoot, relDir) : absRoot;
    let entries: Array<{ name: string; isDirectory: () => boolean; isFile: () => boolean }>;
    try {
      entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name),
      );
    } catch {
      return;
    }
    for (const entry of entries) {
      if (files.length >= 100) break;
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || isProtectedPath(relPath)) continue;
        walk(relPath);
      } else if (entry.isFile()) {
        if (isProtectedPath(relPath)) continue;
        files.push(relPath);
      }
    }
  }

  walk("");

  const excerpts: Record<string, string> = {};
  let totalExcerptBytes = 0;
  let excerptCount = 0;
  const addExcerpt = (relPath: string): void => {
    if (excerptCount >= MAX_EXCERPT_FILES || totalExcerptBytes >= MAX_TOTAL_EXCERPT_BYTES) return;
    if (relPath in excerpts || isProtectedPath(relPath)) return;
    const absPath = resolve(absRoot, relPath);
    if (!absPath.startsWith(`${absRoot}/`) || !existsSync(absPath)) return;
    try {
      const remaining = MAX_TOTAL_EXCERPT_BYTES - totalExcerptBytes;
      const limit = Math.min(MAX_EXCERPT_FILE_BYTES, remaining);
      const text = sanitizeForDisplay(readFileSync(absPath, "utf8")).slice(0, limit);
      excerpts[relPath] = text;
      totalExcerptBytes += Buffer.byteLength(text, "utf8");
      excerptCount += 1;
    } catch {
      // Ignore unreadable optional excerpt files.
    }
  };
  for (const relPath of priorityPaths ?? []) {
    addExcerpt(relPath);
  }
  for (const relPath of files) {
    if (excerptCount >= MAX_EXCERPT_FILES || totalExcerptBytes >= MAX_TOTAL_EXCERPT_BYTES) break;
    if (!CONTEXT_EXCERPT_RE.test(relPath)) continue;
    addExcerpt(relPath);
  }

  const language: WorkspaceContextSummary["language"] =
    files.includes("Cargo.toml") || files.some((f) => f.endsWith(".rs"))
      ? "rust"
      : files.includes("package.json") || files.some((f) => f.endsWith(".js") || f.endsWith(".ts"))
        ? "javascript"
        : "unknown";

  return { language, files, excerpts };
}

export function applyWorkspaceEdits(
  workspacePath: string,
  edits: FileEditProposal["files"],
): string[] {
  const absRoot = resolve(workspacePath);
  const changed: string[] = [];
  for (const file of edits) {
    if (isProtectedPath(file.path)) {
      throw new Error(`Model proposed forbidden path "${file.path}".`);
    }
    const absTarget = resolve(absRoot, file.path);
    if (!absTarget.startsWith(`${absRoot}/`)) {
      throw new Error(`Model proposed path outside workspace "${file.path}".`);
    }
    mkdirSync(dirname(absTarget), { recursive: true });
    writeFileSync(absTarget, file.content, "utf8");
    changed.push(file.path);
  }
  return changed;
}

const TRANSIENT_HTTP_STATUSES = new Set([429, 500, 502, 503, 504]);

export async function fetchWithTransientRetry(
  fetchImpl: typeof fetch,
  url: string,
  init: Omit<RequestInit, "signal">,
  options: { deadlineMs: number; maxAttempts?: number; baseDelayMs?: number },
): Promise<Response> {
  const maxAttempts = Math.max(1, options.maxAttempts ?? 4);
  const baseDelayMs = Math.max(0, options.baseDelayMs ?? 1500);
  let lastResponse: Response | undefined;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const remainingMs = Math.max(1, options.deadlineMs - Date.now());
    const response = await fetchImpl(url, {
      ...init,
      signal: AbortSignal.timeout(remainingMs),
    });
    lastResponse = response;
    if (!TRANSIENT_HTTP_STATUSES.has(response.status) || attempt === maxAttempts) {
      return response;
    }
    const timeLeft = options.deadlineMs - Date.now();
    if (timeLeft <= 100) {
      return response;
    }
    await response.body?.cancel().catch(() => {});
    const delayMs = Math.min(baseDelayMs * 2 ** (attempt - 1), Math.max(0, timeLeft - 100));
    if (delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }

  if (!lastResponse) {
    throw new Error("Transient retry loop exited without issuing a request.");
  }
  return lastResponse;
}

export class OpenAICompatibleAdapter implements CodingAgentAdapter {
  readonly provider = "openai-compatible" as const;
  readonly model: string;
  readonly isPaid = true;
  readonly requiresExternalCli = false;
  private readonly fallbackModel?: string;
  private readonly retryBaseDelayMs: number;
  private readonly baseUrl: string;
  private readonly apiKeyEnvVar: string;
  private readonly fetchImpl: typeof fetch;
  private readonly fixedCostEstimateUsd: number;

  constructor(options?: {
    model?: string;
    fallbackModel?: string;
    retryBaseDelayMs?: number;
    baseUrl?: string;
    apiKeyEnvVar?: string;
    fetchImpl?: typeof fetch;
    estimatedCostUsd?: number;
  }) {
    this.model = options?.model ?? (process.env.OPENAI_MODEL || "gpt-4.1-mini");
    this.fallbackModel = options?.fallbackModel ?? (process.env.OPENAI_FALLBACK_MODEL || undefined);
    this.retryBaseDelayMs = options?.retryBaseDelayMs ?? 1500;
    this.baseUrl = (
      options?.baseUrl ??
      (process.env.OPENAI_BASE_URL || "https://api.openai.com/v1")
    ).replace(/\/+$/, "");
    this.apiKeyEnvVar = options?.apiKeyEnvVar ?? "OPENAI_API_KEY";
    this.fetchImpl = options?.fetchImpl ?? fetch;
    this.fixedCostEstimateUsd = options?.estimatedCostUsd ?? 0.05;
  }

  estimateCostUsd(): number {
    return this.fixedCostEstimateUsd;
  }

  async execute(request: AgentExecutionRequest): Promise<AgentResult> {
    if (!request.policy.features.paidModelCalls) {
      throw new Error("OpenAICompatibleAdapter blocked: features.paidModelCalls is false.");
    }
    const apiKey = process.env[this.apiKeyEnvVar];
    if (!apiKey) {
      throw new Error(`Missing required environment variable ${this.apiKeyEnvVar}.`);
    }

    const start = Date.now();
    const prompt = loadAgentPrompt("feature-engineer.md");
    const workspace = collectWorkspaceContext(
      request.workspacePath,
      extractPriorityExcerptPaths(request),
    );
    const targetStack = resolveTargetStack({
      policy: request.policy,
      targetRepoPath: request.workspacePath,
    });
    const deadlineMs = start + request.timeoutMs;
    const baseUserPayload = {
      spec: request.handoff.spec,
      targetStack,
      workspace,
      ...(request.repairContext ? { repairContext: request.repairContext } : {}),
    };
    const requestModel = (model: string, payload: Record<string, unknown>) =>
      fetchWithTransientRetry(
        this.fetchImpl,
        `${this.baseUrl}/chat/completions`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiKey}`,
          },
          body: JSON.stringify({
            model,
            temperature: 0,
            max_tokens: 16384,
            response_format: { type: "json_object" },
            messages: [
              { role: "system", content: prompt.text },
              { role: "user", content: JSON.stringify(payload) },
            ],
          }),
        },
        { deadlineMs, baseDelayMs: this.retryBaseDelayMs },
      );

    let usedModel = this.model;
    let proposal: FileEditProposal | undefined;
    let payload: Record<string, unknown> = baseUserPayload;

    for (let formatAttempt = 1; formatAttempt <= 2; formatAttempt += 1) {
      let response = await requestModel(usedModel, payload);
      if (
        (response.status === 429 || response.status === 503) &&
        this.fallbackModel &&
        this.fallbackModel !== usedModel &&
        deadlineMs - Date.now() > 5000
      ) {
        await response.body?.cancel().catch(() => {});
        usedModel = this.fallbackModel;
        response = await requestModel(usedModel, payload);
      }

      if (!response.ok) {
        const errText = sanitizeForDisplay(await response.text());
        throw new Error(
          `OpenAI-compatible request failed (${response.status}): ${errText.slice(0, 200)}`,
        );
      }

      const data = (await response.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      const content = data.choices?.[0]?.message?.content;
      if (!content) {
        throw new Error("OpenAI-compatible response missing message content.");
      }

      try {
        proposal = parseEditProposalJson(content);
        break;
      } catch (err) {
        const parseErr = sanitizeForDisplay(err instanceof Error ? err.message : String(err)).slice(
          0,
          180,
        );
        if (formatAttempt >= 2 || deadlineMs - Date.now() <= 5000) {
          throw err;
        }
        payload = {
          ...baseUserPayload,
          formatRepair: `Previous response was invalid or truncated JSON (${parseErr}). Respond with STRICT valid JSON only, modifying only essential target files with concise idiomatic code (<= 160 lines per file) and complete unit tests so the output fits without truncation.`,
        };
      }
    }

    if (!proposal) {
      throw new Error("OpenAI-compatible response did not produce a valid edit proposal.");
    }

    const changedFiles = applyWorkspaceEdits(request.workspacePath, proposal.files);
    return {
      schemaVersion: "1.0.0",
      runId: request.runId,
      handoffId: request.handoff.handoffId,
      specDigest: request.handoff.specDigest,
      provider: this.provider,
      model: usedModel,
      promptDigest: prompt.digest,
      summary: sanitizeForDisplay(proposal.summary).slice(0, 2000),
      changedFiles,
      estimatedCostUsd: this.fixedCostEstimateUsd,
      durationMs: Math.max(1, Date.now() - start),
      completedAt: new Date().toISOString(),
    };
  }
}
