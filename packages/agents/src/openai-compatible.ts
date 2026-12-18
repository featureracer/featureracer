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
  /^(?:Cargo\.toml|package\.json|apps\/mobile\/package\.json|crates\/[^/]+\/Cargo\.toml|crates\/[^/]+\/src\/(?:lib|main|runtime)\.rs|crates\/[^/]+\/tests\/[^/]+\.rs|src\/(?:lib|main)\.rs|src\/index\.(?:js|ts)|apps\/mobile\/src\/[^/]+\.ts)$/;
const MAX_EXCERPT_FILES = 12;
const MAX_EXCERPT_FILE_BYTES = 6144;
const MAX_TOTAL_EXCERPT_BYTES = 32 * 1024;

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
export function collectWorkspaceContext(workspacePath: string): WorkspaceContextSummary {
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
  for (const relPath of files) {
    if (excerptCount >= MAX_EXCERPT_FILES || totalExcerptBytes >= MAX_TOTAL_EXCERPT_BYTES) break;
    if (!CONTEXT_EXCERPT_RE.test(relPath) || isProtectedPath(relPath)) continue;
    const absPath = join(absRoot, relPath);
    if (existsSync(absPath)) {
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
    }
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

export class OpenAICompatibleAdapter implements CodingAgentAdapter {
  readonly provider = "openai-compatible" as const;
  readonly model: string;
  readonly isPaid = true;
  readonly requiresExternalCli = false;
  private readonly baseUrl: string;
  private readonly apiKeyEnvVar: string;
  private readonly fetchImpl: typeof fetch;
  private readonly fixedCostEstimateUsd: number;

  constructor(options?: {
    model?: string;
    baseUrl?: string;
    apiKeyEnvVar?: string;
    fetchImpl?: typeof fetch;
    estimatedCostUsd?: number;
  }) {
    this.model = options?.model ?? (process.env.OPENAI_MODEL || "gpt-4.1-mini");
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
    const workspace = collectWorkspaceContext(request.workspacePath);
    const targetStack = resolveTargetStack({
      policy: request.policy,
      targetRepoPath: request.workspacePath,
    });
    const response = await this.fetchImpl(`${this.baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model: this.model,
        temperature: 0,
        max_tokens: 16384,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: prompt.text },
          {
            role: "user",
            content: JSON.stringify({
              spec: request.handoff.spec,
              targetStack,
              workspace,
              ...(request.repairContext ? { repairContext: request.repairContext } : {}),
            }),
          },
        ],
      }),
      signal: AbortSignal.timeout(request.timeoutMs),
    });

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

    const proposal = parseEditProposalJson(content);

    const changedFiles = applyWorkspaceEdits(request.workspacePath, proposal.files);
    return {
      schemaVersion: "1.0.0",
      runId: request.runId,
      handoffId: request.handoff.handoffId,
      specDigest: request.handoff.specDigest,
      provider: this.provider,
      model: this.model,
      promptDigest: prompt.digest,
      summary: sanitizeForDisplay(proposal.summary).slice(0, 2000),
      changedFiles,
      estimatedCostUsd: this.fixedCostEstimateUsd,
      durationMs: Math.max(1, Date.now() - start),
      completedAt: new Date().toISOString(),
    };
  }
}
