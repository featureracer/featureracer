import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { type AgentResult, sanitizeForDisplay } from "@featureracer/core";
import {
  type AgentExecutionRequest,
  type CodingAgentAdapter,
  loadAgentPrompt,
} from "./contract.ts";

const execFileAsync = promisify(execFile);

const SAFE_ENV_KEYS = ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "NODE_ENV"] as const;

export function buildCliSanitizedEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of SAFE_ENV_KEYS) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  return env;
}

export class ExternalCliAgentAdapter implements CodingAgentAdapter {
  readonly provider = "external-cli" as const;
  readonly model: string;
  readonly isPaid = false;
  readonly requiresExternalCli = true;
  readonly cliBinary: string;
  private readonly estimatedCost: number;

  constructor(options: { cliBinary: string; model?: string; estimatedCostUsd?: number }) {
    this.cliBinary = options.cliBinary;
    this.model = options.model ?? `cli:${options.cliBinary}`;
    this.estimatedCost = options.estimatedCostUsd ?? 0;
  }

  estimateCostUsd(): number {
    return this.estimatedCost;
  }

  async execute(request: AgentExecutionRequest): Promise<AgentResult> {
    if (!request.policy.features.externalCliAgents) {
      throw new Error("ExternalCliAgentAdapter blocked: features.externalCliAgents is false.");
    }
    if (!request.policy.agents.allowedCliBinaries.includes(this.cliBinary)) {
      throw new Error(`CLI binary "${this.cliBinary}" is not allowlisted by policy.`);
    }

    const start = Date.now();
    const prompt = loadAgentPrompt("feature-engineer.md");
    const scratchDir = mkdtempSync(join(tmpdir(), "featureracer-cli-handoff-"));
    const handoffPath = join(scratchDir, "handoff.json");

    try {
      writeFileSync(handoffPath, JSON.stringify(request.handoff, null, 2), {
        mode: 0o600,
        encoding: "utf8",
      });

      const { stdout } = await execFileAsync(
        this.cliBinary,
        ["--handoff", handoffPath, "--workspace", request.workspacePath],
        {
          cwd: request.workspacePath,
          env: buildCliSanitizedEnv(),
          timeout: request.timeoutMs,
          maxBuffer: 256 * 1024,
          encoding: "utf8",
        },
      );

      const parsed = JSON.parse(stdout.trim()) as {
        summary?: string;
        changedFiles?: string[];
      };

      if (!parsed || typeof parsed.summary !== "string" || !Array.isArray(parsed.changedFiles)) {
        throw new Error("External CLI agent output must be JSON with summary and changedFiles.");
      }

      return {
        schemaVersion: "1.0.0",
        runId: request.runId,
        handoffId: request.handoff.handoffId,
        specDigest: request.handoff.specDigest,
        provider: this.provider,
        model: this.model,
        promptDigest: prompt.digest,
        summary: sanitizeForDisplay(parsed.summary).slice(0, 2000),
        changedFiles: parsed.changedFiles,
        estimatedCostUsd: this.estimatedCost,
        durationMs: Math.max(1, Date.now() - start),
        completedAt: new Date().toISOString(),
      };
    } finally {
      rmSync(scratchDir, { recursive: true, force: true });
    }
  }
}
