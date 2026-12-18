import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { type AgentResult, isProtectedPath, sanitizeForDisplay } from "@featureracer/core";
import {
  type AgentExecutionRequest,
  type CodingAgentAdapter,
  loadAgentPrompt,
} from "./contract.ts";

export type FileEditProposal = {
  summary: string;
  files: Array<{ path: string; content: string }>;
};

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
    this.model = options?.model ?? "gpt-4.1-mini";
    this.baseUrl = (options?.baseUrl ?? "https://api.openai.com/v1").replace(/\/+$/, "");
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
    const response = await this.fetchImpl(`${this.baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model: this.model,
        temperature: 0,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: prompt.text },
          { role: "user", content: JSON.stringify({ spec: request.handoff.spec }) },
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

    const proposal = JSON.parse(content) as FileEditProposal;
    if (!proposal || typeof proposal.summary !== "string" || !Array.isArray(proposal.files)) {
      throw new Error("Invalid edit proposal JSON from OpenAI-compatible provider.");
    }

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
