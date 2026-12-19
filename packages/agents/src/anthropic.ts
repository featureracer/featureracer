import { type AgentResult, sanitizeForDisplay } from "@featureracer/core";
import { resolveTargetStack } from "@featureracer/policy";
import {
  type AgentExecutionRequest,
  type CodingAgentAdapter,
  loadAgentPrompt,
} from "./contract.ts";
import {
  applyWorkspaceEdits,
  collectWorkspaceContext,
  extractPriorityExcerptPaths,
  type FileEditProposal,
  fetchWithTransientRetry,
  parseEditProposalJson,
} from "./openai-compatible.ts";

export class AnthropicAdapter implements CodingAgentAdapter {
  readonly provider = "anthropic" as const;
  readonly model: string;
  readonly isPaid = true;
  readonly requiresExternalCli = false;
  private readonly retryBaseDelayMs: number;
  private readonly baseUrl: string;
  private readonly apiKeyEnvVar: string;
  private readonly fetchImpl: typeof fetch;
  private readonly fixedCostEstimateUsd: number;

  constructor(options?: {
    model?: string;
    retryBaseDelayMs?: number;
    baseUrl?: string;
    apiKeyEnvVar?: string;
    fetchImpl?: typeof fetch;
    estimatedCostUsd?: number;
  }) {
    this.model = options?.model ?? (process.env.ANTHROPIC_MODEL || "claude-sonnet-4-5");
    this.retryBaseDelayMs = options?.retryBaseDelayMs ?? 1500;
    this.baseUrl = (
      options?.baseUrl ??
      (process.env.ANTHROPIC_BASE_URL || "https://api.anthropic.com/v1")
    ).replace(/\/+$/, "");
    this.apiKeyEnvVar = options?.apiKeyEnvVar ?? "ANTHROPIC_API_KEY";
    this.fetchImpl = options?.fetchImpl ?? fetch;
    this.fixedCostEstimateUsd = options?.estimatedCostUsd ?? 0.08;
  }

  estimateCostUsd(): number {
    return this.fixedCostEstimateUsd;
  }

  async execute(request: AgentExecutionRequest): Promise<AgentResult> {
    if (!request.policy.features.paidModelCalls) {
      throw new Error("AnthropicAdapter blocked: features.paidModelCalls is false.");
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
    let proposal: FileEditProposal | undefined;
    let payload: Record<string, unknown> = baseUserPayload;

    for (let formatAttempt = 1; formatAttempt <= 2; formatAttempt += 1) {
      const response = await fetchWithTransientRetry(
        this.fetchImpl,
        `${this.baseUrl}/messages`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-api-key": apiKey,
            "anthropic-version": "2023-06-01",
          },
          body: JSON.stringify({
            model: this.model,
            max_tokens: 16384,
            system: prompt.text,
            messages: [{ role: "user", content: JSON.stringify(payload) }],
          }),
        },
        { deadlineMs, baseDelayMs: this.retryBaseDelayMs },
      );

      if (!response.ok) {
        const errText = sanitizeForDisplay(await response.text());
        throw new Error(`Anthropic request failed (${response.status}): ${errText.slice(0, 200)}`);
      }

      const data = (await response.json()) as {
        content?: Array<{ type?: string; text?: string }>;
      };
      const text = data.content?.find((item) => item.type === "text")?.text;
      if (!text) {
        throw new Error("Anthropic response missing text content block.");
      }

      try {
        proposal = parseEditProposalJson(text);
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
      throw new Error("Anthropic response did not produce a valid edit proposal.");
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
