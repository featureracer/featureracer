import { type AgentResult, assertValidSchema, type ProviderName } from "@featureracer/core";
import { evaluateAgentRun } from "@featureracer/policy";
import type { AgentExecutionRequest, CodingAgentAdapter } from "./contract.ts";

export class AgentRegistry {
  private readonly adapters = new Map<ProviderName, CodingAgentAdapter>();

  register(adapter: CodingAgentAdapter): void {
    this.adapters.set(adapter.provider, adapter);
  }

  get(provider: ProviderName): CodingAgentAdapter {
    const adapter = this.adapters.get(provider);
    if (!adapter) {
      throw new Error(`No coding agent adapter registered for provider "${provider}".`);
    }
    return adapter;
  }

  listProviders(): ProviderName[] {
    return [...this.adapters.keys()];
  }

  async execute(provider: ProviderName, request: AgentExecutionRequest): Promise<AgentResult> {
    const adapter = this.get(provider);
    const estimatedCostUsd = adapter.estimateCostUsd(request);
    const decision = evaluateAgentRun(request.policy, {
      provider: adapter.provider,
      isPaid: adapter.isPaid,
      requiresExternalCli: adapter.requiresExternalCli,
      cliBinary: adapter.cliBinary,
      estimatedCostUsd,
    });
    if (!decision.allowed) {
      throw new Error(`Agent execution denied (${decision.code}): ${decision.reasons.join("; ")}`);
    }

    const result = await adapter.execute(request);
    assertValidSchema("agent-result", result);

    if (result.handoffId !== request.handoff.handoffId) {
      throw new Error("AgentResult handoffId mismatch.");
    }
    if (result.specDigest !== request.handoff.specDigest) {
      throw new Error("AgentResult specDigest mismatch.");
    }
    if (result.provider !== adapter.provider) {
      throw new Error("AgentResult provider mismatch.");
    }
    return result;
  }
}
