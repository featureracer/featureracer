# Provider-Agnostic Coding Agent Adapters

Zone B executes coding work behind the `CodingAgentAdapter` interface in `packages/agents/src/contract.ts` and `AgentRegistry` in `packages/agents/src/registry.ts`.

## Registered Adapters

| Provider            | Adapter                   | Paid | External CLI | Default Policy State                 |
| ------------------- | ------------------------- | ---- | ------------ | ------------------------------------ |
| `synthetic`         | `SyntheticCodingAgent`    | No   | No           | Allowed (offline deterministic)      |
| `openai-compatible` | `OpenAICompatibleAdapter` | Yes  | No           | Blocked (`paidModelCalls: false`)    |
| `anthropic`         | `AnthropicAdapter`        | Yes  | No           | Blocked (`paidModelCalls: false`)    |
| `external-cli`      | `ExternalCliAgentAdapter` | No   | Yes          | Blocked (`externalCliAgents: false`) |

## Defense-in-Depth Gating

Every non-synthetic adapter enforces safety gates in both `AgentRegistry.execute` and the adapter's own `execute` method:

1. `policy.agents.allowedProviders` must include the provider.
2. `OpenAICompatibleAdapter` and `AnthropicAdapter` require `policy.features.paidModelCalls === true`, a valid API key in the configured environment variable (`OPENAI_API_KEY` or `ANTHROPIC_API_KEY`), and `estimatedCostUsd <= policy.agents.maxBudgetUsd`.
3. `ExternalCliAgentAdapter` requires `policy.features.externalCliAgents === true`, exact binary membership in `policy.agents.allowedCliBinaries`, and executes via `execFile` (never `shell: true`) with a stripped environment (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, `NODE_ENV`).
4. Any file write proposed by an adapter passes `isProtectedPath` and workspace containment checks before touching disk, then undergoes independent post-patch `verifyWorkspace` validation.
