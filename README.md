# Feature Racer

Self-hostable GitHub bot, split-privilege GitHub Action, and CLI platform that transforms approved product intelligence into independently engineered features across a strict clean-room boundary.

## Architecture Overview

Feature Racer enforces a three-zone boundary so product intelligence never leaks third-party implementation details into feature code, and coding agents never hold signing keys or repository write tokens.

```text
[Zone A: Intake & Synthesis]
  IntelligenceSignal -> policy & clean-room taint filter -> CleanRoomSpec
          |
          v  (human maintainer approval + Ed25519 signature)
[Signed Handoff Airgap]
  SignedHandoff (policyDigest, specDigest, payloadDigest, TTL, keyId)
          |
          v  (fail-closed Ed25519 & taint re-verification)
[Zone B: Isolated Engineering & Verification]
  IsolatedSandbox (git clone, sanitized env, zero secrets)
    -> CodingAgentAdapter (synthetic offline default)
    -> Deterministic verifier (path rules, secret scan, required checks)
    -> VerificationReceipt
          |
          v
[Zone C: Provenance & Draft PR Publication]
  ProvenanceLedger (append-only SHA-256 chain + optional Ed25519 entry sigs)
    -> DryRunGitHubTransport (default) or authorized RestGitHubTransport
```

## Safety Kill-Switches (Default Policy)

Every live external capability is disabled by default in `config/featureracer.default.json`:

| Flag                                | Default | Purpose                                               |
| ----------------------------------- | ------- | ----------------------------------------------------- |
| `features.liveCompetitorMonitoring` | `false` | Blocks `live_web_scrape` signals during intake        |
| `features.sourceCodeResearch`       | `false` | Blocks `competitor_source_code` signals during intake |
| `features.paidModelCalls`           | `false` | Blocks paid LLM API adapters and enforces `$0` budget |
| `features.productionRepoWrites`     | `false` | Blocks live GitHub REST writes (dry-run only)         |
| `features.externalCliAgents`        | `false` | Blocks subprocess CLI agent execution                 |

## Quickstart (Offline Synthetic Mode)

Requires Node.js 24, Git, and pnpm.

```sh
pnpm install --ignore-scripts
pnpm run check
pnpm run demo
```

`pnpm run check` runs Biome lint/format verification, TypeScript typechecking (`tsc --noEmit`), the full `node:test` suite, `esbuild` bundling (`dist/cli.js`, `dist/action/index.js`, `dist/bot/server.js`), and the built CLI smoke test.

## CLI Commands

```sh
node dist/cli.js init --dir .featureracer
node dist/cli.js policy check --config config/featureracer.default.json
node dist/cli.js intake --intel fixtures/intelligence/approved-rate-limit-header.json --out spec.json
node dist/cli.js approve --spec spec.json --approver maintainer --key .featureracer/keys/handoff.private.pem --out handoff.json
node dist/cli.js verify-handoff --handoff handoff.json --pubkey .featureracer/keys/handoff.public.pem
node dist/cli.js run --handoff handoff.json --pubkey .featureracer/keys/handoff.public.pem --repo fixtures/target-repo --ledger provenance.jsonl
node dist/cli.js provenance verify --ledger provenance.jsonl --pubkey .featureracer/keys/handoff.public.pem
node dist/cli.js demo
```

## Repository Structure

- `packages/core`: Canonical JSON, SHA-256 digests, draft 2020-12 JSON schema validator, secret/taint/path sanitizers.
- `packages/policy`: Policy loader, immutable safety invariants, and fail-closed stage evaluators.
- `packages/handoff`: Ed25519 key management, clean-room spec drafting, handoff signing, and envelope verification.
- `packages/provenance`: Append-only SHA-256 hash-chained JSONL ledger and Markdown provenance manifest builder.
- `packages/agents`: Provider-agnostic coding-agent registry (`synthetic`, `openai-compatible`, `anthropic`, `external-cli`).
- `packages/runner`: Ephemeral isolated git sandboxes, sanitized check execution, and end-to-end pipeline orchestration.
- `packages/github`: Bot command parser, HMAC webhook verifier, delivery deduplicator, dry-run/REST transports, and split-job phase runner.
- `apps/cli`: Self-contained operator CLI.
- `apps/github-bot`: Self-hosted HTTP webhook server and GitHub Action entrypoint (`action.yml`).
- `schemas/`, `prompts/`, `config/`, `fixtures/`: Versioned contracts, agent prompts, default configurations, and synthetic test data.

## Documentation

- [Architecture](docs/architecture.md)
- [Configuration and Policy Reference](docs/configuration.md)
- [Provider Adapters](docs/providers.md)
- [GitHub Bot and Action Deployment](docs/github-bot.md)
- [Implementation Backlog](docs/backlog.md)
- [ADR 0001: Architecture and Assumptions](docs/adr/0001-architecture-and-assumptions.md)
- [Security Policy](SECURITY.md)
