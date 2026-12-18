<p align="center">
  <img src="assets/banner.svg" alt="Feature Racer — Clean-Room Product Intelligence to Independent Feature Engineering" width="960" />
</p>

<h1 align="center">Feature Racer</h1>

<p align="center">
  <strong>Automated clean-room engineering bot, split-privilege GitHub Action, and CLI that turns multi-source release intelligence into verified, original GitHub Draft PRs.</strong>
</p>

<p align="center">
  <a href="docs/clean-room-methodology.md">Clean-Room Architecture</a> ·
  <a href="docs/license-governance.md">License Governance</a> ·
  <a href="docs/reference-catalog.md">Reference Catalog</a> ·
  <a href="docs/configuration.md">Policy & Modes</a> ·
  <a href="docs/github-bot.md">GitHub Bot & Action</a> ·
  <a href="docs/live-onboarding.md">Live Onboarding</a> ·
  <a href="SECURITY.md">Security Model</a>
</p>

---

> [!IMPORTANT]
> **Clean-room engineering and zero-competitor-mention guarantee:** Competitor/reference tracking (`trackedSources`, `releaseTag`, product names, URLs) stays strictly inside Zone A intake and private audit logs. Every downstream `CleanRoomSpec`, signed handoff, generated source file, test, issue comment, and Draft PR is written as standalone first-party work with deterministic leak-scanning (`scanDownstreamMentions`) enforcing zero competitor names, URLs, or copying language.

## How It Works

Feature Racer supports **automated end-to-end execution by default** (`approvals.mode: "automated"`), with an **optional human approval/rejection gate** (`approvals.mode: "approval_required"`) triggered via `@featureracer approve` / `@featureracer reject`.

```mermaid
flowchart LR
    S["Multi-Source Release Signals (Zone A)"] --> F["Schema, Secret, Taint & License Gates"]
    F --> D["Behavioral CleanRoomSpec (Opaque Digests Only)"]
    D --> M{"Policy approvals.mode"}
    M -->|automated default| AS["Sign Handoff (Automation Principal)"]
    M -->|approval_required| HM["Wait for Maintainer @featureracer approve / reject"]
    HM -->|approve| HS["Sign Handoff (Human User)"]
    AS --> AG["Ed25519 Airgap Verification"]
    HS --> AG
    AG --> B["Zone B Isolated Sandbox + Agent + Deterministic Checks"]
    B --> L["Hash-Chained Provenance Ledger + Draft PR (Zero Competitor Mentions)"]
```

## Multi-Source Release Review

Track multiple upstream products and per-release versions (`intake.trackedSources[]` + `releaseTag`) in `config/featureracer.default.json`:

- **License-aware rules:** `public_behavioral_only` is mandatory for proprietary or non-permissive products; `licensed_oss_reference` is rejected at policy load unless `licenseClass === "permissive_oss"` AND `features.sourceCodeResearch === true`.
- **Multi-signal synthesis:** `draftCleanRoomSpecFromSignals` merges behavioral capabilities from multiple tracked releases into a single clean-room `CleanRoomSpec` carrying only opaque SHA-256 `provenanceRefs`.
- **Downstream cleanliness:** `evaluateSpecDraft`, `evaluatePatch`, and `renderDraftPrBody` run `scanSecrets`, `scanCleanRoomTaint`, and `scanDownstreamMentions` fail-closed before any agent runs or PR renders.

## Safety Kill-Switches (Default Policy)

Every live network, paid model, external CLI, and write capability defaults to `false`:

| Flag                                | Default | Protection                                                   |
| ----------------------------------- | ------- | ------------------------------------------------------------ |
| `features.liveCompetitorMonitoring` | `false` | Blocks `live_web_scrape` signals                             |
| `features.sourceCodeResearch`       | `false` | Blocks `competitor_source_code` and `licensed_oss_reference` |
| `features.paidModelCalls`           | `false` | Blocks paid LLM API adapters and enforces `$0` budget        |
| `features.productionRepoWrites`     | `false` | Restricts GitHub transport to `DryRunGitHubTransport`        |
| `features.externalCliAgents`        | `false` | Blocks subprocess CLI coding agents                          |

## Quickstart (Offline Synthetic Demo)

Requires Node.js 24, Git, and pnpm.

```sh
pnpm install --ignore-scripts
pnpm run check
pnpm run demo
```

`pnpm run check` verifies Biome lint/formatting, `tsc --noEmit`, the full `node:test` suite, `esbuild` bundles (`dist/cli.js`, `dist/action/index.js`, `dist/bot/server.js`), and the compiled CLI smoke test.

## CLI Reference

```sh
# Initialize local policy, license mode, approval mode, and 0600 Ed25519 signing keys
node dist/cli.js init --dir .featureracer --license-mode always_clean_room --approval-mode automated

# Validate policy invariants, approval mode, and tracked sources
node dist/cli.js policy check --config config/featureracer.default.json

# Synthesize a single behavioral CleanRoomSpec from multiple release signals
node dist/cli.js intake \
  --intel fixtures/intelligence/approved-rate-limit-header.json \
  --intel fixtures/intelligence/approved-retry-jitter-guidance.json \
  --out spec.json

# Human approval path (when approvals.mode is "approval_required")
node dist/cli.js approve --spec spec.json --approver maintainer --key .featureracer/keys/handoff.private.pem --out handoff.json

# Verify handoff and run isolated Zone B engineering + checks
node dist/cli.js verify-handoff --handoff handoff.json --pubkey .featureracer/keys/handoff.public.pem
node dist/cli.js run --handoff handoff.json --pubkey .featureracer/keys/handoff.public.pem --repo fixtures/target-repo --ledger provenance.jsonl

# Verify tamper-evident provenance ledger
node dist/cli.js provenance verify --ledger provenance.jsonl --pubkey .featureracer/keys/handoff.public.pem

# Run complete multi-source automated offline showcase
node dist/cli.js demo
```

## GitHub Workflows & Self-Hosted Bot

- **Automated split-job workflow (default):** [examples/workflows/featureracer-automated.yml](examples/workflows/featureracer-automated.yml) runs `intake -> sign -> engineer -> publish` with empty top-level `permissions: {}`.
- **Approval-gated workflow (optional):** [examples/workflows/featureracer.yml](examples/workflows/featureracer.yml) supports `@featureracer propose`, `@featureracer approve`, and `@featureracer reject` comment gates.
- **Self-hosted webhook server:** `FEATURERACER_WEBHOOK_SECRET="..." node dist/cli.js bot serve --port 8787` verifies HMAC-SHA256 webhook signatures and deduplicates deliveries.

## Repository Layout

- `packages/core`: Canonical JSON, SHA-256 digests, draft 2020-12 schema validator, secret/taint/downstream-mention/path scanners.
- `packages/policy`: Policy loader, tracked-source license invariants, automated/approval gate evaluators.
- `packages/handoff`: Ed25519 keys, multi-signal clean-room spec synthesizer, handoff signer & verifier.
- `packages/provenance`: Append-only SHA-256 hash-chained JSONL ledger and PR receipt builder.
- `packages/agents`: Provider-agnostic registry (`synthetic`, `openai-compatible`, `anthropic`, `external-cli`).
- `packages/runner`: Ephemeral `IsolatedSandbox`, sanitized `execFile` verifier, and automated/manual pipeline orchestrator.
- `packages/github`: Command parser, HMAC webhook verifier, delivery deduplicator, dry-run/REST transports, and split-phase Action runner.
- `apps/cli` & `apps/github-bot`: Operator CLI, webhook server, and GitHub Action (`action.yml`).
- `schemas/`, `prompts/`, `config/`, `fixtures/`, `assets/`, `docs/`.
