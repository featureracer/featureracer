<p align="center">
  <img src="assets/banner.svg" alt="Feature Racer — Clean-Room Product Intelligence to Independent Feature Engineering" width="960" />
</p>

<h1 align="center">Feature Racer</h1>

<p align="center">
  <strong>Automated clean-room specification engine, bot-to-bot handoff bridge, split-privilege GitHub Action, and CLI that turns multi-source release and documentation intelligence into verified, original features.</strong>
</p>

<p align="center">
  <a href="docs/clean-room-methodology.md">Clean-Room Architecture</a> ·
  <a href="docs/license-governance.md">License Governance</a> ·
  <a href="docs/reference-catalog.md">Reference Catalog</a> ·
  <a href="docs/configuration.md">Policy & Modes</a> ·
  <a href="docs/github-bot.md">GitHub Bot & Action</a> ·
  <a href="docs/live-onboarding.md">Live Setup Guide</a> ·
  <a href="SECURITY.md">Security Model</a>
</p>

---

> [!IMPORTANT]
> **Clean-room engineering and zero-competitor-mention guarantee:** Tracked product lists (`trackedSources`, `releaseTag`, product names, URLs) remain strictly inside Zone A intake and private secret-backed policy storage. Every downstream `CleanRoomSpec`, signed handoff, issue, generated source file, test, comment, and Pull Request is produced as standalone first-party work with deterministic fail-closed scanning (`scanSecrets`, `scanCleanRoomTaint`, `scanDownstreamMentions`).

## How It Works

Feature Racer runs **automated end-to-end by default** (`approvals.mode: "automated"`), with an **optional human approval/rejection gate** (`approvals.mode: "approval_required"`). It supports two delivery topologies controlled by `handoff-mode`:

- **Bot-to-Bot Split Mode (`handoff-mode: github_issue`, recommended when paired with an implementation bot):** Feature Racer owns Zone A only (`intake -> sign -> publish-spec` + `qa-respond`), opening Ed25519-signed `[feature]` GitHub Issues with zero competitor leaks for a peer bot (such as HexyBot) to implement, test, and review.
- **Built-In All-in-One Mode (`handoff-mode: builtin`):** Runs `intake -> sign -> engineer -> publish -> review` inside Feature Racer with `provider: auto` (`openai-compatible` / Gemini / `anthropic` / `synthetic`), unit + E2E + placeholder/test quality gates, and optional auto-review, auto-fix, and auto-merge.

```mermaid
flowchart LR
    S["Public Releases & Docs (Zone A)"] --> F["Schema, Secret, Taint & License Gates"]
    F --> D["Behavioral CleanRoomSpec (Opaque Digests Only)"]
    D --> M{"Policy approvals.mode"}
    M -->|automated default| AS["Sign Handoff (Automation Principal)"]
    M -->|approval_required| HM["Wait for Maintainer @featureracer approve / reject"]
    HM -->|approve| HS["Sign Handoff (Human User)"]
    AS --> H{"handoff-mode"}
    HS --> H
    H -->|github_issue| PS["publish-spec: Signed [feature] Issue + qa-respond"]
    PS --> HB["Peer Implementation Bot (e.g. HexyBot)"]
    H -->|builtin| B["Zone B Sandbox + provider: auto + Unit/E2E Gates"]
    B --> L["Hash-Chained Ledger + Draft PR + Optional Auto-Review/Merge"]
```

## Key Capabilities

### Multi-Source Monitoring & Opaque State Ledger

- Monitors both **GitHub Releases** and **closed-source `publicDocsUrls`** (HTTPS Markdown/HTML with SSRF private-IP rejection, bounded redirects, challenge skipping, and brand/markdown stripping).
- Stores only 16-character SHA-256 source/release digests on orphan branch `refs/heads/featureracer-state` so target repositories contain zero tracked source names or release tags (supports both SHA-1 and SHA-256 GitHub repositories).
- **License-aware rules:** `public_behavioral_only` is mandatory for proprietary or non-permissive sources; `licensed_oss_reference` is rejected unless `licenseClass === "permissive_oss"`, `intake.licensePolicyMode === "license_aware"`, `spdxLicense` is allowlisted, and `features.sourceCodeResearch === true`.

### Configurable Target Stack Policy (`targetProject`)

- `stackResolutionMode`: `"infer_if_empty"` (default) or `"explicit"` (`primaryLanguage` required).
- `languagePreference`: efficiency-first ordered default `["rust", "go", "typescript", "javascript", "python"]` (also supports `"zig"`).
- `formFactors`: any subset of `cli`, `tui`, `server`, `desktop`, `library`, `web`, `mobile`, paired with optional `mobileFramework` (`"react_native"`, `"native_swift_kotlin"`, `"flutter"`), `containerized`, `basicRequirements`, `moduleDir`, and `autoBootstrapEmptyRepo`.

### Verification & PR Automation Gates

- `verification.requiredChecks` (e.g. `cargo test --workspace`), optional `verification.e2eChecks` (e.g. mobile/server E2E), `requireTestsInPatch`, and `forbidPlaceholders` (blocks `todo!()`, `unimplemented!()`, stub comments).
- `github.prAutomation`: optional `autoReview`, `autoFix`, `autoApprove`, `autoMerge`, `mergeMethod` (`squash`/`merge`/`rebase`), and `maxFixAttempts`.
- `github.issueHandoff`: `mode` (`"builtin"` | `"github_issue"`), `labels`, `peerBotMention`, and `trustedPeerBotLogins` (Bot senders allowed strictly for `question`, never `approve`/`reject`/`propose`/`race`/`verify`/`status`).

## Safety Kill-Switches (Default Policy)

Every live network, paid model, external CLI, and write capability defaults to `false`:

| Flag                                | Default | Protection                                                   |
| ----------------------------------- | ------- | ------------------------------------------------------------ |
| `features.liveCompetitorMonitoring` | `false` | Blocks `live_web_scrape` and public release polling          |
| `features.sourceCodeResearch`       | `false` | Blocks `competitor_source_code` and `licensed_oss_reference` |
| `features.paidModelCalls`           | `false` | Blocks paid API adapters and enforces `$0` budget            |
| `features.productionRepoWrites`     | `false` | Restricts GitHub transport to `DryRunGitHubTransport`        |
| `features.externalCliAgents`        | `false` | Blocks subprocess CLI coding agents                          |

## Quickstart (Offline Synthetic Demo)

Requires Node.js 24, Git, and pnpm.

```sh
pnpm install --ignore-scripts
pnpm run check
pnpm run demo
```

`pnpm run check` runs Biome lint/formatting, `tsc --noEmit`, `node --test test/*.test.ts`, `esbuild` bundles (`dist/cli.js`, `dist/action/index.js`, `dist/bot/server.js`), and the compiled CLI smoke test.

## Production Setup Checklist

Follow the full copy-pasteable runbook in [docs/live-onboarding.md](docs/live-onboarding.md):

1. Generate an Ed25519 handoff keypair (`node dist/cli.js init`) and create protected environment `featureracer-signer`.
2. Author and validate your secret-backed control-plane policy (`node dist/cli.js policy check --config <policy.json>`), then upload single-line base64 to `FEATURERACER_CONTROL_POLICY_JSON`.
3. Install [examples/workflows/featureracer-automated.yml](examples/workflows/featureracer-automated.yml) and [examples/workflows/featureracer-qa.yml](examples/workflows/featureracer-qa.yml) pinned to `featureracer/featureracer@b66da9e009f079cd3fb9b4e42816e1c5875dcbadf0a4ada6a24666bcb6adeb5f # v0.7.0`.
4. Choose **Bot-to-Bot Split Mode** (configure `HEXYBOT_TRUSTED_SPEC_BOTS` on the target repo) and/or **Built-In Mode** (configure `OPENAI_API_KEY` + optional `OPENAI_BASE_URL`/`OPENAI_MODEL` or `ANTHROPIC_API_KEY`).
5. Optionally configure GitHub App credentials (`FEATURERACER_APP_ID` + `FEATURERACER_APP_PRIVATE_KEY`) for short-lived installation tokens, formal `APPROVE` badges, and PR CI triggers.

## GitHub Action Phases (`action.yml`)

| Phase          | Purpose                                                                                                                 |
| -------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `intake`       | Ingests `monitor`, `signal-json`, `signal-path`, or dispatch inputs; emits `CleanRoomSpec` packet                       |
| `sign`         | Signs handoff inside `featureracer-signer` with Ed25519 private key                                                     |
| `publish-spec` | Verifies handoff, deduplicates open issues by `` `specId` ``, publishes signed `[feature]` issue, persists opaque state |
| `qa-respond`   | Handles `@featureracer question <spec-id> <question>` from humans or allowlisted peer bots with behavioral-only replies |
| `engineer`     | Runs `provider` (`auto`, `synthetic`, `openai-compatible`, `anthropic`) inside `IsolatedSandbox` with unit + E2E checks |
| `publish`      | Re-verifies handoff & `patchDigest`, scans leaks, pushes branch, opens Draft PR, persists opaque state                  |
| `review`       | Auto-reviews, resolves barrel export conflicts, re-verifies checks, posts review, marks ready, and optionally merges    |
| `issue-intake` | Classifies inbound public issues (`enhancement`, `bug`, `question`) and emits clean signals                             |
| `app-check`    | Validates GitHub App ID and private key token minting                                                                   |

## Secrets & Variables Reference

| Name                                     | Kind                | Scope                     | Purpose                                                                           |
| ---------------------------------------- | ------------------- | ------------------------- | --------------------------------------------------------------------------------- |
| `FEATURERACER_CONTROL_POLICY_JSON`       | Secret (base64)     | Repository                | Control-plane policy JSON including `trackedSources`                              |
| `FEATURERACER_SIGNING_PRIVATE_KEY`       | Secret (base64)     | Env `featureracer-signer` | Ed25519 PKCS#8 PEM private key (`sign` phase only)                                |
| `FEATURERACER_SIGNING_PUBLIC_KEY`        | Variable (PEM)      | Repository                | Ed25519 SPKI PEM public key (`engineer`, `publish`, `publish-spec`, `qa-respond`) |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`   | Secret              | Repository                | Provider API key (`engineer` job only, `builtin` mode)                            |
| `OPENAI_BASE_URL` / `OPENAI_MODEL`       | Variable            | Repository                | Optional OpenAI-compatible endpoint (e.g. Gemini) & model                         |
| `ANTHROPIC_BASE_URL` / `ANTHROPIC_MODEL` | Variable            | Repository                | Optional Anthropic endpoint & model                                               |
| `FEATURERACER_APP_ID`                    | Variable            | Repository                | Optional GitHub App numeric ID                                                    |
| `FEATURERACER_APP_PRIVATE_KEY`           | Secret (base64)     | Repository                | Optional GitHub App private key PEM                                               |
| `FEATURERACER_REVIEWER_TOKEN`            | Secret              | Repository                | Optional distinct reviewer PAT for formal `APPROVE`                               |
| `FEATURERACER_UPSTREAM_STATE`            | Variable (JSON)     | Repository                | Optional seed opaque digest map                                                   |
| `HEXYBOT_TRUSTED_SPEC_BOTS`              | Variable (JSON/b64) | Target repo (HexyBot)     | Trusted `{ login, keyId, publicKeyPem }` list for HexyBot intake                  |

## CLI Reference

```sh
# Initialize local policy, license mode, approval mode, and 0600 Ed25519 signing keys
node dist/cli.js init --dir .featureracer --license-mode always_clean_room --approval-mode automated

# Validate policy invariants, targetProject, issueHandoff, and tracked sources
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

# Run self-hosted webhook server (dry-run by default)
FEATURERACER_WEBHOOK_SECRET="replace-with-strong-secret" node dist/cli.js bot serve --port 8787 --config config/featureracer.default.json

# Run complete multi-source automated offline showcase
node dist/cli.js demo
```

## Workflows

- **Automated split-job workflow (default):** [examples/workflows/featureracer-automated.yml](examples/workflows/featureracer-automated.yml) supports `handoff-mode: github_issue` (default) and `handoff-mode: builtin`, keeping top-level `permissions: {}`.
- **Clean-room Q&A workflow:** [examples/workflows/featureracer-qa.yml](examples/workflows/featureracer-qa.yml) answers `@featureracer question <spec-id> <question>` comments from maintainers or allowlisted peer bots.
- **Approval-gated workflow (optional):** [examples/workflows/featureracer.yml](examples/workflows/featureracer.yml) supports `@featureracer propose`, `@featureracer approve`, and `@featureracer reject` comment gates.

## Repository Layout

- `packages/core`: Canonical JSON, SHA-256 digests, draft 2020-12 schema validator, secret/taint/downstream-mention/path scanners.
- `packages/policy`: Policy loader, license governance, `targetProject` stack resolver, automated/approval/PR gate evaluators.
- `packages/handoff`: Ed25519 keys, clean-room spec synthesizer, signed handoff & `CleanRoomChannel` verifier.
- `packages/provenance`: Append-only SHA-256 hash-chained JSONL ledger and PR receipt builder.
- `packages/agents`: Provider-agnostic registry (`synthetic`, `openai-compatible`, `anthropic`, `external-cli`).
- `packages/runner`: Ephemeral `IsolatedSandbox`, sanitized `execFile` verifier (unit + E2E + quality gates), pipeline orchestrator.
- `packages/github`: Command parser (including bot-gated `question`), HMAC webhook verifier, release/docs monitor, opaque state ledger (`sha1`/`sha256`), issue/PR transports, split-phase Action runner.
- `apps/cli` & `apps/github-bot`: Operator CLI, webhook server, and GitHub Action (`action.yml`).
- `schemas/`, `prompts/`, `config/`, `fixtures/`, `examples/workflows/`, `assets/`, `docs/`.
