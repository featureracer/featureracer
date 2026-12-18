# Implementation Backlog

Phases 0–5 implement the self-hostable offline MVP with multi-source release review, automated-by-default and optional maintainer-approval modes, zero-competitor-mention downstream guarantees, cryptographic handoffs, isolated sandboxes, provenance tracking, CLI, GitHub Actions, branding assets, and webhook bot server.

## Phase 0 — Monorepo Bootstrap, Schemas, Prompts & Fixtures

- [x] Initialize Node 24 TypeScript ESM monorepo (`pnpm-workspace.yaml`, `tsconfig.base.json`, `biome.json`).
- [x] Author draft 2020-12 JSON schemas in `schemas/*.schema.json`.
- [x] Author versioned Zone A/B/C prompts in `prompts/*.md`.
- [x] Add automated default policy (`config/featureracer.default.json`), approval-gated example (`config/featureracer.example.json`), and synthetic test fixtures (`fixtures/`).

## Phase 1 — Core Primitives & Policy Engine (`@featureracer/core`, `@featureracer/policy`)

- [x] Canonical JSON serialization, SHA-256 digests, schema validator, secret/taint/downstream-mention/path sanitizers.
- [x] Fail-closed policy loader, tracked-source license invariants, automated/approval gate evaluators.
- [x] Unit tests in `test/core.test.ts` and `test/policy.test.ts`.

## Phase 2 — Signed Handoffs & Provenance (`@featureracer/handoff`, `@featureracer/provenance`)

- [x] Ed25519 key generation (`0600` private key permissions), multi-signal clean-room spec drafting (`draftCleanRoomSpecFromSignals`), envelope signing and verification.
- [x] Append-only hash-chained JSONL ledger, optional entry signing, and neutral PR receipt generator.
- [x] Unit and tamper-detection tests in `test/handoff.test.ts` and `test/provenance.test.ts`.

## Phase 3 — Agents & Isolated Runner (`@featureracer/agents`, `@featureracer/runner`)

- [x] Provider-agnostic `AgentRegistry` with gated `SyntheticCodingAgent`, `OpenAICompatibleAdapter`, `AnthropicAdapter`, and `ExternalCliAgentAdapter`.
- [x] Ephemeral git sandbox (`IsolatedSandbox`), sanitized `execFile` verification runner, and automated + manual `FeatureRacerPipeline`.
- [x] Provider gating and end-to-end sandbox tests in `test/agents.test.ts` and `test/e2e-pipeline.test.ts`.

## Phase 4 — GitHub Bot, Split-Job Action & CLI (`@featureracer/github`, `apps/github-bot`, `apps/cli`)

- [x] Strict `@featureracer` / `/featureracer` command parser (`propose`, `race`, `approve`, `reject`, `status`, `verify`) ignoring bots, edits, quotes, and code fences.
- [x] Timing-safe HMAC-SHA256 webhook verification, replay deduplication, dry-run/REST transports, zero-competitor-mention PR renderer, and split-privilege Action phase runner.
- [x] Self-hosted HTTP webhook server, `action.yml`, automated & approval-gated example workflows, and full CLI (`apps/cli/src/cli.ts`).
- [x] Integration tests in `test/github.test.ts`.

## Phase 5 — Bundles, Brand Assets & Documentation

- [x] `esbuild` bundles (`dist/cli.js`, `dist/action/index.js`, `dist/bot/server.js`) and `scripts/test-dist.ts` verification.
- [x] Vector logo and banner (`assets/logo.svg`, `assets/banner.svg`), flagship `README.md`, clean-room methodology (`docs/clean-room-methodology.md`), reference catalog (`docs/reference-catalog.md`), configuration, security, provider, GitHub bot, and ADR documentation.

## Phase 6 — Private `littlehelperbot` Rollout & Live Integrations (Pending Owner Authorization)

- [ ] Disambiguate target `openbot` repository URL and confirm `public_behavioral_only` clean-room ingestion rules.
- [ ] Create private `littlehelperbot` repository, install Feature Racer bot workflow, and run initial clean-room release review.
- [ ] Implement GitHub App JWT + installation access token broker for short-lived write credentials when `productionRepoWrites` is enabled.
- [ ] Run authorized live model smoke checks (`OpenAICompatibleAdapter` / `AnthropicAdapter`) with cost accounting.
- [ ] Evaluate additional reference candidates (`openmausbot`, `Rakazo`, `agentscope-ai/QwenPaw`, `opensourcealternatives.to/alternative-to/grok-bot`) in subsequent iterations.
