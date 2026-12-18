# Implementation Backlog

Phases 0–5 implement the self-hostable offline MVP with synthetic fixtures, cryptographic handoffs, deterministic policy enforcement, isolated sandboxes, provenance tracking, CLI, GitHub Action, and webhook bot server.

## Phase 0 — Monorepo Bootstrap, Schemas, Prompts & Fixtures

- [x] Initialize Node 24 TypeScript ESM monorepo (`pnpm-workspace.yaml`, `tsconfig.base.json`, `biome.json`).
- [x] Author draft 2020-12 JSON schemas in `schemas/*.schema.json`.
- [x] Author versioned Zone A/B/C prompts in `prompts/*.md`.
- [x] Add default safe policy (`config/featureracer.default.json`) and synthetic test fixtures (`fixtures/`).

## Phase 1 — Core Primitives & Policy Engine (`@featureracer/core`, `@featureracer/policy`)

- [x] Canonical JSON serialization, SHA-256 digests, schema validator, secret/taint/path sanitizers.
- [x] Fail-closed policy loader, immutable compliance invariants, and stage evaluators.
- [x] Unit tests in `test/core.test.ts` and `test/policy.test.ts`.

## Phase 2 — Signed Handoffs & Provenance (`@featureracer/handoff`, `@featureracer/provenance`)

- [x] Ed25519 key generation (`0600` private key permissions), clean-room spec drafting, envelope signing and verification.
- [x] Append-only hash-chained JSONL ledger, optional entry signing, and Draft PR provenance manifest generator.
- [x] Unit and tamper-detection tests in `test/handoff.test.ts` and `test/provenance.test.ts`.

## Phase 3 — Agents & Isolated Runner (`@featureracer/agents`, `@featureracer/runner`)

- [x] Provider-agnostic `AgentRegistry` with gated `SyntheticCodingAgent`, `OpenAICompatibleAdapter`, `AnthropicAdapter`, and `ExternalCliAgentAdapter`.
- [x] Ephemeral git sandbox (`IsolatedSandbox`), sanitized `execFile` verification runner, and full `FeatureRacerPipeline`.
- [x] Provider gating and end-to-end sandbox tests in `test/agents.test.ts` and `test/e2e-pipeline.test.ts`.

## Phase 4 — GitHub Bot, Split-Job Action & CLI (`@featureracer/github`, `apps/github-bot`, `apps/cli`)

- [x] Strict `@featureracer` / `/featureracer` command parser ignoring bots, edits, quotes, and code fences.
- [x] Timing-safe HMAC-SHA256 webhook verification, replay deduplication, dry-run/REST transports, and split-privilege Action phase runner.
- [x] Self-hosted HTTP webhook server, `action.yml`, `examples/workflows/featureracer.yml`, and full CLI (`apps/cli/src/cli.ts`).
- [x] Integration tests in `test/github.test.ts`.

## Phase 5 — Bundles, Smoke Tests & Documentation

- [x] `esbuild` bundles (`dist/cli.js`, `dist/action/index.js`, `dist/bot/server.js`) and `scripts/test-dist.ts` verification.
- [x] Architecture, configuration, security, provider, GitHub bot, and ADR documentation.

## Phase 6 — Future Authorized Live Integrations (Blocked Pending Authorization)

- [ ] Implement GitHub App JWT + installation access token broker for short-lived write credentials.
- [ ] Add live repository branch push + Draft PR E2E smoke test against an isolated sandbox repository.
- [ ] Implement authorized live model smoke checks (`OpenAICompatibleAdapter` / `AnthropicAdapter`) with cost accounting.
- [ ] Build authorized public product-changelog / docs monitor with mandatory clean-room extraction audit.
