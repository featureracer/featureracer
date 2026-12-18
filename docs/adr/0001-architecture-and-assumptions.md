# ADR 0001: Feature Racer Architecture, Assumptions, and Blockers

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

Feature Racer transforms approved product intelligence into independently engineered repository features while preserving strict clean-room compliance, cryptographic approval handoffs, sandbox isolation, and auditable provenance.

The initial request referenced a "FeatureFoundry master build brief", which was not attached in the workspace or conversation uploads. In parallel, the repository organization was renamed to Feature Racer (`featureracer`), modeled structurally after the split-privilege operational design of `hexybot/hexybot` while remaining a completely separate codebase, identity, and domain pipeline.

## Decisions

1. **Derived Baseline Specification:** In the absence of the external master build brief, all product, security, and compliance requirements explicitly stated in the build prompt were implemented with strict fail-closed defaults. If the brief is later supplied, reconcile schema fields or additional policy rules against `schemas/*.schema.json` and `packages/policy/`.
2. **Zero-Dependency TypeScript Monorepo on Node.js 24:** Implemented `@featureracer/{core,policy,handoff,provenance,agents,runner,github}`, `apps/cli`, and `apps/github-bot` using Node 24 built-in modules (`node:crypto`, `node:http`, `node:child_process`, `node:test`) with `esbuild`, `typescript`, and `@biomejs/biome` as root development tools only.
3. **Strict Clean-Room Airgap:** Zone A intelligence signals are sanitized against secrets, fenced code, competitor source URLs, third-party copyrights, and prompt injection, then reduced to behavioral `CleanRoomSpec` documents carrying only opaque digests (`intelId`, `intelDigest`, `sourceKind`). Zone B accepts work only across a verified Ed25519 `SignedHandoff` bound to `policyDigest`, `specDigest`, `payloadDigest`, `keyId`, and a bounded TTL.
4. **Separate from HexyBot:** Reuses no `hexybot` branding, packages, or runtime artifacts; applies clean-room engineering concepts inspired by split-privilege GitHub Action workflows and strict path/secret filtering.

## Assumptions

- Target repositories for the initial MVP are Node.js ESM repositories whose default verification check is `node --test` (configurable per repository via `verification.requiredChecks`).
- Local development and CI run in dry-run mode using `fixtures/intelligence/*` and `fixtures/target-repo` without network dependencies.

## Disabled and Incomplete Live Integrations

The following capabilities are intentionally disabled or incomplete until explicitly authorized:

- **Live Competitor Monitoring (`liveCompetitorMonitoring: false`):** Live web/changelog fetchers and RSS/API ingestors are not implemented; `live_web_scrape` signals are deterministically denied by policy.
- **Source Code Research (`sourceCodeResearch: false`):** External repository inspection is disabled and `competitor_source_code` signals are denied by policy.
- **Paid Model Execution (`paidModelCalls: false`):** `OpenAICompatibleAdapter` and `AnthropicAdapter` are implemented and verified with mocked `fetch` transports, but blocked by default policy and untested against live paid APIs.
- **External CLI Agents (`externalCliAgents: false`):** `ExternalCliAgentAdapter` is implemented with `execFile` and stripped environment variables, blocked by default policy.
- **Production GitHub Writes (`productionRepoWrites: false`):** `RestGitHubTransport` supports issue comments and Draft PR creation with mocked `fetch`, while branch pushing to remote origins and GitHub App JWT installation token minting remain unimplemented pending authorization and target repository onboarding.
- **Remote Repository:** No repository or push was performed under `github.com/featureracer` or `github.com/featureracer/*`. All artifacts reside locally at `/Users/andy/Development/featureracer/featureracer`.

## Blockers for Live Activation

Before enabling any live feature flag in production:

1. Explicit owner sign-off on legal/clean-room operating rules and target repository allowlists (`github.allowedRepos`).
2. Provisioning an isolated GitHub App (JWT -> short-lived installation token broker) and protected GitHub Actions environment (`featureracer-signer`) holding `FEATURERACER_SIGNING_PRIVATE_KEY`.
3. Provisioning provider API keys and non-zero `agents.maxBudgetUsd` only inside the isolated `engineer` job/environment.
