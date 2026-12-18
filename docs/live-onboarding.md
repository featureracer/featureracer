# Enabling Live Providers and GitHub App Writes

Feature Racer defaults to zero live network calls (`paidModelCalls: false`, `productionRepoWrites: false`). Follow this runbook only after explicit repository owner authorization.

## 1. Enabling Live Coding Model Providers

1. Set `features.paidModelCalls: true` in your control-plane policy JSON.
2. Add `"openai-compatible"` or `"anthropic"` to `agents.allowedProviders`.
3. Configure a strict per-run cap (`agents.maxBudgetUsd > 0`).
4. Supply `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` only inside the isolated `engineer` job environment (never expose provider secrets to `intake`, `sign`, or `publish`).
5. Validate with `node dist/cli.js policy check --config <policy.json>`.

## 2. Enabling Live GitHub Repository Writes

1. Provision a least-privilege GitHub App with `Contents: Read & write` and `Pull requests: Read & write` on allowlisted repositories only (`github.allowedRepos`).
2. Keep `github.draftPrOnly: true` so every candidate requires review and CI before merge.
3. Set `features.productionRepoWrites: true` only inside the `publish` job/broker holding short-lived installation access tokens; never expose GitHub write tokens to Zone B coding agents.
