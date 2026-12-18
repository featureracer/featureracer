# Configuration and Policy Reference

Policies are validated against `schemas/policy.schema.json` by `parsePolicy` in `packages/policy/src/loader.ts`. A canonical SHA-256 `policyDigest` is bound into every signed handoff and provenance entry.

## Immutable Compliance Invariants

`parsePolicy` rejects any configuration that weakens core safety rules:

- `approvals.requireHumanApproval` must be `true`.
- When `features.paidModelCalls` is `false`, `agents.maxBudgetUsd` must be `0`.
- `approvals.allowedApprovers`, `github.allowedRepos`, and `agents.allowedCliBinaries` cannot contain `*` wildcards.
- Policy objects cannot embed secret literals.

## Section Reference

### `features`

| Field                      | Default | Effect when `false`                                              |
| -------------------------- | ------- | ---------------------------------------------------------------- |
| `liveCompetitorMonitoring` | `false` | Denies `live_web_scrape` signals                                 |
| `sourceCodeResearch`       | `false` | Denies `competitor_source_code` signals                          |
| `paidModelCalls`           | `false` | Denies paid API adapters (`openai-compatible`, `anthropic`)      |
| `productionRepoWrites`     | `false` | Denies live GitHub writes; only `DryRunGitHubTransport` operates |
| `externalCliAgents`        | `false` | Denies subprocess CLI adapters                                   |

### `intake`

- `allowedSourceKinds`: Allowed signal categories (`synthetic_fixture`, `internal_prd`, `customer_feedback`, `public_docs`, `live_web_scrape`, `competitor_source_code`).
- `maxSignalBytes`: Maximum canonical JSON byte size (`1024..262144`).

### `approvals`

- `requireHumanApproval`: Must remain `true`.
- `allowedApprovers`: Explicit GitHub user logins authorized to sign or reject specs.
- `handoffTtlSeconds`: Signed handoff lifetime (`60..86400` seconds).
- `trustedKeyIds`: Optional allowlist of `ed25519:<16-hex>` key identifiers. When non-empty, both `signHandoff` and `verifyHandoff` enforce membership.

### `agents`

- `allowedProviders`: Subset of `synthetic`, `openai-compatible`, `anthropic`, `external-cli`.
- `maxBudgetUsd`: Maximum per-run estimated spend (`0..1000`).
- `allowedCliBinaries`: Exact binary paths permitted when `features.externalCliAgents` is enabled.
- `timeoutMs`: Agent execution timeout in milliseconds (`1000..600000`).

### `verification`

- `maxChangedFiles`: Maximum files changed or added per candidate patch (`1..100`).
- `maxDiffBytes`: Maximum combined patch/added-file bytes (`1024..524288`).
- `forbiddenPathPrefixes`: Path prefixes blocked even if not secret paths (for example `.github/`, `secrets/`).
- `requiredChecks`: Array of argv arrays executed via `execFile` without a shell (default `[["node", "--test"]]`).
- `checkTimeoutMs`: Per-check timeout (`1000..300000`).

### `github`

- `allowedRepos`: Explicit `owner/repo` slugs permitted for bot actions and PR publication.
- `draftPrOnly`: When `true`, non-draft PR creation is denied.
- `botMention`: Mention prefix (default `@featureracer`; also accepts `/featureracer`).
- `maxCommentBytes`: Maximum rendered Markdown comment or PR body size (`256..65536`).
