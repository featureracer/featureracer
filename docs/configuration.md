# Configuration and Policy Reference

Policies are validated against `schemas/policy.schema.json` by `parsePolicy` in `packages/policy/src/loader.ts`. A canonical SHA-256 `policyDigest` is bound into every signed handoff and provenance entry.

## Immutable Compliance Invariants

`parsePolicy` rejects any configuration that weakens core safety rules:

- When `approvals.mode` is `"approval_required"`, `approvals.requireHumanApproval` must be `true`.
- When `features.paidModelCalls` is `false`, `agents.maxBudgetUsd` must be `0`.
- `approvals.automationPrincipal`, `approvals.allowedApprovers`, `github.allowedRepos`, and `agents.allowedCliBinaries` cannot contain `*` wildcards.
- `intake.trackedSources` cannot have duplicate `sourceId` values or tainted repository/blob URLs, and `ingestionMode: "licensed_oss_reference"` is rejected unless `intake.licensePolicyMode === "license_aware"`, `features.sourceCodeResearch === true`, `licenseClass === "permissive_oss"`, and `spdxLicense` is an allowlisted permissive SPDX identifier. See [license-governance.md](license-governance.md).
- Policy objects cannot embed secret literals.

## Section Reference

### `features`

| Field                      | Default | Effect when `false`                                                          |
| -------------------------- | ------- | ---------------------------------------------------------------------------- |
| `liveCompetitorMonitoring` | `false` | Denies `live_web_scrape` signals                                             |
| `sourceCodeResearch`       | `false` | Denies `competitor_source_code` signals and `licensed_oss_reference` sources |
| `paidModelCalls`           | `false` | Denies paid API adapters (`openai-compatible`, `anthropic`)                  |
| `productionRepoWrites`     | `false` | Denies live GitHub writes; only `DryRunGitHubTransport` operates             |
| `externalCliAgents`        | `false` | Denies subprocess CLI adapters                                               |

### `intake`

- `licensePolicyMode`: `"always_clean_room"` (forces clean-room on all tracked sources regardless of license) or `"license_aware"` (allows permissive OSS reference reuse only when `features.sourceCodeResearch === true` and attribution notice rules pass).
- `retainLegalEvidence`: When `true`, records `license_evaluated` compliance entries in `ProvenanceLedger`.
- `allowedSourceKinds`: Allowed signal categories (`synthetic_fixture`, `internal_prd`, `customer_feedback`, `public_docs`, `live_web_scrape`, `competitor_source_code`).
- `maxSignalBytes`: Maximum canonical JSON byte size (`1024..262144`).
- `trackedSources`: Optional array of tracked reference products (`sourceId`, `label`, `repoOrProductUrl`, `licenseClass`, `spdxLicense`, `ingestionMode`, `enabled`, `publicDocsUrls`).
- `redactedTerms`: Optional array of up to `100` additional terms (`2..80` chars each) scrubbed from upstream release/doc text alongside the built-in third-party vendor/product replacements (`model provider`, `credential vault`, `mail client`, `external workspace`, `messaging channel`, `web browser`, `issue tracker`, `code editor`, `payment provider`, `identity provider`), conventional-commit prefixes, and word-boundary title truncation.
- `llmSpecNormalizer`: Optional boolean (default `false`). When `true` alongside `features.paidModelCalls: true` and an active provider API key, Zone A runs an LLM rewrite pass (`prompts/spec-synthesizer.md`) to turn noisy upstream doc/changelog snippets into crisp first-party feature titles and behavioral requirements, falling back safely to the deterministic signal on any error or taint.

### `approvals`

- `mode`: `"automated"` (default in `config/featureracer.default.json`) or `"approval_required"` (shown in `config/featureracer.example.json`).
- `requireHumanApproval`: `false` for standing automated mode; required `true` when `mode === "approval_required"`.
- `automationPrincipal`: Identity recorded on automated handoffs (`"featureracer-automation"`).
- `allowedApprovers`: Explicit GitHub user logins authorized to sign, approve, or reject specs.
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
- `e2eChecks`: Optional array of argv arrays executed after `requiredChecks` for end-to-end verification (for example `[["node", "--test", "apps/mobile/test/mobile-e2e.test.ts"]]`).
- `requireTestsInPatch`: When `true`, rejects candidate patches that do not add or update tests.
- `forbidPlaceholders`: When `true`, rejects stub/placeholder markers (such as `todo!()`, `unimplemented!()`, or placeholder comments) in added lines.
- `checkTimeoutMs`: Per-check timeout (`1000..300000`).

### `github`

- `allowedRepos`: Explicit `owner/repo` slugs permitted for bot actions and PR publication.
- `draftPrOnly`: When `true`, non-draft PR creation is denied.
- `botMention`: Mention prefix (default `@featureracer`; also accepts `/featureracer`).
- `maxCommentBytes`: Maximum rendered Markdown comment, spec issue, or PR body size (`256..65536`).
- `prAutomation`: Optional autonomous PR lifecycle settings (`autoReview`, `autoFix`, `autoApprove`, `autoMerge`, `mergeMethod`: `"squash" | "merge" | "rebase"`, `maxFixAttempts`: `1..5`). `autoApprove` and `autoMerge` are rejected when `approvals.mode === "approval_required"`.
- `issueHandoff`: Optional bot-to-bot clean-room spec issue handoff configuration:
  - `mode`: `"builtin"` or `"github_issue"`.
  - `labels`: Optional issue labels (`1..10` entries; defaults to `["enhancement", "spec:clean-room"]`).
  - `peerBotMention`: Optional mention added to published spec issues (must start with `@`).
  - `trustedPeerBotLogins`: Optional explicit allowlist of GitHub `Bot` logins permitted to invoke `@featureracer question <spec-id> <question>` (no `*` wildcards; bots are never allowed to invoke `approve`, `reject`, `propose`, `race`, `verify`, or `status`).

### `targetProject`

- `stackResolutionMode`: `"explicit"` (requires `primaryLanguage`) or `"infer_if_empty"` (inspects repo manifests, then `basicRequirements`, then upstream behavioral cues).
- `primaryLanguage`: Optional explicit language (`"rust" | "go" | "zig" | "typescript" | "javascript" | "python"`).
- `languagePreference`: Unique efficiency-first ordered preference array (`["rust", "go", "typescript", "javascript", "python"]` by default).
- `formFactors`: Optional unique array drawn from `cli`, `tui`, `server`, `desktop`, `library`, `web`, `mobile`.
- `mobileFramework`: Optional mobile client framework (`"react_native" | "native_swift_kotlin" | "flutter"`).
- `containerized`: Whether container packaging is expected (`true` by default).
- `basicRequirements`: Optional behavioral baseline requirements (secret/taint/downstream-mention scanned).
- `moduleDir`: Optional safe workspace-relative target directory (cannot overlap protected or `forbiddenPathPrefixes`).
- `autoBootstrapEmptyRepo`: Automatically emit a clean workspace scaffold before ingesting releases when a repository has no build manifest yet.
