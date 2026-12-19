# GitHub Bot and Split-Privilege Action

Feature Racer supports two GitHub integration surfaces: split-job GitHub Actions (`action.yml`) and a self-hosted HTTP webhook server (`apps/github-bot/src/server-main.ts`).

## Automated vs. Approval-Gated Bot Commands

Commands are parsed from `issue_comment` events where `action === "created"`, `sender.type === "User"`, `comment.user.type === "User"`, and `sender.login === comment.user.login`. Quoted lines (`> ...`) and fenced code blocks are stripped before matching.

- `@featureracer propose <intel-id>` or `/featureracer race <intel-id>`:
  - In `approvals.mode: "automated"` (default): runs Zone A -> `Automation` Ed25519 handoff -> Zone B sandbox + verification -> Draft PR immediately.
  - In `approvals.mode: "approval_required"`: drafts a behavioral `CleanRoomSpec` and posts a proposal comment awaiting maintainer approval.
- `@featureracer approve <intel-id> [reason]`: Authorizes human approval (`approvals.allowedApprovers`), signs the handoff, runs Zone B isolated engineering + checks, and opens a Draft PR (dry-run by default).
- `@featureracer reject <intel-id> [reason]`: Records `spec_rejected` in the provenance ledger and posts a rejection receipt.
- `@featureracer status <intel-id>` / `verify <intel-id>`: Reports active draft status.

## Self-Hosted Webhook Server

Start the webhook server locally or via the built bundle:

```sh
FEATURERACER_WEBHOOK_SECRET="replace-with-strong-secret" node dist/cli.js bot serve --port 8787 --config config/featureracer.default.json
```

Endpoints:

- `GET /healthz`: Reports service health, `transportMode` (`dry_run` or `live`), and active `policyDigest`.
- `POST /webhooks/github`: Enforces 256 KB body cap, `X-Hub-Signature-256` HMAC-SHA256 verification (`crypto.timingSafeEqual`), `X-GitHub-Delivery` replay deduplication, and `issue_comment` dispatch.

With `features.productionRepoWrites: false` (default), the server always uses `DryRunGitHubTransport` and makes zero outbound GitHub API calls.

## Split-Privilege GitHub Actions

- **Automated default workflow:** [examples/workflows/featureracer-automated.yml](../examples/workflows/featureracer-automated.yml) triggers on `schedule` or `workflow_dispatch`, signs using `automationPrincipal`, and keeps top-level `permissions: {}`.
- **Approval-gated workflow:** [examples/workflows/featureracer.yml](../examples/workflows/featureracer.yml) triggers on maintainer `@featureracer approve` comments.

Each phase job exchanges a digest-bound base64 packet (`<= 196000` bytes) bound to `(repository, runId, actor, policyDigest)`:

1. `intake`: Reads intelligence from `monitor`, `signal-json`, `signal-path`, or `capability-title` + `target-module`, emits `has_signal`, and outputs a behavioral `CleanRoomSpec` packet.
2. `sign`: Runs inside protected environment `featureracer-signer` with `FEATURERACER_SIGNING_PRIVATE_KEY` to issue `SignedHandoff` (binding `automationPrincipal` cleanly in `automated` mode regardless of who dispatched the workflow).
3. `engineer`: Runs with `contents: read` only (zero write permissions, zero signing private keys); verifies `SignedHandoff` with `FEATURERACER_SIGNING_PUBLIC_KEY` and executes coding + test checks in `IsolatedSandbox` (supports shallow checkouts automatically).
4. `publish`: Re-verifies `SignedHandoff`, `patchDigest`, and `VerificationReceipt`, verifies zero competitor mentions in rendered Markdown, pushes branch `featureracer/<runId>` using `github-token` when live, and opens a Draft PR.
5. `review` (optional `github.prAutomation`): Reviews open Feature Racer PRs against base branch, auto-rebases and safely resolves barrel re-export conflicts (`src/index.js`/`src/index.ts`), runs `requiredChecks`, audits secrets/competitor leaks, posts review (`APPROVE` with automatic 422 same-actor `COMMENT` fallback, or formal `APPROVE` when a distinct `FEATURERACER_REVIEWER_TOKEN` secret is set), marks ready, and merges (`squash`/`merge`/`rebase`) when `autoMerge` is enabled under `approvals.mode: "automated"`.

## Hands-Off Secret-Backed Control Plane

To keep tracked source lists and legal metadata completely outside target product repositories:

1. Store the policy JSON as a single-line base64 string (`base64 < featureracer.policy.json | tr -d '\n'`) in repository secret `FEATURERACER_CONTROL_POLICY_JSON` and pass `policy-json: ${{ secrets.FEATURERACER_CONTROL_POLICY_JSON }}` in each phase job so GitHub Actions does not tokenize inner JSON fields during secret masking.
2. Store `FEATURERACER_SIGNING_PUBLIC_KEY` as a repository variable and encode `FEATURERACER_SIGNING_PRIVATE_KEY` as single-line base64 (`base64 < handoff.private.pem | tr -d '\n'`) in protected environment `featureracer-signer`. Both `policy-json` and `signing-key` transparently accept raw or base64-encoded inputs.
3. Optionally configure `FEATURERACER_REVIEWER_TOKEN` (fine-grained PAT of a distinct reviewer account) OR GitHub App credentials (`FEATURERACER_APP_ID` repo variable + base64 `FEATURERACER_APP_PRIVATE_KEY` secret) so `publish` and `review` mint short-lived repository-scoped App tokens (`pull_requests: write`, revoked immediately in `finally`), emit formal green `APPROVE` badges, and trigger normal PR checks while keeping Git pushes split onto `GITHUB_TOKEN`.
4. Upstream release monitoring (`monitor: "true"`) persists only 16-character SHA-256 source/release digests to the orphan branch `refs/heads/featureracer-state` so downstream repositories contain zero tracked source names or release tags.
5. `phase: issue-intake` classifies inbound issues (`enhancement`, `bug`, `question`) and binds clean actionable requests to the current default-branch revision, while `phase: app-check` validates App credentials.
6. Optionally configure `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` (and matching `OPENAI_MODEL`/`OPENAI_BASE_URL` or `ANTHROPIC_MODEL`/`ANTHROPIC_BASE_URL`) when setting `features.paidModelCalls: true` with an explicit `agents.maxBudgetUsd` cap.

## Target Stack and Empty-Repo Bootstrap

Optional policy section `targetProject` keeps downstream repositories hands-off after initial setup while allowing explicit overrides when desired:

- `stackResolutionMode`: `"infer_if_empty"` (default) inspects existing repository manifests (`Cargo.toml`, `go.mod`, `build.zig`, `tsconfig.json`, `package.json`, `pyproject.toml`), otherwise checks `basicRequirements` for an explicit language, and otherwise infers from upstream behavioral cues using `languagePreference`. `"explicit"` requires `primaryLanguage`.
- `languagePreference`: efficiency-first ordered list defaulting to `["rust", "go", "typescript", "javascript", "python"]` (preferring Rust unless pure browser frontend cues appear without native/server/CLI/TUI/desktop/agent signals).
- `formFactors`, `containerized` (default `true`), `basicRequirements`, `moduleDir`, and `autoBootstrapEmptyRepo` (default `true`): automatically emit a clean workspace scaffold signal before ingesting releases when a repository has no build manifest yet.

## Bot-to-Bot Clean-Room Spec Issue Handoff

Feature Racer can operate purely as the clean-room specification engine and hand work to a peer implementation bot via signed GitHub Issues (`github.issueHandoff`):

```json
"issueHandoff": {
  "mode": "github_issue",
  "labels": ["enhancement", "spec:clean-room"],
  "trustedPeerBotLogins": ["hexybot[bot]"]
}
```

- Omit `peerBotMention` when targeting HexyBot: HexyBot intentionally rejects `@hexybot` inside issue bodies (`instructionOverride`) and ingests signed `[feature]` issues automatically via `issues: [opened]` and `HEXYBOT_TRUSTED_SPEC_BOTS`.

- `phase: publish-spec` verifies the signed handoff, deduplicates against open issues containing `` `specId` ``, renders a clean `[feature]` issue with a base64url canonical JSON Ed25519 envelope comment (`<!-- featureracer-spec-v1:... -->`), and persists `next-upstream-state` to `refs/heads/featureracer-state`.
- `phase: qa-respond` handles `@featureracer question <spec-id> <question>` comments from humans or explicitly allowlisted `trustedPeerBotLogins` (`Bot` accounts are permitted only for `question`, never `approve`/`reject`/`propose`/`race`/`verify`/`status`), verifies the signed spec if `public-key` is supplied, blocks secrets/taint/external mentions fail-closed, and posts a behavioral-only clarification.
- `phase: intake` also accepts `spec-issue-body` (with optional `issue-number` and `public-key`) to pick up an already-published signed clean-room specification issue, re-verify its signature, attach full-stack companion wiring constraints, and include `Closes #<issue-number>` in the rendered Draft PR body.
- `handoffMode: "builtin"` continues to run `intake -> sign -> engineer -> publish -> review` inside Feature Racer unchanged.
