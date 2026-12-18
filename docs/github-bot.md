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

Each phase job exchanges a digest-bound base64 packet (`<= 96000` bytes) bound to `(repository, runId, actor, policyDigest)`:

1. `intake`: Reads intelligence signal and emits a behavioral `CleanRoomSpec` packet.
2. `sign`: Runs inside protected environment `featureracer-signer` with `FEATURERACER_SIGNING_PRIVATE_KEY` to issue `SignedHandoff`.
3. `engineer`: Runs with `contents: read` only (zero write permissions, zero signing private keys); verifies `SignedHandoff` with `FEATURERACER_SIGNING_PUBLIC_KEY` and executes coding + test checks in `IsolatedSandbox`.
4. `publish`: Re-verifies `SignedHandoff` and `VerificationReceipt`, verifies zero competitor mentions in rendered Markdown, and posts a Draft PR (dry-run unless `features.productionRepoWrites` is explicitly enabled).
