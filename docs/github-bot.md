# GitHub Bot and Split-Privilege Action

Feature Racer supports two GitHub integration surfaces: a split-job GitHub Action (`action.yml`) and a self-hosted HTTP webhook server (`apps/github-bot/src/server-main.ts`).

## Bot Command Grammar

Commands are parsed from `issue_comment` events where `action === "created"`, `sender.type === "User"`, `comment.user.type === "User"`, and `sender.login === comment.user.login`. Quoted lines (`> ...`) and fenced code blocks are stripped before matching.

- `@featureracer propose <intel-id>` or `/featureracer propose <intel-id>`: Evaluates the intelligence signal, drafts a `CleanRoomSpec`, and posts a proposal summary.
- `@featureracer approve <intel-id> [reason]`: Verifies human approver membership, signs an Ed25519 handoff, runs Zone B isolated engineering + deterministic verification, and publishes a Draft PR (dry-run by default).
- `@featureracer reject <intel-id> [reason]`: Records `spec_rejected` in the provenance ledger and posts a rejection receipt.
- `@featureracer status <intel-id>`: Reports current draft status.
- `@featureracer verify <intel-id>`: Reports draft verification status.

## Self-Hosted Webhook Server

Start the webhook server locally or via built bundle:

```sh
FEATURERACER_WEBHOOK_SECRET="replace-with-strong-secret" node dist/cli.js bot serve --port 8787 --config config/featureracer.default.json
```

Endpoints:

- `GET /healthz`: Reports service health, `transportMode` (`dry_run` or `live`), and active `policyDigest`.
- `POST /webhooks/github`: Enforces 256 KB body cap, `X-Hub-Signature-256` HMAC-SHA256 verification (`crypto.timingSafeEqual`), `X-GitHub-Delivery` replay deduplication, and `issue_comment` dispatch.

With `features.productionRepoWrites: false` (default), the server always uses `DryRunGitHubTransport` and makes zero outbound GitHub API calls.

## Split-Privilege GitHub Action (`examples/workflows/featureracer.yml`)

Each phase runs in an isolated GitHub Actions job with top-level `permissions: {}` and a digest-bound base64 packet (`<= 96000` bytes) tied to `(repository, runId, actor, policyDigest)`:

1. `intake`: Reads intelligence signal and emits a clean-room `CleanRoomSpec` packet.
2. `sign`: Runs inside protected environment `featureracer-signer` with `FEATURERACER_SIGNING_PRIVATE_KEY` to issue `SignedHandoff`.
3. `engineer`: Runs with zero write permissions and zero signing private keys; verifies `SignedHandoff` with `FEATURERACER_SIGNING_PUBLIC_KEY` and executes coding + test checks in `IsolatedSandbox`.
4. `publish`: Re-verifies `SignedHandoff` and `VerificationReceipt`, then posts a Draft PR (dry-run unless `features.productionRepoWrites` is explicitly enabled).
