# Live Setup & Onboarding Guide

Feature Racer defaults to zero live network calls (`liveCompetitorMonitoring: false`, `paidModelCalls: false`, `productionRepoWrites: false`). Follow this runbook only after explicit repository owner authorization.

## Prerequisites

- Node.js 24+
- pnpm 9+
- Git (SHA-1 and SHA-256 repositories supported)
- Authenticated GitHub CLI (`gh auth status`)

Build the CLI locally once from the Feature Racer checkout:

```sh
pnpm install --ignore-scripts
pnpm run build
```

## 1. Generate Ed25519 Handoff Keys & Signer Environment

Generate a dedicated keypair outside your target repository:

```sh
node dist/cli.js init --dir ./state/my-app --license-mode always_clean_room --approval-mode automated
```

Record the printed `keyId` (`ed25519:<16-hex>`). Then create the protected `featureracer-signer` GitHub environment on the target repository (`OWNER/REPO`), upload the public key as a repository variable, and upload the private key as a single-line base64 environment secret:

```sh
gh api --method PUT "repos/OWNER/REPO/environments/featureracer-signer"
gh variable set FEATURERACER_SIGNING_PUBLIC_KEY --repo OWNER/REPO < ./state/my-app/keys/handoff.public.pem
base64 < ./state/my-app/keys/handoff.private.pem | tr -d '\n' | gh secret set FEATURERACER_SIGNING_PRIVATE_KEY --repo OWNER/REPO --env featureracer-signer
```

> [!NOTE]
> Encode multi-line PEM files and JSON policies as single-line base64 (`base64 < file | tr -d '\n'`) so GitHub Actions does not tokenize inner fields during log masking. Both `policy-json` and `signing-key` transparently accept raw or base64 inputs.

## 2. Author, Validate & Upload the Control-Plane Policy

Keep `trackedSources` outside the target repository by storing the policy in secret `FEATURERACER_CONTROL_POLICY_JSON`:

```json
{
  "schemaVersion": "1.0.0",
  "features": {
    "liveCompetitorMonitoring": true,
    "sourceCodeResearch": false,
    "paidModelCalls": false,
    "productionRepoWrites": true,
    "externalCliAgents": false
  },
  "intake": {
    "licensePolicyMode": "always_clean_room",
    "retainLegalEvidence": true,
    "allowedSourceKinds": ["synthetic_fixture", "internal_prd", "customer_feedback", "public_docs"],
    "maxSignalBytes": 32768,
    "trackedSources": [
      {
        "sourceId": "ref-example-docs",
        "label": "Example Product",
        "repoOrProductUrl": "https://docs.example.com/product",
        "licenseClass": "proprietary_or_other",
        "spdxLicense": "NOASSERTION",
        "ingestionMode": "public_behavioral_only",
        "enabled": true,
        "publicDocsUrls": ["https://docs.example.com/overview.md"]
      }
    ]
  },
  "approvals": {
    "mode": "automated",
    "requireHumanApproval": false,
    "automationPrincipal": "featureracer-automation",
    "allowedApprovers": ["your-github-login"],
    "handoffTtlSeconds": 3600,
    "trustedKeyIds": ["ed25519:0123456789abcdef"]
  },
  "agents": {
    "allowedProviders": ["synthetic"],
    "maxBudgetUsd": 0,
    "allowedCliBinaries": [],
    "timeoutMs": 120000
  },
  "verification": {
    "maxChangedFiles": 15,
    "maxDiffBytes": 131072,
    "forbiddenPathPrefixes": [".github/", "secrets/", "infra/"],
    "requiredChecks": [["cargo", "test", "--workspace"]],
    "e2eChecks": [["node", "--test", "apps/mobile/test/mobile-e2e.test.ts"]],
    "requireTestsInPatch": true,
    "forbidPlaceholders": true,
    "checkTimeoutMs": 180000
  },
  "github": {
    "allowedRepos": ["OWNER/REPO"],
    "draftPrOnly": true,
    "botMention": "@featureracer",
    "maxCommentBytes": 16384,
    "issueHandoff": {
      "mode": "github_issue",
      "labels": ["enhancement", "spec:clean-room"],
      "trustedPeerBotLogins": ["hexybot[bot]", "github-actions[bot]"]
    },
    "prAutomation": {
      "autoReview": true,
      "autoFix": true,
      "autoApprove": true,
      "autoMerge": true,
      "mergeMethod": "squash",
      "maxFixAttempts": 2
    }
  },
  "targetProject": {
    "stackResolutionMode": "explicit",
    "primaryLanguage": "rust",
    "languagePreference": ["rust", "go", "typescript", "javascript", "python"],
    "formFactors": ["library", "server", "tui", "mobile"],
    "mobileFramework": "react_native",
    "containerized": true,
    "moduleDir": "crates/app-core/src",
    "autoBootstrapEmptyRepo": true
  }
}
```

Validate invariants before uploading:

```sh
node dist/cli.js policy check --config ./state/my-app/featureracer.policy.json
base64 < ./state/my-app/featureracer.policy.json | tr -d '\n' | gh secret set FEATURERACER_CONTROL_POLICY_JSON --repo OWNER/REPO
```

## 3. Install Split-Privilege GitHub Workflows

Copy [examples/workflows/featureracer-automated.yml](../examples/workflows/featureracer-automated.yml) and [examples/workflows/featureracer-qa.yml](../examples/workflows/featureracer-qa.yml) into `.github/workflows/` of `OWNER/REPO`, replacing `uses: ./` with the pinned `v0.8.0` commit SHA:

```yaml
uses: featureracer/featureracer@1e6a8d7244371c7a78aba225c6d69272b9453591b4db684be153975dcc912107 # v0.8.0
```

Keep top-level `permissions: {}` so only `publish` / `publish-spec` / `qa` / `review` receive write scopes, and `engineer` stays `contents: read`.

## 4A. Bot-to-Bot Split Mode (Feature Racer + HexyBot)

1. Leave `handoff-mode` default as `github_issue` in `featureracer-automated.yml`.
2. On `OWNER/REPO`, install HexyBot's `issue-intake.yml` workflow and set repository variable `HEXYBOT_TRUSTED_SPEC_BOTS` (raw or single-line base64 JSON array):

   ```sh
   node -e '
     const fs = require("node:fs");
     const pem = fs.readFileSync("./state/my-app/keys/handoff.public.pem", "utf8");
     const cfg = [{ login: "github-actions[bot]", keyId: "ed25519:0123456789abcdef", publicKeyPem: pem }];
     process.stdout.write(Buffer.from(JSON.stringify(cfg)).toString("base64"));
   ' | gh variable set HEXYBOT_TRUSTED_SPEC_BOTS --repo OWNER/REPO
   ```

   Include `hexybot[bot]` or `featureracer[bot]` matching the bot identity opening issues.
3. Dispatch a spec handoff run:

   ```sh
   gh workflow run featureracer.yml --repo OWNER/REPO -f mode=full -f monitor=true -f handoff-mode=github_issue
   ```

   Feature Racer runs `intake -> sign -> publish-spec`, opens a clean `[feature]` issue with a base64url canonical JSON Ed25519 envelope (`<!-- featureracer-spec-v1:... -->`), and updates `refs/heads/featureracer-state`. Leave `peerBotMention` omitted when targeting HexyBot: HexyBot intentionally rejects `@hexybot` mentions inside issue bodies (`instructionOverride`) and ingests signed `[feature]` issues via `issues: [opened]` plus `HEXYBOT_TRUSTED_SPEC_BOTS`.
4. Peer bots or maintainers can ask behavioral clarifications via issue comments:

   ```text
   @featureracer question <spec-id> What should happen when the maximum retry bound is reached?
   ```

   `featureracer-qa.yml` invokes `phase: qa-respond`, verifies the envelope signature (using `issuedAt` so open older issues remain answerable), enforces taint/secret/mention checks, and posts a behavioral-only reply.

## 4B. Built-In Mode with Live LLM Providers

To have Feature Racer synthesize code, run unit + E2E checks, open Draft PRs, and review/merge directly:

1. In `featureracer.policy.json`, set:
   - `"paidModelCalls": true`
   - `"allowedProviders": ["openai-compatible", "anthropic", "synthetic"]`
   - `"maxBudgetUsd": 5` (explicit per-run cap)
     Re-validate and re-upload `FEATURERACER_CONTROL_POLICY_JSON`.
2. Supply provider credentials only to the `engineer` job environment:
   - **OpenAI or OpenAI-compatible (e.g., Gemini):**

     ```sh
     gh secret set OPENAI_API_KEY --repo OWNER/REPO
     gh variable set OPENAI_BASE_URL --repo OWNER/REPO --body "https://generativelanguage.googleapis.com/v1beta/openai"
     gh variable set OPENAI_MODEL --repo OWNER/REPO --body "gemini-3.5-flash-lite"
     ```

   - **Anthropic:** set secret `ANTHROPIC_API_KEY` and optional variables `ANTHROPIC_BASE_URL` and `ANTHROPIC_MODEL`.
3. Dispatch with `handoff-mode=builtin` and `provider=auto`:

   ```sh
   gh workflow run featureracer.yml --repo OWNER/REPO -f mode=full -f monitor=true -f handoff-mode=builtin -f provider=auto
   ```

## 5. Optional: GitHub App Credentials

GitHub's default `GITHUB_TOKEN` cannot trigger downstream `pull_request` workflows or formally `APPROVE` its own PRs. Provision a least-privilege GitHub App with `Contents: Read & write`, `Pull requests: Read & write`, and `Issues: Read & write` installed only on allowlisted repositories:

```sh
gh variable set FEATURERACER_APP_ID --repo OWNER/REPO --body "<numeric-app-id>"
base64 < ./app-private-key.pem | tr -d '\n' | gh secret set FEATURERACER_APP_PRIVATE_KEY --repo OWNER/REPO
```

Alternatively, supply a distinct reviewer account's fine-grained PAT in `FEATURERACER_REVIEWER_TOKEN` for formal `APPROVE` badges.

## 6. Inspect State Ledger & Audit Leaks

Inspect the opaque digest ledger without introducing tracked names into `main`:

```sh
gh api repos/OWNER/REPO/contents/state.json?ref=featureracer-state --jq .content | base64 --decode
```

Periodically scan the target repo, commit messages, PRs, and issues to confirm zero competitor names, URLs, or copying language appear downstream.

## Secrets & Variables Reference

| Name                                     | Kind                | Scope                     | Required When                     |
| ---------------------------------------- | ------------------- | ------------------------- | --------------------------------- |
| `FEATURERACER_CONTROL_POLICY_JSON`       | Secret (base64)     | Repository                | Always                            |
| `FEATURERACER_SIGNING_PRIVATE_KEY`       | Secret (base64)     | Env `featureracer-signer` | Always                            |
| `FEATURERACER_SIGNING_PUBLIC_KEY`        | Variable (PEM)      | Repository                | Always                            |
| `HEXYBOT_TRUSTED_SPEC_BOTS`              | Variable (JSON/b64) | Repository (HexyBot)      | Bot-to-bot `github_issue` mode    |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`   | Secret              | Repository                | Built-in live LLM synthesis       |
| `OPENAI_BASE_URL` / `OPENAI_MODEL`       | Variable            | Repository                | OpenAI-compatible (e.g. Gemini)   |
| `ANTHROPIC_BASE_URL` / `ANTHROPIC_MODEL` | Variable            | Repository                | Custom Anthropic endpoint/model   |
| `FEATURERACER_APP_ID`                    | Variable            | Repository                | Optional GitHub App token minting |
| `FEATURERACER_APP_PRIVATE_KEY`           | Secret (base64)     | Repository                | Optional GitHub App token minting |
| `FEATURERACER_REVIEWER_TOKEN`            | Secret              | Repository                | Optional distinct reviewer PAT    |
| `FEATURERACER_UPSTREAM_STATE`            | Variable (JSON)     | Repository                | Optional initial opaque state     |
