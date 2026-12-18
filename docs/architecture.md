# Feature Racer Architecture

Feature Racer is a TypeScript ESM monorepo built for Node.js 24 with zero third-party runtime dependencies across all packages and applications. See [clean-room-methodology.md](clean-room-methodology.md) for full Zone A/B/C isolation rules.

## Package Dependency Graph

```text
@featureracer/core
  ^
  |--- @featureracer/policy
         ^
         |--- @featureracer/handoff
                ^
                |--- @featureracer/provenance
                |
         @featureracer/agents
                ^
                |--- @featureracer/runner  (uses core, policy, handoff, provenance, agents)
                       ^
                       |--- @featureracer/github  (uses core, policy, handoff, provenance, runner)
                              ^
                              |--- apps/cli & apps/github-bot
```

## Zone Breakdown

### Zone A — Multi-Source Intake and Clean-Room Synthesis

- Input must conform to `schemas/intelligence-signal.schema.json` and optionally link to a registered `intake.trackedSources[]` entry and `releaseTag`.
- `evaluateIntelligenceIntake` in `packages/policy/src/evaluator.ts` verifies signal byte limits, feature kill-switches (`liveCompetitorMonitoring`, `sourceCodeResearch`), `intake.allowedSourceKinds`, tracked-source enablement/license rules, secret patterns (`scanSecrets`), and clean-room taint (`scanCleanRoomTaint`).
- `draftCleanRoomSpecFromSignals` in `packages/handoff/src/signer.ts` merges one or more approved signals into a purely behavioral `CleanRoomSpec`, stripping `trackedSourceId`, `releaseTag`, `sourceLabel`, and external URLs so only opaque SHA-256 `provenanceRefs` remain.

### Airgap — Automated or Maintainer Approval and Ed25519 Signed Handoff

- `evaluateApproval` supports two modes via `approvals.mode`:
  - `automated` (default): `actorType === "Automation"` matching `approvals.automationPrincipal` when `requireHumanApproval === false`.
  - `approval_required`: `actorType === "User"` matching `approvals.allowedApprovers` when `requireHumanApproval === true`.
- `signHandoff` computes `policyDigest`, `specDigest`, and `payloadDigest` over canonical JSON (`canonicalJson`) and signs with Ed25519 (`algorithm: "ed25519"`).
- `verifyHandoff` checks schema validity, `keyId`, `trustedKeyIds`, `[issuedAt, expiresAt)` bounds, `expectedPolicyDigest`, digest recomputation, Ed25519 signature validity, and defense-in-depth `scanSecrets`, `scanCleanRoomTaint`, and `scanDownstreamMentions`.

### Zone B — Isolated Sandbox and Deterministic Verification

- `IsolatedSandbox.create` in `packages/runner/src/sandbox.ts` clones the target repository (`git clone --local --no-hardlinks`) into an ephemeral temp directory and creates a `featureracer/<runId>` branch.
- `AgentRegistry.execute` enforces `evaluateAgentRun` before invoking any adapter.
- `verifyWorkspace` in `packages/runner/src/verifier.ts` enumerates changes via `git status --porcelain=v1 -z -uall`, rejects symlinks or protected paths, runs `scanSecrets`, `scanCleanRoomTaint`, and `scanDownstreamMentions` on added file contents, runs `verification.requiredChecks` via `execFile` in a sanitized environment, and emits a schema-validated `VerificationReceipt`.

### Zone C — Provenance Ledger and Zero-Competitor-Mention Publication

- `ProvenanceLedger` in `packages/provenance/src/ledger.ts` maintains an append-only JSONL hash chain (`prevHash` starting from 64 zeros, `entryHash`, sequential `seq`) with optional per-entry Ed25519 signatures. Private `intel_ingested` entries store `trackedSourceId` and `releaseTag` for internal auditability.
- `renderProposalComment` and `renderDraftPrBody` run `scanDownstreamMentions` fail-closed so public comments and Draft PR bodies contain only standalone feature descriptions and opaque build/verification digests.
