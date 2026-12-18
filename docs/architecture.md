# Feature Racer Architecture

Feature Racer is a TypeScript ESM monorepo built for Node.js 24 with zero third-party runtime dependencies across all packages and applications.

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

### Zone A — Intelligence Intake and Clean-Room Synthesis

- Input must conform to `schemas/intelligence-signal.schema.json`.
- `evaluateIntelligenceIntake` in `packages/policy/src/evaluator.ts` verifies signal byte limits, feature kill-switches (`liveCompetitorMonitoring`, `sourceCodeResearch`), `intake.allowedSourceKinds`, secret patterns (`scanSecrets`), and clean-room taint (`scanCleanRoomTaint`).
- `draftCleanRoomSpec` in `packages/handoff/src/signer.ts` maps an approved signal to `CleanRoomSpec`, retaining only `provenanceRef` digests and behavioral contracts.

### Airgap — Human Approval and Ed25519 Signed Handoff

- `evaluateApproval` requires `actorType === "User"` and membership in `approvals.allowedApprovers`.
- `signHandoff` computes `policyDigest`, `specDigest`, and `payloadDigest` over canonical JSON (`canonicalJson`), and signs with Ed25519 (`algorithm: "ed25519"`).
- `verifyHandoff` checks schema structure, `keyId`, `trustedKeyIds`, `[issuedAt, expiresAt)` bounds, `expectedPolicyDigest`, digest recomputation, Ed25519 signature validity, and defense-in-depth clean-room/secret re-scans.

### Zone B — Isolated Sandbox and Deterministic Verification

- `IsolatedSandbox.create` in `packages/runner/src/sandbox.ts` clones the target repository (`git clone --local --no-hardlinks`) into an ephemeral temp directory and creates a `featureracer/<runId>` branch.
- `AgentRegistry.execute` enforces `evaluateAgentRun` before invoking any adapter.
- `verifyWorkspace` in `packages/runner/src/verifier.ts` enumerates changes via `git status --porcelain=v1 -z -uall`, rejects symlinks or protected paths, scans added content, runs `verification.requiredChecks` via `execFile` in a sanitized environment, and emits a schema-validated `VerificationReceipt`.

### Zone C — Provenance Ledger and Publication

- `ProvenanceLedger` in `packages/provenance/src/ledger.ts` maintains an append-only JSONL hash chain (`prevHash` starting from 64 zeros, `entryHash`, sequential `seq`) with optional per-entry Ed25519 signatures.
- `buildProvenanceManifest` renders a Markdown audit table linking intelligence digest, spec digest, handoff key ID, agent model/prompt digest, patch digest, check statuses, and ledger head hash for Draft PR descriptions.
