# Clean-Room Engineering and Release-Review Methodology

Feature Racer is designed to review upstream product releases systematically and re-implement useful user-facing capabilities as original, first-party software with clear audit boundaries.

## 1. Two-Zone Clean-Room Separation

| Boundary                          | Inputs Permitted                                                                                                  | Inputs Forbidden                                                                                      | Outputs Allowed                                                                              |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| **Zone A (Release Analyst)**      | Approved internal PRDs, customer feedback, public release notes, public feature documentation, synthetic fixtures | Third-party source code, decompiled binaries, proprietary assets, copied test suites, raw credentials | Purely behavioral `CleanRoomSpec` + private `ProvenanceLedger` `intel_ingested` record       |
| **Cryptographic Airgap**          | Schema-valid `CleanRoomSpec` passing secret, taint, and downstream-mention checks                                 | Raw upstream excerpts, `trackedSourceId`, release URLs, competitor names                              | Ed25519 `SignedHandoff` bound to `policyDigest`, `specDigest`, `payloadDigest`, `keyId`, TTL |
| **Zone B (Independent Engineer)** | Verified `SignedHandoff`, target repository workspace, `prompts/feature-engineer.md`                              | External internet, competitor repos, signing private keys, GitHub write tokens                        | Original first-party code + unit tests inside `IsolatedSandbox`                              |
| **Zone C (Verifier & Publisher)** | Sandbox git diff, `verification.requiredChecks`, opaque digest manifest                                           | Any file with secrets, forbidden paths, symlinks, copyright headers, or competitor/copy wording       | Verified `VerificationReceipt` + standalone Draft PR + hash-chained provenance entry         |

## 2. Per-Release Upstream Review Workflow

1. **Register Tracked Sources (`intake.trackedSources`):** Each monitored product is registered with `sourceId`, `label`, `repoOrProductUrl`, `licenseClass`, `ingestionMode`, and `enabled`.
   - Non-permissive or unknown licenses are strictly locked to `ingestionMode: "public_behavioral_only"`.
   - Enabling `licensed_oss_reference` requires BOTH `licenseClass === "permissive_oss"` AND `features.sourceCodeResearch === true`.
2. **Capture Release Signal (`releaseTag`):** When reviewing a release, record the behavioral capability gap as an `IntelligenceSignal` carrying `trackedSourceId` and `releaseTag` (for private Zone A provenance only).
3. **Clean-Room Synthesis (`draftCleanRoomSpecFromSignals`):** Merge signals from one or more tracked releases into a behavioral `CleanRoomSpec`. Strip `trackedSourceId`, `releaseTag`, `sourceLabel`, and external URLs so only opaque SHA-256 `intelDigest` values cross the boundary.
4. **Handoff Authorization (`approvals.mode`):**
   - `automated` (default): `automationPrincipal` signs the verified clean-room spec automatically when standing policy rules pass.
   - `approval_required` (optional): A human maintainer in `approvals.allowedApprovers` reviews the proposal comment and replies `@featureracer approve <intel-id>` or `@featureracer reject <intel-id> <reason>`.
5. **Independent Implementation & Verification:** Zone B verifies the Ed25519 signature and TTL, executes the coding agent inside a disposable git clone with a stripped environment, and runs `verification.requiredChecks` via `execFile` without a shell.
6. **Downstream Zero-Competitor-Mention Check (`scanDownstreamMentions`):** Policy evaluators and PR renderers reject any spec, added source file, comment, or PR body containing configured tracked-source names/IDs/slugs or attribution phrasing (`copied from`, `mirrored from`, `competitor feature`, etc.).

## 3. Provenance Split (Private Audit vs. Public PR)

- **Private Ledger (`ProvenanceLedger`):** Records full lineage (`intelId`, `intelDigest`, `trackedSourceId`, `releaseTag`, `specDigest`, `handoffId`, `patchDigest`, `entryHash`, Ed25519 signature) for internal compliance audits.
- **Public Draft PR (`renderDraftPrBody`):** Presents the feature as clean first-party work with opaque cryptographic build/verification digests (`specDigest`, `patchDigest`, `entryHash`) and test receipts — zero reference to external products or release tracking.
