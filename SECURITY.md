# Security Model and Vulnerability Reporting

## Clean-Room and Privilege Isolation Boundaries

Feature Racer isolates untrusted inputs, human signing authority, coding execution, and repository writes across explicit trust boundaries:

1. **Zone A (Intelligence Intake & Spec Synthesis):** Rejects any input containing fenced code blocks, embedded source modules, competitor source URLs (`github.com/.../blob/`, `raw.githubusercontent.com`, `gitlab.com/.../-/blob/`, `bitbucket.org/.../src/`), third-party copyright/SPDX headers, prompt injection strings, control characters, or secrets. Only opaque `intelId`, `intelDigest`, and `sourceKind` metadata cross into `CleanRoomSpec`.
2. **Cryptographic Airgap (`SignedHandoff`):** Requires an explicit human `User` approver in `approvals.allowedApprovers`. Binds `policyDigest`, `specDigest`, `payloadDigest`, key ID (`ed25519:<16-hex>`), and a bounded TTL (`60..86400` seconds) under an Ed25519 signature. Zone B rejects expired, untrusted, or tampered envelopes before creating a sandbox.
3. **Zone B (Isolated Execution & Verification):** Clones the target repository into a disposable temp directory with `git -c core.hooksPath=/dev/null -c core.fsmonitor=false` and a stripped environment (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, `NODE_ENV` only). Coding agents never receive webhook secrets, GitHub tokens, or signing private keys.
4. **Deterministic Post-Patch Verification:** Checks changed file counts, diff byte bounds, protected/hidden paths (`.git`, `.env*`, `.ssh`, `*.pem`, `.github/workflows/`, symlinks), added-line secret/copyright scans, and runs `verification.requiredChecks` via `execFile` without a shell.
5. **Zone C (Publication & Provenance):** Defaults to `DryRunGitHubTransport` and `draftPrOnly: true`. Live writes require `features.productionRepoWrites: true` and an explicitly allowlisted repository slug.

## Key Management

- `featureracer init` writes Ed25519 private keys with file mode `0600`.
- Keep signing private keys (`*.pem`) out of version control and protect them in a dedicated GitHub Actions environment (`featureracer-signer`) or external HSM/KMS signer.
- Webhook servers fail closed unless `FEATURERACER_WEBHOOK_SECRET` is configured with at least 8 characters and verify `X-Hub-Signature-256` with `crypto.timingSafeEqual`.

## Reporting Vulnerabilities

Do not post suspected vulnerabilities, private repositories, or active credentials in public issues or pull requests. Report suspected security issues privately to the repository maintainers with a minimal synthetic reproduction, affected commit or release tag, and impact summary. Revoke any exposed token or signing key immediately.
