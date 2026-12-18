<p align="center">
  <img src="https://raw.githubusercontent.com/featureracer/featureracer/main/assets/banner.svg" alt="Feature Racer" width="900" />
</p>

# Feature Racer

Automated clean-room feature engineering for engineering teams that monitor product ecosystems, synthesize purely behavioral specifications across an Ed25519 airgap, and ship independently engineered, test-verified Draft PRs.

## Core Principles

- **Clean-room isolation:** Reference tracking and release review stay inside Zone A; coding agents only see behavioral specifications and target repo tests.
- **Zero competitor leakage:** Downstream specs, code, tests, comments, and PRs contain no competitor names, source URLs, or copying references.
- **Automated by default, approval-gated when desired:** Standing policy automation (`approvals.mode: "automated"`) or maintainer `@featureracer approve` / `reject` comment workflows.
- **Fail-closed security:** Split-privilege GitHub Actions, sanitized sandbox environments, Ed25519 handoff envelopes, and append-only SHA-256 provenance chains.
