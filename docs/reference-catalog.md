# Reference Catalog and Little Helper Bot Roadmap

This catalog documents reference ecosystems evaluated for private clean-room testing with **Little Helper Bot** (`littlehelperbot`).

> [!NOTE]
> All external references below are strictly bound to `ingestionMode: "public_behavioral_only"` with `liveCompetitorMonitoring: false` and `sourceCodeResearch: false`. Downstream implementations, PRs, issues, and commit messages never mention tracked products or external repositories.

## Phase 1 Initial Private Target

| Candidate | Repository URL                           | License Classification                                          | Ingestion Mode                                                           | Observed Release | Notes                                                                |
| --------- | ---------------------------------------- | --------------------------------------------------------------- | ------------------------------------------------------------------------ | ---------------- | -------------------------------------------------------------------- |
| `openbot` | `https://github.com/openbot-hub/openbot` | `PolyForm Noncommercial License 1.0.0` (`proprietary_or_other`) | `public_behavioral_only` (strictly zero source code inspection or reuse) | `v0.92.0`        | Initial clean-room test target for `littlehelperbot/littlehelperbot` |

## Future Evaluation Candidates (Documented, Disabled by Default)

| Candidate / URL                                                 | Category                            | Planned Status          | Default Policy Gate                        |
| --------------------------------------------------------------- | ----------------------------------- | ----------------------- | ------------------------------------------ |
| `openmausbot`                                                   | Agent automation bot                | Backlog (future review) | `enabled: false`, `public_behavioral_only` |
| `Rakazo`                                                        | Autonomous assistant / workflow bot | Backlog (future review) | `enabled: false`, `public_behavioral_only` |
| `https://github.com/agentscope-ai/QwenPaw`                      | Multi-agent framework / bot         | Backlog (future review) | `enabled: false`, `public_behavioral_only` |
| `https://www.opensourcealternatives.to/alternative-to/grok-bot` | Open-source bot ecosystem index     | Backlog (future review) | `enabled: false`, `public_behavioral_only` |

## Onboarding Checklist for Each Tracked Product

1. Confirm exact canonical URL and verify license classification (`permissive_oss`, `copyleft_oss`, `proprietary_or_other`, `unknown`).
2. Add an entry under `intake.trackedSources[]` in the Feature Racer control-plane policy with `ingestionMode: "public_behavioral_only"`.
3. Capture per-release behavioral capabilities using `releaseTag` and `IntelligenceSignal` records (zero source code, zero fenced snippets, zero copyright blocks).
4. Let Feature Racer synthesize, engineer, verify, and open standalone Draft PRs via automated or approval-gated mode with zero competitor mentions.
