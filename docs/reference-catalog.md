# Reference Catalog and Little Helper Bot Roadmap

This catalog documents reference ecosystems evaluated for upcoming private clean-room testing with **Little Helper Bot** (`littlehelperbot`).

> [!NOTE]
> All external references below are documented with `enabled: false`, `ingestionMode: "public_behavioral_only"`, `liveCompetitorMonitoring: false`, and `sourceCodeResearch: false` until explicitly authorized by the project owner. Downstream implementations never reference tracked sources or third-party repositories.

## Phase 1 Initial Private Target

| Candidate | Status                                            | License Verification                                                                                                     | Planned Ingestion Mode             | Notes                                                                           |
| --------- | ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | ---------------------------------- | ------------------------------------------------------------------------------- |
| `openbot` | Pending repo disambiguation & owner authorization | Verify exact upstream repo (`openbot-hub/openbot`, `CopilotKit/OpenBot`, `meetopenbot/openbot`, etc.) before registering | `public_behavioral_only` (default) | First private test target for installing Feature Racer bot on `littlehelperbot` |

## Future Evaluation Candidates (Documented, Disabled by Default)

| Candidate / URL                                                 | Category                            | Planned Status          | Default Policy Gate                        |
| --------------------------------------------------------------- | ----------------------------------- | ----------------------- | ------------------------------------------ |
| `openmausbot`                                                   | Agent automation bot                | Backlog (future review) | `enabled: false`, `public_behavioral_only` |
| `Rakazo`                                                        | Autonomous assistant / workflow bot | Backlog (future review) | `enabled: false`, `public_behavioral_only` |
| `https://github.com/agentscope-ai/QwenPaw`                      | Multi-agent framework / bot         | Backlog (future review) | `enabled: false`, `public_behavioral_only` |
| `https://www.opensourcealternatives.to/alternative-to/grok-bot` | Open-source bot ecosystem index     | Backlog (future review) | `enabled: false`, `public_behavioral_only` |

## Onboarding Checklist for Each Tracked Product

1. Confirm exact canonical URL and verify license classification (`permissive_oss`, `copyleft_oss`, `proprietary_or_other`, `unknown`).
2. Add an entry under `intake.trackedSources[]` in the repository policy with `ingestionMode: "public_behavioral_only"`.
3. Capture per-release behavioral capabilities using `releaseTag` and `IntelligenceSignal` records (zero source code, zero fenced snippets, zero copyright blocks).
4. Let Feature Racer synthesize, engineer, verify, and open standalone Draft PRs via automated or approval-gated mode.
