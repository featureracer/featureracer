# License Governance and Legal Accountability

Feature Racer enforces license-aware engineering rules selected at project setup (`featureracer init --license-mode <always_clean_room|license_aware>`) and records tamper-evident compliance evidence in the provenance ledger.

## Project-Setup Modes (`intake.licensePolicyMode`)

| Project Mode                                    | Behavior                                                                                                                                                                                                                                                                             | When to Choose                                                                                                                                |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `always_clean_room` (default / strict override) | Forces strict zero-copy clean-room behavioral reimplementation for every tracked source regardless of upstream license (overrides even MIT/Apache).                                                                                                                                  | Maximum IP hygiene, zero third-party code reuse, zero upstream license obligations in your repo.                                              |
| `license_aware`                                 | Evaluates each tracked source's `licenseClass` and `spdxLicense`: enforces clean-room for restrictive/copyleft/unknown licenses, while permitting optional `licensed_oss_reference` reuse only for allowlisted permissive SPDX licenses when `features.sourceCodeResearch === true`. | Mixed ecosystems where permissive OSS code may be referenced with attribution while non-commercial/proprietary products stay clean-room only. |

## Per-License Rules Matrix (`resolveSourceLicenseRule`)

| Source `licenseClass` & `spdxLicense`                                         | `always_clean_room` Mode | `license_aware` + `sourceCodeResearch: false` | `license_aware` + `sourceCodeResearch: true` + `licensed_oss_reference`                             |
| ----------------------------------------------------------------------------- | ------------------------ | --------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `proprietary_or_other` (e.g. `PolyForm-Noncommercial-1.0.0`, proprietary)     | `clean_room_required`    | `clean_room_required`                         | Rejected by `parsePolicy` (never allowed)                                                           |
| `copyleft_oss` (e.g. `GPL-3.0-only`, `AGPL-3.0-only`)                         | `clean_room_required`    | `clean_room_required`                         | Rejected by `parsePolicy` (never allowed)                                                           |
| `unknown` / `NOASSERTION`                                                     | `clean_room_required`    | `clean_room_required`                         | Rejected by `parsePolicy` (never allowed)                                                           |
| `permissive_oss` (`MIT`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Apache-2.0`) | `clean_room_required`    | `clean_room_required`                         | `permissive_oss_reuse` (`THIRD_PARTY_NOTICES.md` or `NOTICE` with SPDX required by `evaluatePatch`) |
| `permissive_oss` (`0BSD`, `Unlicense`)                                        | `clean_room_required`    | `clean_room_required`                         | `permissive_oss_reuse` (downstream notice exempt)                                                   |

## Evidence & Accountability

When `intake.retainLegalEvidence` is `true` (default) or a tracked source requires compliance proof, `FeatureRacerPipeline` appends a `license_evaluated` entry to `ProvenanceLedger` capturing:

- `sourceId`, `licenseClass`, `spdxLicense`, `releaseTag`
- Project `licensePolicyMode` and resolved `effectiveMode`
- `codeReuseAllowed`, `attributionNoticeRequired`, and deterministic decision `reason`

Because `ProvenanceLedger` chains every entry by SHA-256 (`prevHash` -> `entryHash`) with optional Ed25519 signatures, operators retain verifiable audit evidence showing either strict clean-room isolation (for restrictive licenses) or preserved copyright/license notices (for permissive OSS reuse).
