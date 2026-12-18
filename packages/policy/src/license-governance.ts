import type {
  FeatureRacerPolicy,
  LicenseClass,
  LicensePolicyMode,
  TrackedProductSource,
} from "@featureracer/core";

export const PERMISSIVE_SPDX_LICENSES = new Set([
  "MIT",
  "ISC",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "Apache-2.0",
  "0BSD",
  "Unlicense",
]);

export const NOTICE_EXEMPT_SPDX = new Set(["0BSD", "Unlicense"]);

export type EffectiveImplementationMode = "clean_room_required" | "permissive_oss_reuse";

export type LicenseRuleResolution = {
  sourceId: string;
  spdxLicense: string;
  licenseClass: LicenseClass;
  licensePolicyMode: LicensePolicyMode;
  effectiveMode: EffectiveImplementationMode;
  codeReuseAllowed: boolean;
  attributionNoticeRequired: boolean;
  legalEvidenceRequired: boolean;
  reason: string;
};

export function resolveSourceLicenseRule(
  policy: FeatureRacerPolicy,
  source: TrackedProductSource,
): LicenseRuleResolution {
  const spdxLicense = source.spdxLicense ?? "NOASSERTION";
  const licensePolicyMode = policy.intake.licensePolicyMode;

  if (licensePolicyMode === "always_clean_room") {
    return {
      sourceId: source.sourceId,
      spdxLicense,
      licenseClass: source.licenseClass,
      licensePolicyMode,
      effectiveMode: "clean_room_required",
      codeReuseAllowed: false,
      attributionNoticeRequired: false,
      legalEvidenceRequired: policy.intake.retainLegalEvidence,
      reason:
        "Project policy sets licensePolicyMode=always_clean_room, overriding license permissions and forcing clean-room behavioral reimplementation.",
    };
  }

  const isPermissiveSpdx =
    source.licenseClass === "permissive_oss" && PERMISSIVE_SPDX_LICENSES.has(spdxLicense);

  if (
    isPermissiveSpdx &&
    source.ingestionMode === "licensed_oss_reference" &&
    policy.features.sourceCodeResearch
  ) {
    const attributionNoticeRequired = !NOTICE_EXEMPT_SPDX.has(spdxLicense);
    return {
      sourceId: source.sourceId,
      spdxLicense,
      licenseClass: source.licenseClass,
      licensePolicyMode,
      effectiveMode: "permissive_oss_reuse",
      codeReuseAllowed: true,
      attributionNoticeRequired,
      legalEvidenceRequired: true,
      reason: attributionNoticeRequired
        ? `Permissive SPDX license (${spdxLicense}) permits licensed reference reuse with mandatory copyright and license notice preservation.`
        : `Permissive SPDX license (${spdxLicense}) permits reference reuse without downstream notice obligation.`,
    };
  }

  return {
    sourceId: source.sourceId,
    spdxLicense,
    licenseClass: source.licenseClass,
    licensePolicyMode,
    effectiveMode: "clean_room_required",
    codeReuseAllowed: false,
    attributionNoticeRequired: false,
    legalEvidenceRequired: true,
    reason:
      source.licenseClass === "permissive_oss"
        ? "Clean-room required because sourceCodeResearch or licensed_oss_reference is not enabled."
        : `Restrictive or unverified license (${source.licenseClass}, ${spdxLicense}) mandates strict clean-room behavioral reimplementation.`,
  };
}
