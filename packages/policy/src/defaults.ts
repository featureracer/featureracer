import type { FeatureRacerPolicy } from "@featureracer/core";
import defaultPolicyJson from "../../../config/featureracer.default.json" with { type: "json" };

export const DEFAULT_POLICY: FeatureRacerPolicy = structuredClone(
  defaultPolicyJson,
) as FeatureRacerPolicy;
