import type { ProviderName } from "@featureracer/core";

export type ModelProfile = {
  profile: string;
  provider: ProviderName;
  model: string;
  secretEnvVar?: string;
};

const PROFILE_NAME_RE = /^[a-z][a-z0-9-]{0,30}$/;
const ALLOWED_SECRET_ENV_RE =
  /^(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|FEATURERACER_MODEL_KEY(?:_[A-Z][A-Z0-9_]{0,39})?)$/;

/**
 * Validates and constructs a bounded model-profile catalog mapping named profiles
 * (e.g. "default", "fast", "balanced", "reasoning") to explicit provider/secret pairs.
 */
export function buildModelProfileCatalog(
  entries: Record<string, { provider: ProviderName; model: string; secretEnvVar?: string }> = {},
): ReadonlyMap<string, ModelProfile> {
  const profiles = new Map<string, ModelProfile>();
  const secretProviders = new Map<string, ProviderName>();

  function add(
    profile: string,
    config: { provider: ProviderName; model: string; secretEnvVar?: string },
  ): void {
    if (!PROFILE_NAME_RE.test(profile) || profiles.has(profile)) {
      throw new Error(`Invalid or duplicate model profile name "${profile}".`);
    }
    if (!config.model || config.model.trim().length === 0) {
      throw new Error(`Model profile "${profile}" requires a non-empty model identifier.`);
    }
    if (config.provider !== "synthetic") {
      if (!config.secretEnvVar || !ALLOWED_SECRET_ENV_RE.test(config.secretEnvVar)) {
        throw new Error(
          `Model profile "${profile}" has invalid secretEnvVar "${config.secretEnvVar ?? ""}".`,
        );
      }
      const existing = secretProviders.get(config.secretEnvVar);
      if (existing && existing !== config.provider) {
        throw new Error(
          `Secret "${config.secretEnvVar}" cannot be shared across different providers (${existing} vs ${config.provider}).`,
        );
      }
      secretProviders.set(config.secretEnvVar, config.provider);
    }
    profiles.set(profile, {
      profile,
      provider: config.provider,
      model: config.model.trim(),
      ...(config.secretEnvVar ? { secretEnvVar: config.secretEnvVar } : {}),
    });
  }

  add("default", {
    provider: "synthetic",
    model: "synthetic-clean-room-v1",
  });
  add("synthetic", {
    provider: "synthetic",
    model: "synthetic-clean-room-v1",
  });

  const pairs = Object.entries(entries);
  if (pairs.length > 16) {
    throw new Error("Model profile catalog cannot exceed 16 custom profiles.");
  }
  for (const [name, config] of pairs) {
    add(name, config);
  }
  return profiles;
}

export function selectModelProfile(
  catalog: ReadonlyMap<string, ModelProfile>,
  name = "default",
): ModelProfile {
  const entry = catalog.get(name);
  if (!entry) {
    throw new Error(`Unknown model profile "${name}".`);
  }
  return entry;
}
