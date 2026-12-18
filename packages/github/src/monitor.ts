import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import {
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  sanitizeForDisplay,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  type TrackedProductSource,
} from "@featureracer/core";
import {
  GitHubOperationError,
  isTransientStatus,
  TransientRequestError,
  withTransientRetry,
} from "./transient.ts";
import { computeOpaqueReleaseKey, computeOpaqueSourceKey } from "./upstream-state.ts";

const GITHUB_REPO_RE =
  /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git|\/)?$/i;

const PACKAGING_NOISE_RES: readonly RegExp[] = [
  /^build\([^)]*\):/i,
  /^chore\(release\):/i,
  /\bnpm install\b/i,
  /\bwindows package check\b/i,
  /\bmark the mobile app\b/i,
  /\binstall the latest version when security software\b/i,
  /\buse this release candidate\b/i,
  /\bsdk guide\b/i,
  /\bintegration guide\b/i,
];

const GENERIC_LABEL_WORDS = new Set([
  "desktop",
  "workspace",
  "agent",
  "assistant",
  "server",
  "client",
  "roster",
  "hub",
  "app",
  "framework",
  "platform",
  "edition",
  "community",
  "sdk",
]);

const RUST_KEYWORDS = new Set([
  "as",
  "async",
  "await",
  "break",
  "const",
  "continue",
  "crate",
  "dyn",
  "else",
  "enum",
  "extern",
  "false",
  "fn",
  "for",
  "if",
  "impl",
  "in",
  "let",
  "loop",
  "match",
  "mod",
  "move",
  "mut",
  "pub",
  "ref",
  "return",
  "self",
  "static",
  "struct",
  "super",
  "trait",
  "true",
  "type",
  "unsafe",
  "use",
  "where",
  "while",
]);

export type TargetModuleConfig = {
  language: "rust" | "javascript";
  moduleDir: string;
  ext: ".rs" | ".js";
};

export function detectTargetModuleConfig(targetRepoPath?: string): TargetModuleConfig {
  if (!targetRepoPath) {
    return { language: "javascript", moduleDir: "src", ext: ".js" };
  }
  if (existsSync(join(targetRepoPath, "Cargo.toml"))) {
    const preferredCoreLib = join(targetRepoPath, "crates", "lhb-core", "src", "lib.rs");
    if (existsSync(preferredCoreLib)) {
      return { language: "rust", moduleDir: "crates/lhb-core/src", ext: ".rs" };
    }
    const cratesDir = join(targetRepoPath, "crates");
    if (existsSync(cratesDir)) {
      for (const entry of readdirSync(cratesDir).sort()) {
        if (existsSync(join(cratesDir, entry, "src", "lib.rs"))) {
          return { language: "rust", moduleDir: `crates/${entry}/src`, ext: ".rs" };
        }
      }
    }
    return { language: "rust", moduleDir: "src", ext: ".rs" };
  }
  return { language: "javascript", moduleDir: "src", ext: ".js" };
}

function collectSensitiveTokens(
  source: TrackedProductSource,
  allSources?: readonly TrackedProductSource[],
): string[] {
  const tokens = new Set<string>();
  for (const item of allSources && allSources.length > 0 ? allSources : [source]) {
    tokens.add(item.sourceId);
    tokens.add(item.label);
    const labelWords = item.label.split(/[\s/_-]+/);
    for (let i = 0; i < labelWords.length; i += 1) {
      const w = (labelWords[i] ?? "").trim();
      if (w.length < 3) continue;
      if (i === 0 || !GENERIC_LABEL_WORDS.has(w.toLowerCase())) {
        tokens.add(w);
      }
    }
    const match = GITHUB_REPO_RE.exec(item.repoOrProductUrl);
    if (match?.[1] && match?.[2]) {
      tokens.add(`${match[1]}/${match[2]}`);
      tokens.add(match[1]);
      tokens.add(match[2]);
      if (/openmausbot/i.test(match[2])) {
        tokens.add("MausBot");
        tokens.add("OMB");
      }
      if (/openbot/i.test(match[2])) {
        tokens.add("OpenBot");
      }
    }
  }
  return [...tokens].sort((a, b) => b.length - a.length);
}

function stripSourceIdentity(
  text: string,
  source: TrackedProductSource,
  allSources?: readonly TrackedProductSource[],
): string {
  let cleaned = sanitizeForDisplay(text)
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\bby\s+@[A-Za-z0-9_-]+(?:\s+in\s+https?:\/\/\S+)?/gi, " ")
    .replace(/\bin\s+https?:\/\/\S+/gi, " ")
    .replace(/https?:\/\/\S+/gi, " ")
    .replace(/#\d+\b/g, " ")
    .replace(/@[A-Za-z0-9_-]+/g, " ")
    .replace(/\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\b/g, " ");

  for (const token of collectSensitiveTokens(source, allSources)) {
    if (token.trim().length < 3) continue;
    const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    cleaned = cleaned.replace(
      new RegExp(`(?<![A-Za-z0-9_-])${escaped}(?![A-Za-z0-9_-])`, "gi"),
      " ",
    );
  }

  return cleaned
    .replace(/\b(?:copied\s+from|cloned\s+from|mirror\w*|competitor\w*)\b/gi, " ")
    .replace(/["“”]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function extractBullets(
  body: string,
  source: TrackedProductSource,
  allSources?: readonly TrackedProductSource[],
): string[] {
  const lines = body
    .replace(/```[\s\S]*?```/g, "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => /^[-*+]\s+/.test(line) || /^\d+\.\s+/.test(line));

  const bullets: string[] = [];
  for (const line of lines) {
    const rawBullet = line.replace(/^[-*+\d.]+\s+/, "");
    if (PACKAGING_NOISE_RES.some((re) => re.test(rawBullet))) {
      continue;
    }
    const stripped = stripSourceIdentity(rawBullet, source, allSources);
    if (stripped.length >= 12) {
      bullets.push(stripped.slice(0, 180));
    }
    if (bullets.length >= 6) break;
  }

  if (bullets.length === 0) {
    const sentences = body
      .replace(/```[\s\S]*?```/g, "")
      .split(/\r?\n+/)
      .map((line) => line.trim())
      .filter((line) => line.length >= 15 && !/^#+\s/.test(line))
      .filter((line) => !PACKAGING_NOISE_RES.some((re) => re.test(line)));
    for (const s of sentences) {
      const stripped = stripSourceIdentity(s, source, allSources).slice(0, 180);
      if (stripped.length >= 12) {
        bullets.push(stripped);
        break;
      }
    }
  }
  return bullets;
}

function deriveCleanTargetModule(title: string, moduleConfig: TargetModuleConfig): string {
  const words = title
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 2)
    .slice(0, 4);
  const sep = moduleConfig.language === "rust" ? "_" : "-";
  let slug =
    words.join(sep) ||
    (moduleConfig.language === "rust" ? "release_capability" : "release-capability");
  if (moduleConfig.language === "rust") {
    if (!/^[a-z]/.test(slug) || RUST_KEYWORDS.has(slug)) {
      slug = `cap_${slug}`;
    }
  }
  return `${moduleConfig.moduleDir}/${slug}${moduleConfig.ext}`;
}

/**
 * Converts public release notes into a sanitized clean-room behavioral IntelligenceSignal
 * with zero code snippets, URLs, versions, or tracked source identifiers.
 */
export function sanitizeReleaseNotesToBehavioralSignal(input: {
  source: TrackedProductSource;
  allSources?: readonly TrackedProductSource[];
  tagName: string;
  releaseName?: string;
  body?: string;
  publishedAt?: string;
  targetRepoPath?: string;
}): IntelligenceSignal {
  const bullets = extractBullets(input.body ?? "", input.source, input.allSources);
  const strippedReleaseName = stripSourceIdentity(
    input.releaseName && input.releaseName !== input.tagName ? input.releaseName : "",
    input.source,
    input.allSources,
  );
  const titleCandidate =
    bullets[0] && bullets[0].length >= 8
      ? bullets[0]
      : strippedReleaseName.length >= 8
        ? strippedReleaseName
        : "Release behavioral workflow capability";
  const title = titleCandidate.slice(0, 72).trim();

  const desiredCapabilities =
    bullets.length > 0
      ? bullets
      : [
          "Implement independent local-first runtime module matching observed behavioral capability with unit tests",
        ];

  const moduleConfig = detectTargetModuleConfig(input.targetRepoPath);
  const targetModuleHint = deriveCleanTargetModule(title, moduleConfig);

  const hashSuffix = computeOpaqueReleaseKey(input.source.sourceId, input.tagName).slice(0, 8);
  const rawSlug = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 28);
  const intelId = `intel-cap-${rawSlug || "workflow"}-${hashSuffix}`
    .slice(0, 63)
    .replace(/-+$/g, "");

  const signal: IntelligenceSignal = {
    schemaVersion: "1.0.0",
    intelId,
    sourceKind: "public_docs",
    sourceLabel: "public-release-notes",
    trackedSourceId: input.source.sourceId,
    releaseTag: input.tagName,
    collectedAt: input.publishedAt || new Date().toISOString(),
    title,
    problemStatement: `Provide an independent runtime implementation for: ${title}.`,
    desiredCapabilities,
    targetModuleHint,
  };

  const taint = scanCleanRoomTaint(signal);
  const secrets = scanSecrets(signal);
  const mentions = scanDownstreamMentions(
    {
      title: signal.title,
      problemStatement: signal.problemStatement,
      desiredCapabilities: signal.desiredCapabilities,
      targetModuleHint: signal.targetModuleHint,
    },
    input.allSources ?? [input.source],
  );
  if (taint.length > 0 || secrets.length > 0 || mentions.length > 0) {
    throw new Error(
      `Sanitized release signal failed clean-room checks (${taint.length} taint, ${secrets.length} secrets, ${mentions.length} mentions).`,
    );
  }

  return signal;
}

export async function fetchPublicReleaseSignals(input: {
  policy: FeatureRacerPolicy;
  fetchImpl?: typeof fetch;
  seenTags?: Readonly<Record<string, string>>;
  opaqueSeenState?: Readonly<Record<string, string>>;
  targetRepoPath?: string;
  maxReleasesPerRun?: number;
  githubToken?: string;
  apiBaseUrl?: string;
}): Promise<{
  signals: IntelligenceSignal[];
  discoveredTags: Record<string, string>;
  nextOpaqueState: Record<string, string>;
}> {
  if (!input.policy.features.liveCompetitorMonitoring) {
    throw new Error(
      "Public release monitor denied: features.liveCompetitorMonitoring is false in policy.",
    );
  }

  const fetchImpl = input.fetchImpl ?? fetch;
  const apiBaseUrl = (input.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const allSources = input.policy.intake.trackedSources ?? [];
  const maxPerRun = Math.max(1, input.maxReleasesPerRun ?? 1);
  const signals: IntelligenceSignal[] = [];
  const discoveredTags: Record<string, string> = {};
  const nextOpaqueState: Record<string, string> = { ...(input.opaqueSeenState ?? {}) };

  for (const source of allSources) {
    if (!source.enabled) continue;
    const match = GITHUB_REPO_RE.exec(source.repoOrProductUrl);
    if (!match?.[1] || !match?.[2]) continue;

    const owner = match[1];
    const repo = match[2];
    const headers: Record<string, string> = {
      accept: "application/vnd.github+json",
      "user-agent": "featureracer-monitor/0.4",
      "x-github-api-version": "2022-11-28",
    };
    if (input.githubToken) {
      headers.authorization = `Bearer ${input.githubToken}`;
    }

    const res = await withTransientRetry(async () => {
      const response = await fetchImpl(`${apiBaseUrl}/repos/${owner}/${repo}/releases/latest`, {
        method: "GET",
        headers,
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
      if (isTransientStatus(response.status)) {
        await response.body?.cancel();
        throw new TransientRequestError("public release check", response.status);
      }
      return response;
    });

    if (res.status === 404) {
      await res.body?.cancel();
      continue;
    }
    if (!res.ok) {
      await res.body?.cancel();
      throw new GitHubOperationError(res.status, `public release fetch for ${source.sourceId}`);
    }

    const json = (await res.json()) as {
      tag_name?: string;
      name?: string;
      body?: string;
      published_at?: string;
    };
    if (!json.tag_name) continue;

    discoveredTags[source.sourceId] = json.tag_name;
    const sourceKey = computeOpaqueSourceKey(source.sourceId);
    const releaseKey = computeOpaqueReleaseKey(source.sourceId, json.tag_name);

    if (
      input.seenTags?.[source.sourceId] === json.tag_name ||
      nextOpaqueState[sourceKey] === releaseKey
    ) {
      continue;
    }

    signals.push(
      sanitizeReleaseNotesToBehavioralSignal({
        source,
        allSources,
        tagName: json.tag_name,
        releaseName: json.name,
        body: json.body,
        publishedAt: json.published_at,
        targetRepoPath: input.targetRepoPath,
      }),
    );
    nextOpaqueState[sourceKey] = releaseKey;

    if (signals.length >= maxPerRun) {
      break;
    }
  }

  return { signals, discoveredTags, nextOpaqueState };
}
