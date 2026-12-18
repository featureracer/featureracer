import {
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  sanitizeForDisplay,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  type TrackedProductSource,
} from "@featureracer/core";

const GITHUB_REPO_RE =
  /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git|\/)?$/i;

function stripSourceIdentity(text: string, source: TrackedProductSource): string {
  let cleaned = sanitizeForDisplay(text)
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/https?:\/\/\S+/gi, " ")
    .replace(/#\d+\b/g, " ")
    .replace(/@[A-Za-z0-9_-]+/g, " ");

  const sensitiveTokens = new Set<string>([source.sourceId, source.label]);
  for (const word of source.label.split(/\s+/)) {
    if (word.trim().length >= 5) {
      sensitiveTokens.add(word.trim());
    }
  }
  const repoMatch = GITHUB_REPO_RE.exec(source.repoOrProductUrl);
  if (repoMatch?.[1] && repoMatch?.[2]) {
    sensitiveTokens.add(`${repoMatch[1]}/${repoMatch[2]}`);
    sensitiveTokens.add(repoMatch[2]);
  }

  for (const token of sensitiveTokens) {
    if (token.trim().length < 3) continue;
    const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    cleaned = cleaned.replace(new RegExp(`\\b${escaped}\\b`, "gi"), " ");
  }

  return cleaned
    .replace(/\b(?:copied\s+from|cloned\s+from|mirror\w*|competitor\w*)\b/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function extractBullets(body: string, source: TrackedProductSource): string[] {
  const lines = body
    .replace(/```[\s\S]*?```/g, "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => /^[-*+]\s+/.test(line) || /^\d+\.\s+/.test(line));

  const bullets: string[] = [];
  for (const line of lines) {
    const stripped = stripSourceIdentity(line.replace(/^[-*+\d.]+\s+/, ""), source);
    if (stripped.length >= 12) {
      bullets.push(stripped.slice(0, 180));
    }
    if (bullets.length >= 6) break;
  }

  if (bullets.length === 0) {
    const fallback = stripSourceIdentity(body, source).slice(0, 180);
    if (fallback.length >= 12) {
      bullets.push(fallback);
    }
  }
  return bullets;
}

/**
 * Converts public release notes into a sanitized clean-room behavioral IntelligenceSignal
 * with zero code snippets, URLs, or tracked source identifiers.
 */
export function sanitizeReleaseNotesToBehavioralSignal(input: {
  source: TrackedProductSource;
  tagName: string;
  releaseName?: string;
  body?: string;
  publishedAt?: string;
}): IntelligenceSignal {
  const cleanTitleRaw = stripSourceIdentity(
    input.releaseName && input.releaseName !== input.tagName
      ? input.releaseName
      : "Clean-room release behavioral capability",
    input.source,
  );
  const title =
    cleanTitleRaw.length >= 5
      ? cleanTitleRaw.slice(0, 120)
      : "Release behavioral workflow capability";
  const bullets = extractBullets(input.body ?? "", input.source);
  const desiredCapabilities =
    bullets.length > 0
      ? bullets
      : [
          "Implement independent local-first runtime module matching observed release behavior with full unit tests",
        ];

  const slug = `${input.source.sourceId}-${input.tagName}`
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);

  const signal: IntelligenceSignal = {
    schemaVersion: "1.0.0",
    intelId: `intel-release-${slug || "capability"}`,
    sourceKind: "public_docs",
    sourceLabel: "public-release-notes",
    trackedSourceId: input.source.sourceId,
    releaseTag: input.tagName,
    collectedAt: input.publishedAt || new Date().toISOString(),
    title,
    problemStatement: `Provide an independent behavioral implementation covering capabilities observed for ${title}.`,
    desiredCapabilities,
    targetModuleHint: "src/release-capability.js",
  };

  const taint = scanCleanRoomTaint(signal);
  const secrets = scanSecrets(signal);
  const mentions = scanDownstreamMentions(
    {
      title: signal.title,
      problemStatement: signal.problemStatement,
      desiredCapabilities: signal.desiredCapabilities,
    },
    [input.source],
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
  githubToken?: string;
  apiBaseUrl?: string;
}): Promise<{
  signals: IntelligenceSignal[];
  discoveredTags: Record<string, string>;
}> {
  if (!input.policy.features.liveCompetitorMonitoring) {
    throw new Error(
      "Public release monitor denied: features.liveCompetitorMonitoring is false in policy.",
    );
  }

  const fetchImpl = input.fetchImpl ?? fetch;
  const apiBaseUrl = (input.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const signals: IntelligenceSignal[] = [];
  const discoveredTags: Record<string, string> = {};

  for (const source of input.policy.intake.trackedSources ?? []) {
    if (!source.enabled) continue;
    const match = GITHUB_REPO_RE.exec(source.repoOrProductUrl);
    if (!match?.[1] || !match?.[2]) continue;

    const owner = match[1];
    const repo = match[2];
    const headers: Record<string, string> = {
      accept: "application/vnd.github+json",
      "user-agent": "featureracer-monitor/0.2",
      "x-github-api-version": "2022-11-28",
    };
    if (input.githubToken) {
      headers.authorization = `Bearer ${input.githubToken}`;
    }

    const res = await fetchImpl(`${apiBaseUrl}/repos/${owner}/${repo}/releases/latest`, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(15000),
    });
    if (res.status === 404) {
      continue;
    }
    if (!res.ok) {
      const errText = sanitizeForDisplay(await res.text());
      throw new Error(
        `Public release fetch failed for ${source.sourceId} (${res.status}): ${errText.slice(0, 160)}`,
      );
    }

    const json = (await res.json()) as {
      tag_name?: string;
      name?: string;
      body?: string;
      published_at?: string;
    };
    if (!json.tag_name) continue;
    discoveredTags[source.sourceId] = json.tag_name;
    if (input.seenTags?.[source.sourceId] === json.tag_name) {
      continue;
    }

    signals.push(
      sanitizeReleaseNotesToBehavioralSignal({
        source,
        tagName: json.tag_name,
        releaseName: json.name,
        body: json.body,
        publishedAt: json.published_at,
      }),
    );
  }

  return { signals, discoveredTags };
}
