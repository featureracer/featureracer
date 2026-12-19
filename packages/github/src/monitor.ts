import {
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  type StackLanguage,
  sanitizeForDisplay,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  sha256Hex,
  type TrackedProductSource,
} from "@featureracer/core";
import {
  type ResolvedTargetStack,
  resolveTargetStack,
  routeTargetModuleForSignal,
} from "@featureracer/policy";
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
  "bot",
]);

export type TargetModuleConfig = {
  language: StackLanguage;
  moduleDir: string;
  ext: string;
  repoHasManifest: boolean;
  stack: ResolvedTargetStack;
};

export function detectTargetModuleConfig(
  targetRepoPath?: string,
  policy?: FeatureRacerPolicy,
  upstreamHints?: readonly string[],
): TargetModuleConfig {
  const stack = resolveTargetStack({ policy, targetRepoPath, upstreamHints });
  return {
    language: stack.language,
    moduleDir: stack.moduleDir,
    ext: stack.ext,
    repoHasManifest: stack.repoHasManifest,
    stack,
  };
}

function collectSensitiveTokens(
  source: TrackedProductSource,
  allSources?: readonly TrackedProductSource[],
): string[] {
  const genericHostLabels = new Set([
    "github",
    "gitlab",
    "bitbucket",
    "docs",
    "www",
    "com",
    "org",
    "net",
    "dev",
    "io",
    "app",
    "product",
    "example",
    "http",
    "https",
  ]);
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
    const allUrls = [item.repoOrProductUrl, ...(item.publicDocsUrls ?? [])];
    for (const rawUrl of allUrls) {
      try {
        const parsed = new URL(rawUrl);
        for (const hostPart of parsed.hostname.split(".")) {
          if (hostPart.length >= 4 && !genericHostLabels.has(hostPart.toLowerCase())) {
            tokens.add(hostPart);
          }
        }
      } catch {
        // Ignore malformed URLs during token extraction.
      }
    }
    if (
      /grok/i.test(
        `${item.label} ${item.repoOrProductUrl} ${(item.publicDocsUrls ?? []).join(" ")}`,
      )
    ) {
      tokens.add("Grok");
      tokens.add("GrokBot");
      tokens.add("Grok Bot");
      tokens.add("xAI");
      tokens.add("SpaceXSI");
    }
  }
  return [...tokens].sort((a, b) => b.length - a.length);
}

const CONVENTIONAL_PREFIX_RE =
  /^(?:feat|fix|refactor|chore|perf|docs|style|test|build|ci)(?:\([^)]+\))?!?:\s*/i;

const THIRD_PARTY_BRAND_REPLACEMENTS: ReadonlyArray<readonly [RegExp, string]> = [
  [
    /(?<![A-Za-z0-9_-])(?:Claude\s+Code|Codex|Claude|Gemini|Antigravity|OpenAI|Anthropic|ChatGPT|Copilot|DeepSeek|Mistral|Perplexity|Ollama|LM\s+Studio)(?![A-Za-z0-9_-])/gi,
    "model provider",
  ],
  [
    /(?<![A-Za-z0-9_-])(?:Bitwarden|1Password|LastPass|Dashlane|KeePass)(?![A-Za-z0-9_-])/gi,
    "credential vault",
  ],
  [/(?<![A-Za-z0-9_-])(?:Gmail|Outlook)(?![A-Za-z0-9_-])/gi, "mail client"],
  [
    /(?<![A-Za-z0-9_-])(?:Google\s+Workspace|Microsoft\s+365|Notion|Confluence|Airtable)(?![A-Za-z0-9_-])/gi,
    "external workspace",
  ],
  [
    /(?<![A-Za-z0-9_-])(?:Microsoft\s+Teams|Slack|Discord|Telegram|WhatsApp|iMessage)(?![A-Za-z0-9_-])/gi,
    "messaging channel",
  ],
  [/(?<![A-Za-z0-9_-])(?:Chrome|Chromium|Safari|Firefox)(?![A-Za-z0-9_-])/gi, "web browser"],
  [/(?<![A-Za-z0-9_-])(?:Brave|Arc)(?![A-Za-z0-9_<-])/g, "web browser"],
  [/(?<![A-Za-z0-9_-])(?:Jira|Asana|Trello)(?![A-Za-z0-9_-])/gi, "issue tracker"],
  [/(?<![A-Za-z0-9_-])Linear(?![A-Za-z0-9_-])/g, "issue tracker"],
  [
    /(?<![A-Za-z0-9_-])(?:Visual\s+Studio\s+Code|VS\s+Code|Windsurf)(?![A-Za-z0-9_-])/gi,
    "code editor",
  ],
  [/(?<![A-Za-z0-9_-])(?:Cursor|Zed)(?![A-Za-z0-9_-])/g, "code editor"],
  [/(?<![A-Za-z0-9_-])(?:Stripe|PayPal)(?![A-Za-z0-9_-])/gi, "payment provider"],
  [/(?<![A-Za-z0-9_-])(?:Okta|Auth0)(?![A-Za-z0-9_-])/gi, "identity provider"],
];

function stripConventionalPrefix(text: string): string {
  const stripped = text.replace(CONVENTIONAL_PREFIX_RE, "").trim();
  if (!stripped) return "";
  return `${stripped[0]?.toUpperCase() ?? ""}${stripped.slice(1)}`;
}

export function truncateAtWordBoundary(text: string, maxLen: number): string {
  const trimmed = text.trim();
  if (trimmed.length <= maxLen) return trimmed;
  const sliced = trimmed.slice(0, maxLen);
  const lastSpace = sliced.lastIndexOf(" ");
  const cut = lastSpace >= 24 ? sliced.slice(0, lastSpace) : sliced;
  return cut
    .replace(/\s+\b(?:a|an|the|in|on|for|with|to|by|at|of|and|or|from)$/i, "")
    .replace(/[,;:.\-\s]+$/g, "")
    .trim();
}

export function stripSourceIdentity(
  text: string,
  source: TrackedProductSource,
  allSources?: readonly TrackedProductSource[],
  redactedTerms?: readonly string[],
): string {
  let cleaned = sanitizeForDisplay(text)
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/^#+\s+/gm, "")
    .replace(/(?:^|\s)>+\s+/g, " ")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/__([^_]+)__/g, "$1")
    .replace(/\*([^*\n]+)\*/g, "$1")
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

  for (const [pattern, replacement] of THIRD_PARTY_BRAND_REPLACEMENTS) {
    cleaned = cleaned.replace(pattern, replacement);
  }

  for (const rawTerm of redactedTerms ?? []) {
    const term = rawTerm.trim();
    if (term.length < 2) continue;
    const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    cleaned = cleaned.replace(
      new RegExp(`(?<![A-Za-z0-9_-])${escaped}(?![A-Za-z0-9_-])`, "gi"),
      "external service",
    );
  }

  const normalized = cleaned
    .replace(/\b(?:copied\s+from|cloned\s+from|mirror\w*|competitor\w*)\b/gi, " ")
    .replace(/["“”]/g, "")
    .replace(/\s+/g, " ")
    .replace(/\s*[:;]+$/g, "")
    .replace(/\s+\b(?:in|on|for|with|to|by|at|from)$/i, "")
    .replace(/\s*[,;:.]+$/g, "")
    .trim();

  const withoutPrefix = stripConventionalPrefix(normalized);
  const withoutDanglingVerb = withoutPrefix
    .replace(
      /^(?:(?:is|are|was|were)\s+(?:designed\s+to\s+|built\s+to\s+|used\s+to\s+|able\s+to\s+)?|(?:uses|provides|allows|enables|supports|lets)\s+)(?=[a-z]{3,})/i,
      "",
    )
    .trim();
  const finalText = withoutDanglingVerb || withoutPrefix;
  if (!finalText) return "";
  return `${finalText[0]?.toUpperCase() ?? ""}${finalText.slice(1)}`;
}

function extractBullets(
  body: string,
  source: TrackedProductSource,
  allSources?: readonly TrackedProductSource[],
  redactedTerms?: readonly string[],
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
    const stripped = stripSourceIdentity(rawBullet, source, allSources, redactedTerms);
    if (stripped.length >= 12) {
      bullets.push(truncateAtWordBoundary(stripped, 180));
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
      const stripped = truncateAtWordBoundary(
        stripSourceIdentity(s, source, allSources, redactedTerms),
        180,
      );
      if (stripped.length >= 12) {
        bullets.push(stripped);
        break;
      }
    }
  }
  return bullets;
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
  policy?: FeatureRacerPolicy;
  preferReleaseTitle?: boolean;
}): IntelligenceSignal {
  const redactedTerms = input.policy?.intake.redactedTerms;
  const bullets = extractBullets(input.body ?? "", input.source, input.allSources, redactedTerms);
  const strippedReleaseName = stripSourceIdentity(
    input.releaseName && input.releaseName !== input.tagName ? input.releaseName : "",
    input.source,
    input.allSources,
    redactedTerms,
  );
  const preferH1 =
    Boolean(input.preferReleaseTitle) &&
    strippedReleaseName.length >= 6 &&
    strippedReleaseName.length <= 72 &&
    !/^(?:release|changelog|v?\d)/i.test(strippedReleaseName);
  const titleCandidate = preferH1
    ? strippedReleaseName
    : bullets[0] && bullets[0].length >= 8
      ? bullets[0]
      : strippedReleaseName.length >= 8
        ? strippedReleaseName
        : "Release behavioral workflow capability";
  const title = truncateAtWordBoundary(titleCandidate, 72);

  const desiredCapabilities =
    bullets.length > 0
      ? bullets
      : [
          "Implement independent local-first runtime module matching observed behavioral capability with unit tests",
        ];

  const moduleConfig = detectTargetModuleConfig(input.targetRepoPath, input.policy, [
    title,
    ...desiredCapabilities,
  ]);
  const routed = routeTargetModuleForSignal({
    title,
    capabilities: desiredCapabilities,
    stack: moduleConfig.stack,
  });
  const targetModuleHint = routed.primaryModule;
  const constraints =
    routed.companionFiles.length > 0
      ? [`Wire into ${routed.companionFiles.join(", ")} with deterministic tests`]
      : undefined;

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
    ...(constraints ? { constraints } : {}),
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

const MAX_PUBLIC_DOC_BYTES = 128 * 1024;
const ANTI_BOT_CHALLENGE_RE =
  /cf-browser-verification|verify you are human|just a moment\.\.\.|enable javascript and cookies|captcha/i;

function isSafePublicHttpsUrl(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return null;
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host === "0.0.0.0" ||
      host === "::1" ||
      host === "[::1]" ||
      host.endsWith(".local") ||
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^172\.(?:1[6-9]|2\d|3[01])\./.test(host)
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

async function fetchBoundedPublicDoc(
  docUrl: string,
  fetchImpl: typeof fetch,
): Promise<{ text: string; isHtml: boolean } | null> {
  let currentUrl = isSafePublicHttpsUrl(docUrl);
  if (!currentUrl) return null;

  for (let hop = 0; hop <= 2; hop += 1) {
    const targetUrl = currentUrl.toString();
    const res = await withTransientRetry(async () => {
      const response = await fetchImpl(targetUrl, {
        method: "GET",
        headers: {
          accept: "text/markdown, text/plain, text/html;q=0.8",
          "user-agent": "featureracer-docs-monitor/0.6",
        },
        redirect: "manual",
        signal: AbortSignal.timeout(15000),
      });
      if (isTransientStatus(response.status) && response.status !== 429) {
        await response.body?.cancel();
        throw new TransientRequestError("public docs check", response.status);
      }
      return response;
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      await res.body?.cancel();
      if (!location || hop === 2) return null;
      const nextUrl = isSafePublicHttpsUrl(new URL(location, currentUrl).toString());
      if (!nextUrl) return null;
      currentUrl = nextUrl;
      continue;
    }

    if (res.status === 403 || res.status === 404 || res.status === 429 || !res.ok) {
      await res.body?.cancel();
      return null;
    }

    const contentType = res.headers.get("content-type") ?? "";
    const rawBuf = new Uint8Array(await res.arrayBuffer());
    const bounded = rawBuf.subarray(0, MAX_PUBLIC_DOC_BYTES);
    const text = Buffer.from(bounded).toString("utf8");
    const isHtml =
      contentType.toLowerCase().includes("html") || /^\s*<!doctype|^\s*<html/i.test(text);
    if (isHtml && ANTI_BOT_CHALLENGE_RE.test(text)) {
      return null;
    }
    return { text, isHtml };
  }
  return null;
}

function parsePublicDocToNotes(
  rawText: string,
  isHtml: boolean,
): { title: string; body: string; normalizedText: string } {
  const plain = isHtml
    ? rawText
        .replace(/<script[\s\S]*?<\/script>/gi, "\n")
        .replace(/<style[\s\S]*?<\/style>/gi, "\n")
        .replace(/<\/(?:p|div|li|h[1-6]|tr|br)>/gi, "\n")
        .replace(/<[^>]+>/g, " ")
        .replace(/&amp;/g, "&")
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'")
        .replace(/&nbsp;/g, " ")
    : rawText.replace(/```[\s\S]*?```/g, "");

  const lines = plain.split(/\r?\n/);
  let headingTitle = "";
  const bullets: string[] = [];
  let paragraphBuf: string[] = [];

  const flushParagraph = (): void => {
    if (paragraphBuf.length === 0) return;
    const joined = paragraphBuf.join(" ").replace(/\s+/g, " ").trim();
    paragraphBuf = [];
    if (joined.length >= 25) {
      bullets.push(joined);
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim().replace(/^>+\s*/, "");
    if (!trimmed) {
      flushParagraph();
      continue;
    }
    if (/^#\s+/.test(trimmed)) {
      flushParagraph();
      if (!headingTitle) {
        headingTitle = trimmed.replace(/^#\s+/, "").trim();
      }
      continue;
    }
    if (/^#{2,6}\s+/.test(trimmed)) {
      flushParagraph();
      continue;
    }
    if (/^[-*+]\s+/.test(trimmed)) {
      flushParagraph();
      paragraphBuf.push(trimmed.replace(/^[-*+]\s+/, ""));
      continue;
    }
    paragraphBuf.push(trimmed);
  }
  flushParagraph();

  const normalizedBullets = bullets.slice(0, 6).map((b) => `- ${b}`);
  const title = headingTitle || (bullets[0] ?? "").slice(0, 72);
  const body = normalizedBullets.join("\n");
  return {
    title,
    body,
    normalizedText: `${title}\n${body}`.trim(),
  };
}

function maybeBuildBootstrapSignal(input: {
  source: TrackedProductSource;
  allSources: readonly TrackedProductSource[];
  tagName: string;
  publishedAt?: string;
  releaseSignal: IntelligenceSignal;
  policy: FeatureRacerPolicy;
  targetRepoPath?: string;
}): IntelligenceSignal | null {
  if (!input.targetRepoPath) return null;
  const resolvedStack = resolveTargetStack({
    policy: input.policy,
    targetRepoPath: input.targetRepoPath,
    upstreamHints: [input.releaseSignal.title, ...input.releaseSignal.desiredCapabilities],
  });
  if (resolvedStack.repoHasManifest || !resolvedStack.autoBootstrapEmptyRepo) {
    return null;
  }
  const bootstrapKey = computeOpaqueReleaseKey(input.source.sourceId, input.tagName).slice(0, 8);
  const manifestTarget =
    resolvedStack.language === "rust"
      ? "Cargo.toml"
      : resolvedStack.language === "go"
        ? "go.mod"
        : "package.json";
  const bootstrapCaps = [
    `Scaffold clean ${resolvedStack.language} workspace targeting ${resolvedStack.formFactors.join(", ")}`,
    `Include offline verification tests runnable via ${resolvedStack.defaultCheckCommand.join(" ")}`,
    ...(resolvedStack.containerized
      ? ["Include multi-stage container build configuration for server and interactive workflows"]
      : []),
    ...resolvedStack.basicRequirements.slice(0, 4),
    ...input.releaseSignal.desiredCapabilities.slice(0, 2),
  ].slice(0, 20);
  const bootstrapSignal: IntelligenceSignal = {
    schemaVersion: "1.0.0",
    intelId: `intel-bootstrap-workspace-${bootstrapKey}`,
    sourceKind: "public_docs",
    sourceLabel: "public-release-notes",
    trackedSourceId: input.source.sourceId,
    releaseTag: input.tagName,
    collectedAt: input.publishedAt || new Date().toISOString(),
    title: `Bootstrap clean ${resolvedStack.language} workspace architecture`.slice(0, 140),
    problemStatement: `Initialize an empty repository with a self-hostable ${resolvedStack.language} workspace (${resolvedStack.formFactors.join(", ")})${resolvedStack.containerized ? " with container packaging" : ""} prior to clean-room feature ingestion.`,
    desiredCapabilities: bootstrapCaps,
    targetModuleHint: manifestTarget,
  };
  const bootTaint = scanCleanRoomTaint(bootstrapSignal);
  const bootSecrets = scanSecrets(bootstrapSignal);
  const bootMentions = scanDownstreamMentions(
    {
      title: bootstrapSignal.title,
      problemStatement: bootstrapSignal.problemStatement,
      desiredCapabilities: bootstrapSignal.desiredCapabilities,
      targetModuleHint: bootstrapSignal.targetModuleHint,
    },
    input.allSources,
  );
  if (bootTaint.length > 0 || bootSecrets.length > 0 || bootMentions.length > 0) {
    throw new Error(
      `Bootstrap signal failed clean-room checks (${bootTaint.length} taint, ${bootSecrets.length} secrets, ${bootMentions.length} mentions).`,
    );
  }
  return bootstrapSignal;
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
    if (!match?.[1] || !match?.[2]) {
      for (const docUrl of source.publicDocsUrls ?? []) {
        const fetched = await fetchBoundedPublicDoc(docUrl, fetchImpl);
        if (!fetched) continue;
        const parsed = parsePublicDocToNotes(fetched.text, fetched.isHtml);
        if (!parsed.normalizedText) continue;

        const contentDigest16 = sha256Hex(parsed.normalizedText).slice(0, 16);
        const sourceKey = computeOpaqueSourceKey(`${source.sourceId}:${docUrl}`);
        const releaseKey = computeOpaqueReleaseKey(source.sourceId, `${docUrl}#${contentDigest16}`);
        if (nextOpaqueState[sourceKey] === releaseKey) continue;

        const tagName = `doc-${contentDigest16}`;
        const docSignal = sanitizeReleaseNotesToBehavioralSignal({
          source,
          allSources,
          tagName,
          releaseName: parsed.title,
          body: parsed.body,
          targetRepoPath: input.targetRepoPath,
          policy: input.policy,
          preferReleaseTitle: true,
        });
        discoveredTags[source.sourceId] = tagName;

        const bootstrapSignal = maybeBuildBootstrapSignal({
          source,
          allSources,
          tagName,
          releaseSignal: docSignal,
          policy: input.policy,
          targetRepoPath: input.targetRepoPath,
        });
        if (bootstrapSignal) {
          signals.push(bootstrapSignal);
          break;
        }

        signals.push(docSignal);
        nextOpaqueState[sourceKey] = releaseKey;
        if (signals.length >= maxPerRun) {
          break;
        }
      }
      if (signals.length >= maxPerRun) {
        break;
      }
      continue;
    }

    const owner = match[1];
    const repo = match[2];
    const headers: Record<string, string> = {
      accept: "application/vnd.github+json",
      "user-agent": "featureracer-monitor/0.6",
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

    const releaseSignal = sanitizeReleaseNotesToBehavioralSignal({
      source,
      allSources,
      tagName: json.tag_name,
      releaseName: json.name,
      body: json.body,
      publishedAt: json.published_at,
      targetRepoPath: input.targetRepoPath,
      policy: input.policy,
    });

    const bootstrapSignal = maybeBuildBootstrapSignal({
      source,
      allSources,
      tagName: json.tag_name,
      publishedAt: json.published_at,
      releaseSignal,
      policy: input.policy,
      targetRepoPath: input.targetRepoPath,
    });
    if (bootstrapSignal) {
      // Leave nextOpaqueState unchanged so the actual upstream release is ingested after bootstrap merges.
      signals.push(bootstrapSignal);
      break;
    }

    signals.push(releaseSignal);
    nextOpaqueState[sourceKey] = releaseKey;

    if (signals.length >= maxPerRun) {
      break;
    }
  }

  return { signals, discoveredTags, nextOpaqueState };
}
