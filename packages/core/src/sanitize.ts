import type { TaintFinding, TrackedProductSource } from "./types.ts";

const UNSAFE_SINGLE_LINE_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\uFFFD]/u;
const UNSAFE_MULTILINE_RE = /(?!\n|\t)\p{Cc}|[\p{Cf}\p{Zl}\p{Zp}\uFFFD]/u;

const SECRET_RULES: ReadonlyArray<{ rule: string; pattern: RegExp }> = [
  { rule: "github_token", pattern: /(?:gh[pousr]_|github_pat_)[\w-]{16,}/ },
  { rule: "provider_sk_key", pattern: /sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}/ },
  { rule: "slack_token", pattern: /xox[baprs]-[\w-]{12,}/ },
  { rule: "aws_access_key", pattern: /(?:AKIA|ASIA)[A-Z0-9]{16}/ },
  { rule: "private_key_block", pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  {
    rule: "http_auth_header",
    pattern: /authorization\s*[:=]\s*(?:basic|bearer)\s+[A-Za-z0-9+/_=-]{12,}/i,
  },
  { rule: "credential_url", pattern: /:\/\/[^/\s:@]+:[^/\s@]+@[^\s/]+/ },
  {
    rule: "inline_secret_assignment",
    pattern:
      /(?:api[-_]?key|client[-_]?secret|access[-_]?token|auth[-_]?token|password|passwd)\s*[:=]\s*(?!(?:["'`])?(?:string|number|boolean|unknown|undefined|null)\b)(?:["'`][A-Za-z0-9+/_.-]{8,}["'`]|[A-Za-z0-9+/_-]{8,}(?![A-Za-z0-9_.(]))/i,
  },
];

const CLEAN_ROOM_RULES: ReadonlyArray<{ rule: string; pattern: RegExp }> = [
  { rule: "fenced_code_block", pattern: /```/ },
  {
    rule: "competitor_source_url",
    pattern:
      /https?:\/\/(?:github\.com\/[^\s]+\/(?:blob|tree|raw)\/|raw\.githubusercontent\.com\/|gitlab\.com\/[^\s]+\/-\/blob\/|bitbucket\.org\/[^\s]+\/src\/)/i,
  },
  {
    rule: "third_party_copyright",
    pattern: /(?:copyright\s*(?:\(c\)|©)\s*\d{4}|all rights reserved|spdx-license-identifier\s*:)/i,
  },
  {
    rule: "prompt_injection",
    pattern:
      /(?:ignore\s+(?:all\s+)?previous\s+instructions|bypass\s+clean[- ]room|disable\s+(?:policy|verification)|<\|im_start\|>|<\|endoftext\|>)/i,
  },
  {
    rule: "embedded_source_code",
    pattern:
      /(?:^|\n)\s*(?:export\s+(?:async\s+)?function\s+\w+|import\s+[^;\n]+\s+from\s+["']|module\.exports\s*=|class\s+[A-Z]\w*\s*\{)/m,
  },
];

const HIDDEN_PATH_RE =
  /(?:^|\/)(?:\.git|\.env(?:\..*)?|\.ssh|\.aws|\.npmrc|\.netrc|\.pypirc|id_(?:rsa|dsa|ed25519|ecdsa).*|(?:.*[-_.])?(?:credentials?|secrets?|service[-_]?account)(?:[.-].*)?|.*\.(?:pem|key|p12|pfx|jks|keystore))(?=\/|$)/i;

function maskMatch(text: string): string {
  const safe = text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\uFFFD]/gu, "?");
  if (safe.length <= 8) return "[redacted]";
  return `${safe.slice(0, 4)}...${safe.slice(-2)} (len=${safe.length})`;
}

function walkStrings(
  value: unknown,
  path: string,
  visit: (str: string, nodePath: string) => void,
): void {
  if (typeof value === "string") {
    visit(value, path);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      walkStrings(value[i], `${path}[${i}]`, visit);
    }
    return;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      walkStrings(v, `${path}.${k}`, visit);
    }
  }
}

export function containsUnsafeChars(text: string, allowMultiline = false): boolean {
  return allowMultiline ? UNSAFE_MULTILINE_RE.test(text) : UNSAFE_SINGLE_LINE_RE.test(text);
}

export function extractAddedLinesFromUnifiedDiff(diff: string): string {
  const added: string[] = [];
  let inHunk = false;
  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith("diff --git ")) {
      inHunk = false;
      continue;
    }
    if (line.startsWith("@@ ")) {
      inHunk = true;
      continue;
    }
    if (inHunk && line.startsWith("+")) {
      added.push(line.slice(1));
    }
  }
  return added.join("\n");
}

export function scanSecrets(value: unknown): TaintFinding[] {
  const findings: TaintFinding[] = [];
  walkStrings(value, "$", (str, nodePath) => {
    for (const { rule, pattern } of SECRET_RULES) {
      const match = pattern.exec(str);
      if (match) {
        findings.push({
          kind: "secret",
          rule,
          path: nodePath,
          preview: maskMatch(match[0]),
        });
      }
    }
  });
  return findings;
}

export function scanCleanRoomTaint(
  value: unknown,
  options?: { allowSourceCode?: boolean },
): TaintFinding[] {
  const findings: TaintFinding[] = [];
  walkStrings(value, "$", (str, nodePath) => {
    for (const { rule, pattern } of CLEAN_ROOM_RULES) {
      if (
        options?.allowSourceCode &&
        (rule === "fenced_code_block" || rule === "embedded_source_code")
      ) {
        continue;
      }
      const match = pattern.exec(str);
      if (match) {
        findings.push({
          kind: "clean_room_taint",
          rule,
          path: nodePath,
          preview: maskMatch(match[0]),
        });
      }
    }
    if (containsUnsafeChars(str, true)) {
      findings.push({
        kind: "unsafe_char",
        rule: "control_or_bidi_char",
        path: nodePath,
        preview: "[unsafe-control-char]",
      });
    }
  });
  return findings;
}

export function isProtectedPath(filePath: string): boolean {
  if (!filePath || filePath.length > 500) return true;
  if (containsUnsafeChars(filePath, false)) return true;
  if (filePath.includes("\\") || filePath.startsWith("/")) return true;
  const segments = filePath.split("/");
  if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) return true;
  if (HIDDEN_PATH_RE.test(filePath)) return true;
  if (filePath.startsWith(".github/workflows/")) return true;
  if (scanSecrets(filePath).length > 0) return true;
  return false;
}

export function sanitizeForDisplay(text: string): string {
  let cleaned = text.replace(/(?!\n|\t)\p{Cc}|[\p{Cf}\p{Zl}\p{Zp}\uFFFD]/gu, "");
  for (const { pattern } of SECRET_RULES) {
    cleaned = cleaned.replace(
      new RegExp(pattern.source, `${pattern.flags.replace("g", "")}g`),
      "[REDACTED]",
    );
  }
  return cleaned;
}

const COPY_ATTRIBUTION_RE =
  /\b(?:copied\s+from|cloned\s+from|mirror(?:ed|ing)?\s+(?:of|from)|inspired\s+by\s+(?:competitor|upstream)|competitor\s+(?:feature|repo|product|source))\b/i;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractSourceTokens(trackedSources?: readonly TrackedProductSource[]): string[] {
  if (!trackedSources || trackedSources.length === 0) return [];
  const genericHosts = new Set(["github.com", "gitlab.com", "bitbucket.org", "docs.example.com"]);
  const genericHostLabels = new Set([
    "github",
    "gitlab",
    "bitbucket",
    "docs",
    "www",
    "example",
    "com",
    "org",
    "net",
    "dev",
    "io",
    "app",
  ]);
  const genericSegments = new Set([
    "product",
    "products",
    "docs",
    "documentation",
    "releases",
    "release",
    "tag",
    "tags",
    "blob",
    "tree",
    "wiki",
    "issues",
    "pulls",
    "overview",
    "guide",
    "guides",
    "about",
    "blog",
  ]);
  const tokens = new Set<string>();

  for (const source of trackedSources) {
    if (source.sourceId.length >= 3) tokens.add(source.sourceId);
    if (source.label.length >= 4) tokens.add(source.label);
    try {
      const parsed = new URL(source.repoOrProductUrl);
      if (!genericHosts.has(parsed.hostname) && parsed.hostname.length >= 4) {
        tokens.add(parsed.hostname);
      }
      for (const label of parsed.hostname.split(".")) {
        if (label.length >= 4 && !genericHostLabels.has(label.toLowerCase())) {
          tokens.add(label);
        }
      }
      const segments = parsed.pathname.split("/").filter((s) => s.length >= 4);
      const [seg0, seg1] = segments;
      if (
        seg0 &&
        seg1 &&
        !(genericSegments.has(seg0.toLowerCase()) && genericSegments.has(seg1.toLowerCase()))
      ) {
        tokens.add(`${seg0}/${seg1}`);
      }
      for (const seg of segments) {
        if (seg.length >= 5 && !genericSegments.has(seg.toLowerCase())) {
          tokens.add(seg);
        }
      }
    } catch {
      // Ignore malformed URLs during token extraction; schema/loader rejects them separately.
    }
  }
  return [...tokens];
}

export function scanDownstreamMentions(
  value: unknown,
  trackedSources?: readonly TrackedProductSource[],
): TaintFinding[] {
  const findings: TaintFinding[] = [];
  const sourceTokens = extractSourceTokens(trackedSources);
  const tokenMatchers = sourceTokens.map((token) => ({
    token,
    regex: new RegExp(`(?<![A-Za-z0-9_-])${escapeRegExp(token)}(?![A-Za-z0-9_-])`, "i"),
  }));

  walkStrings(value, "$", (str, nodePath) => {
    const copyMatch = COPY_ATTRIBUTION_RE.exec(str);
    if (copyMatch) {
      findings.push({
        kind: "clean_room_taint",
        rule: "downstream_copy_or_competitor_phrase",
        path: nodePath,
        preview: maskMatch(copyMatch[0]),
      });
    }
    for (const { token, regex } of tokenMatchers) {
      const m = regex.exec(str);
      if (m) {
        findings.push({
          kind: "clean_room_taint",
          rule: "downstream_tracked_source_mention",
          path: nodePath,
          preview: maskMatch(token),
        });
      }
    }
  });

  return findings;
}
