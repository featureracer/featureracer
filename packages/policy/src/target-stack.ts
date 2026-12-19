import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import type {
  FeatureRacerPolicy,
  MobileFramework,
  StackLanguage,
  TargetFormFactor,
  TargetProjectPolicy,
} from "@featureracer/core";

export const DEFAULT_TARGET_PROJECT_POLICY: TargetProjectPolicy = {
  stackResolutionMode: "infer_if_empty",
  languagePreference: ["rust", "go", "typescript", "javascript", "python"],
  containerized: true,
  autoBootstrapEmptyRepo: true,
};

export type TargetSurface = {
  kind: "core" | "server" | "tui" | "mobile" | "web";
  path: string;
  language: StackLanguage;
  ext: string;
};

export type ResolvedTargetStack = {
  language: StackLanguage;
  resolutionSource:
    | "explicit_policy"
    | "existing_repo"
    | "basic_requirements"
    | "upstream_efficiency_inference";
  repoHasManifest: boolean;
  moduleDir: string;
  ext: string;
  defaultCheckCommand: string[];
  formFactors: TargetFormFactor[];
  mobileFramework?: MobileFramework;
  containerized: boolean;
  basicRequirements: string[];
  autoBootstrapEmptyRepo: boolean;
  surfaces: TargetSurface[];
};

const EXT_BY_LANGUAGE: Record<StackLanguage, string> = {
  rust: ".rs",
  go: ".go",
  zig: ".zig",
  typescript: ".ts",
  javascript: ".js",
  python: ".py",
};

const CHECK_COMMAND_BY_LANGUAGE: Record<StackLanguage, string[]> = {
  rust: ["cargo", "test", "--workspace"],
  go: ["go", "test", "./..."],
  zig: ["zig", "build", "test"],
  typescript: ["node", "--test"],
  javascript: ["node", "--test"],
  python: ["pytest"],
};

const BASIC_REQUIREMENT_LANGUAGE_PATTERNS: ReadonlyArray<[RegExp, StackLanguage]> = [
  [/\brust\b/i, "rust"],
  [/\bgolang\b|\bgo\s+(?:service|server|cli|workspace|binary|module)\b/i, "go"],
  [/\bzig\b/i, "zig"],
  [/\btypescript\b/i, "typescript"],
  [/\bjavascript\b|\bnode\.?js\b/i, "javascript"],
  [/\bpython\b/i, "python"],
];

const BROWSER_FRONTEND_CUES_RE = /\b(react|vue|svelte|browser extension|dom|css-in-js|spa)\b/i;
const NATIVE_RUNTIME_CUES_RE =
  /\b(server|daemon|cli|tui|desktop|agent|worker|runtime|binary|container|docker|proxy|gateway|database|sdk)\b/i;

type RepoDetection = {
  repoHasManifest: boolean;
  language?: StackLanguage;
  moduleDir?: string;
};

function detectRepoManifest(targetRepoPath?: string): RepoDetection {
  if (!targetRepoPath || !existsSync(targetRepoPath)) {
    return { repoHasManifest: false };
  }
  if (existsSync(join(targetRepoPath, "Cargo.toml"))) {
    if (existsSync(join(targetRepoPath, "crates", "lhb-core", "src", "lib.rs"))) {
      return { repoHasManifest: true, language: "rust", moduleDir: "crates/lhb-core/src" };
    }
    const cratesDir = join(targetRepoPath, "crates");
    if (existsSync(cratesDir)) {
      for (const entry of readdirSync(cratesDir).sort()) {
        if (existsSync(join(cratesDir, entry, "src", "lib.rs"))) {
          return { repoHasManifest: true, language: "rust", moduleDir: `crates/${entry}/src` };
        }
      }
    }
    return { repoHasManifest: true, language: "rust", moduleDir: "src" };
  }
  if (existsSync(join(targetRepoPath, "go.mod"))) {
    return { repoHasManifest: true, language: "go", moduleDir: "internal" };
  }
  if (existsSync(join(targetRepoPath, "build.zig"))) {
    return { repoHasManifest: true, language: "zig", moduleDir: "src" };
  }
  if (existsSync(join(targetRepoPath, "tsconfig.json"))) {
    return { repoHasManifest: true, language: "typescript", moduleDir: "src" };
  }
  if (existsSync(join(targetRepoPath, "package.json"))) {
    return { repoHasManifest: true, language: "javascript", moduleDir: "src" };
  }
  if (
    existsSync(join(targetRepoPath, "pyproject.toml")) ||
    existsSync(join(targetRepoPath, "requirements.txt"))
  ) {
    return { repoHasManifest: true, language: "python", moduleDir: "src" };
  }
  return { repoHasManifest: false };
}

function detectLanguageFromRequirements(
  basicRequirements: readonly string[],
): StackLanguage | null {
  const joined = basicRequirements.join("\n");
  for (const [pattern, lang] of BASIC_REQUIREMENT_LANGUAGE_PATTERNS) {
    if (pattern.test(joined)) {
      return lang;
    }
  }
  return null;
}

function inferFormFactors(
  cfg: TargetProjectPolicy,
  basicRequirements: readonly string[],
  upstreamHints: readonly string[],
): TargetFormFactor[] {
  if (cfg.formFactors && cfg.formFactors.length > 0) {
    return [...new Set(cfg.formFactors)];
  }
  const combined = [...basicRequirements, ...upstreamHints].join("\n");
  const factors: TargetFormFactor[] = ["library"];
  if (/\b(server|api|http|daemon|webhook|service)\b/i.test(combined)) {
    factors.push("server");
  }
  if (/\b(tui|terminal|console)\b/i.test(combined)) {
    factors.push("tui");
  }
  if (/\b(desktop|gui|window|tray|workspace)\b/i.test(combined)) {
    factors.push("desktop");
  }
  if (/\b(web app|frontend|browser|spa)\b/i.test(combined)) {
    factors.push("web");
  }
  if (/\b(cli|command-line|subcommand)\b/i.test(combined)) {
    factors.push("cli");
  }
  if (/\b(mobile|ios|android|phone)\b/i.test(combined)) {
    factors.push("mobile");
  }
  if (factors.length === 1) {
    if (cfg.containerized) {
      factors.push("server", "cli");
    } else {
      factors.push("cli");
    }
  }
  return factors;
}

/**
 * Resolves the target implementation language, module root, verification command,
 * and runtime form factors from policy settings, repository manifests, and upstream cues.
 */
export function resolveTargetStack(input?: {
  policy?: FeatureRacerPolicy;
  targetRepoPath?: string;
  upstreamHints?: readonly string[];
}): ResolvedTargetStack {
  const cfg = input?.policy?.targetProject ?? DEFAULT_TARGET_PROJECT_POLICY;
  const basicRequirements = cfg.basicRequirements ?? [];
  const upstreamHints = input?.upstreamHints ?? [];
  const detected = detectRepoManifest(input?.targetRepoPath);

  let language: StackLanguage;
  let resolutionSource: ResolvedTargetStack["resolutionSource"];

  if (cfg.primaryLanguage) {
    language = cfg.primaryLanguage;
    resolutionSource = "explicit_policy";
  } else if (detected.repoHasManifest && detected.language) {
    language = detected.language;
    resolutionSource = "existing_repo";
  } else {
    const reqLanguage = detectLanguageFromRequirements(basicRequirements);
    if (reqLanguage) {
      language = reqLanguage;
      resolutionSource = "basic_requirements";
    } else {
      const hintsText = upstreamHints.join("\n");
      const preferBrowserScript =
        BROWSER_FRONTEND_CUES_RE.test(hintsText) && !NATIVE_RUNTIME_CUES_RE.test(hintsText);
      const browserChoice = preferBrowserScript
        ? cfg.languagePreference.find((lang) => lang === "typescript" || lang === "javascript")
        : undefined;
      language = browserChoice ?? cfg.languagePreference[0] ?? "rust";
      resolutionSource = "upstream_efficiency_inference";
    }
  }

  const moduleDir =
    cfg.moduleDir ??
    (detected.repoHasManifest && detected.language === language && detected.moduleDir
      ? detected.moduleDir
      : language === "go"
        ? "internal"
        : language === "rust" && !detected.repoHasManifest
          ? "crates/app-core/src"
          : "src");

  const formFactors = inferFormFactors(cfg, basicRequirements, upstreamHints);
  const mobileFramework =
    cfg.mobileFramework ?? (formFactors.includes("mobile") ? "react_native" : undefined);
  const surfaces = discoverWorkspaceSurfaces(input?.targetRepoPath, language, moduleDir);

  return {
    language,
    resolutionSource,
    repoHasManifest: detected.repoHasManifest,
    moduleDir,
    ext: EXT_BY_LANGUAGE[language],
    defaultCheckCommand: [...CHECK_COMMAND_BY_LANGUAGE[language]],
    formFactors,
    ...(mobileFramework ? { mobileFramework } : {}),
    containerized: cfg.containerized,
    basicRequirements: [...basicRequirements],
    autoBootstrapEmptyRepo: cfg.autoBootstrapEmptyRepo,
    surfaces,
  };
}

const SNAKE_CASE_LANGS = new Set<StackLanguage>(["rust", "python", "zig", "go"]);
const RUST_KEYWORDS_ROUTE = new Set([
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

function slugForLanguage(title: string, language: StackLanguage): string {
  const words = title
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 2)
    .slice(0, 4);
  const snakeCase = SNAKE_CASE_LANGS.has(language);
  const sep = snakeCase ? "_" : "-";
  let slug = words.join(sep) || (snakeCase ? "release_capability" : "release-capability");
  if (
    snakeCase &&
    (!/^[a-z]/.test(slug) || (language === "rust" && RUST_KEYWORDS_ROUTE.has(slug)))
  ) {
    slug = `cap_${slug}`;
  }
  return slug;
}

export function discoverWorkspaceSurfaces(
  targetRepoPath: string | undefined,
  primaryLanguage: StackLanguage,
  primaryModuleDir: string,
): TargetSurface[] {
  const surfaces: TargetSurface[] = [
    {
      kind: "core",
      path: primaryModuleDir,
      language: primaryLanguage,
      ext: EXT_BY_LANGUAGE[primaryLanguage],
    },
  ];
  if (!targetRepoPath || !existsSync(targetRepoPath)) {
    return surfaces;
  }

  const cratesDir = join(targetRepoPath, "crates");
  if (existsSync(cratesDir)) {
    for (const entry of readdirSync(cratesDir).sort()) {
      if (entry.endsWith("-server") && existsSync(join(cratesDir, entry, "src", "main.rs"))) {
        surfaces.push({
          kind: "server",
          path: `crates/${entry}/src`,
          language: "rust",
          ext: ".rs",
        });
      }
      if (entry.endsWith("-tui") && existsSync(join(cratesDir, entry, "src", "main.rs"))) {
        surfaces.push({
          kind: "tui",
          path: `crates/${entry}/src`,
          language: "rust",
          ext: ".rs",
        });
      }
    }
  }
  if (
    existsSync(join(targetRepoPath, "apps", "mobile", "package.json")) &&
    existsSync(join(targetRepoPath, "apps", "mobile", "src"))
  ) {
    surfaces.push({
      kind: "mobile",
      path: "apps/mobile/src",
      language: "typescript",
      ext: ".ts",
    });
  }
  if (
    existsSync(join(targetRepoPath, "apps", "web", "package.json")) &&
    existsSync(join(targetRepoPath, "apps", "web", "src"))
  ) {
    surfaces.push({
      kind: "web",
      path: "apps/web/src",
      language: "typescript",
      ext: ".ts",
    });
  }
  return surfaces;
}

const MOBILE_SURFACE_RE =
  /\b(?:mobile|ios|android|phone|expo|react native|push notification|companion app|touchscreen)\b/i;
const TUI_SURFACE_RE =
  /\b(?:tui|terminal|dashboard|keyboard shortcut|status bar|pane|console ui)\b/i;
const SERVER_SURFACE_RE =
  /\b(?:endpoint|http|rest api|webhook|route|sse|websocket|status api|healthz|api server|vault|credential|approval)\b/i;

export function routeTargetModuleForSignal(input: {
  title: string;
  capabilities: readonly string[];
  stack: ResolvedTargetStack;
}): { primaryModule: string; companionFiles: string[]; surface: TargetSurface["kind"] } {
  const text = [input.title, ...input.capabilities].join("\n");
  const core = input.stack.surfaces.find((s) => s.kind === "core") ?? {
    kind: "core" as const,
    path: input.stack.moduleDir,
    language: input.stack.language,
    ext: input.stack.ext,
  };
  const mobile = input.stack.surfaces.find((s) => s.kind === "mobile");
  const tui = input.stack.surfaces.find((s) => s.kind === "tui");
  const server = input.stack.surfaces.find((s) => s.kind === "server");

  if (mobile && MOBILE_SURFACE_RE.test(text)) {
    const slug = slugForLanguage(input.title, mobile.language);
    return {
      primaryModule: `${mobile.path}/${slug}${mobile.ext}`,
      companionFiles: ["apps/mobile/src/api.ts", "apps/mobile/test/mobile-e2e.test.ts"],
      surface: "mobile",
    };
  }
  if (tui && TUI_SURFACE_RE.test(text)) {
    const slug = slugForLanguage(input.title, core.language);
    return {
      primaryModule: `${core.path}/${slug}${core.ext}`,
      companionFiles: [`${tui.path}/main.rs`],
      surface: "tui",
    };
  }
  if (server && SERVER_SURFACE_RE.test(text)) {
    const slug = slugForLanguage(input.title, core.language);
    return {
      primaryModule: `${core.path}/${slug}${core.ext}`,
      companionFiles: [
        `${server.path}/main.rs`,
        `${server.path.replace(/\/src$/, "/tests/e2e_server.rs")}`,
      ],
      surface: "server",
    };
  }
  const slug = slugForLanguage(input.title, core.language);
  return {
    primaryModule: `${core.path}/${slug}${core.ext}`,
    companionFiles: [],
    surface: "core",
  };
}
