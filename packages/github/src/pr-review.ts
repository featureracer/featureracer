import { execFile, execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import {
  type CheckExecution,
  extractAddedLinesFromUnifiedDiff,
  type FeatureRacerPolicy,
  isProtectedPath,
  type PrAutomationPolicy,
  sanitizeForDisplay,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
} from "@featureracer/core";
import { evaluatePrAutomation } from "@featureracer/policy";
import { createSanitizedEnv } from "@featureracer/runner";
import type { GitHubTransport, PullRequestSummary } from "./client.ts";
import { GitHubOperationError } from "./transient.ts";
import { buildGitAuthEnv } from "./upstream-state.ts";

const execFileAsync = promisify(execFile);

const BARREL_EXPORT_LINE_RE = /^export\s+\{[^}]+\}\s+from\s+["'][^"']+["'];?\s*$/;
const RUST_BARREL_LINE_RE = /^pub\s+(?:mod\s+[a-z_][a-z0-9_]*|use\s+[A-Za-z0-9_:{},\s*]+);\s*$/;

export type PrReviewOutcome = {
  prNumber: number;
  headRef: string;
  originalSha: string;
  verifiedSha: string;
  rebased: boolean;
  autoFixed: boolean;
  fixActions: string[];
  checks: CheckExecution[];
  violations: string[];
  passed: boolean;
  reviewEvent?: "APPROVE" | "COMMENT" | "REQUEST_CHANGES";
  approved: boolean;
  selfApprovalRestricted: boolean;
  merged: boolean;
};

const DEFAULT_PR_AUTOMATION: PrAutomationPolicy = {
  autoReview: false,
  autoFix: false,
  autoApprove: false,
  autoMerge: false,
  mergeMethod: "squash",
  maxFixAttempts: 2,
};

function resolvePrAutomationConfig(policy: FeatureRacerPolicy): PrAutomationPolicy {
  const raw = policy.github.prAutomation;
  return {
    autoReview: raw?.autoReview ?? DEFAULT_PR_AUTOMATION.autoReview,
    autoFix: raw?.autoFix ?? DEFAULT_PR_AUTOMATION.autoFix,
    autoApprove: raw?.autoApprove ?? DEFAULT_PR_AUTOMATION.autoApprove,
    autoMerge: raw?.autoMerge ?? DEFAULT_PR_AUTOMATION.autoMerge,
    mergeMethod: raw?.mergeMethod ?? DEFAULT_PR_AUTOMATION.mergeMethod,
    maxFixAttempts: raw?.maxFixAttempts ?? DEFAULT_PR_AUTOMATION.maxFixAttempts,
  };
}

function gitRun(
  cwd: string,
  args: string[],
  options?: { remoteUrl?: string; githubToken?: string; extraEnv?: Record<string, string> },
): string {
  const authEnv = options?.remoteUrl ? buildGitAuthEnv(options.remoteUrl, options.githubToken) : {};
  return execFileSync(
    "git",
    ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", ...args],
    {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 8 * 1024 * 1024,
      env: createSanitizedEnv({ ...authEnv, ...options?.extraEnv }),
    },
  );
}

function isBarrelFilePath(filePath: string): boolean {
  return (
    filePath === "src/index.js" ||
    filePath === "src/index.ts" ||
    filePath === "src/lib.rs" ||
    /^crates\/[^/]+\/src\/lib\.rs$/.test(filePath)
  );
}

/**
 * Resolves simple merge/rebase conflicts in JS/TS barrel index files (`src/index.js` / `src/index.ts`)
 * or Rust library root files (`src/lib.rs` / `crates/<crate>/src/lib.rs`) strictly when every
 * non-empty non-marker line is a valid export/module declaration of the same language.
 * Returns null if any line does not match or languages mix, failing closed on arbitrary conflicts.
 */
export function resolveBarrelExportConflict(conflictedText: string): string | null {
  const lines = conflictedText.split(/\r?\n/);
  const hasMarkers = lines.some(
    (line) =>
      line.startsWith("<<<<<<<") ||
      line.startsWith("=======") ||
      line.startsWith(">>>>>>>") ||
      line.startsWith("|||||||"),
  );
  if (!hasMarkers) {
    return null;
  }

  const collected: string[] = [];
  const seen = new Set<string>();
  let inDiff3Base = false;
  let detectedKind: "js" | "rust" | null = null;

  for (const rawLine of lines) {
    if (rawLine.startsWith("<<<<<<<") || rawLine.startsWith(">>>>>>>")) {
      inDiff3Base = false;
      continue;
    }
    if (rawLine.startsWith("|||||||")) {
      inDiff3Base = true;
      continue;
    }
    if (rawLine.startsWith("=======")) {
      inDiff3Base = false;
      continue;
    }
    if (inDiff3Base) {
      continue;
    }

    const trimmed = rawLine.trim();
    if (!trimmed) {
      continue;
    }

    let kind: "js" | "rust";
    if (BARREL_EXPORT_LINE_RE.test(trimmed)) {
      kind = "js";
    } else if (RUST_BARREL_LINE_RE.test(trimmed)) {
      kind = "rust";
    } else {
      return null;
    }

    if (detectedKind && detectedKind !== kind) {
      return null;
    }
    detectedKind = kind;

    const normalized = trimmed.endsWith(";") ? trimmed : `${trimmed};`;
    if (!seen.has(normalized)) {
      seen.add(normalized);
      collected.push(normalized);
    }
  }

  return collected.length > 0 ? `${collected.join("\n")}\n` : null;
}

/**
 * Adds missing JS `export { fn } from "./mod.js";` or Rust `pub mod <name>;` declarations
 * when newly added runtime modules are omitted from their sibling barrel file.
 */
export function autoRepairMissingBarrelExports(
  repoDir: string,
  changedPaths: readonly string[],
): boolean {
  let updated = false;

  const indexPath = join(repoDir, "src", "index.js");
  if (existsSync(indexPath)) {
    const testDir = join(repoDir, "test");
    let testImportsText = "";
    if (existsSync(testDir)) {
      for (const file of readdirSync(testDir)) {
        if (file.endsWith(".js") || file.endsWith(".mjs") || file.endsWith(".ts")) {
          testImportsText += `\n${readFileSync(join(testDir, file), "utf8")}`;
        }
      }
    }

    let currentIndex = readFileSync(indexPath, "utf8");
    for (const relPath of changedPaths) {
      if (!relPath.startsWith("src/") || relPath === "src/index.js" || !relPath.endsWith(".js")) {
        continue;
      }
      const absModule = join(repoDir, relPath);
      if (!existsSync(absModule)) continue;
      const moduleText = readFileSync(absModule, "utf8");
      const moduleRelImport = `./${relPath.slice("src/".length)}`;

      const fnMatches = moduleText.matchAll(
        /export\s+(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g,
      );
      for (const match of fnMatches) {
        const symbolName = match[1];
        if (!symbolName || currentIndex.includes(symbolName)) continue;
        const importNeeded =
          testImportsText.includes(symbolName) && testImportsText.includes("src/index.js");
        if (!importNeeded) continue;
        const exportLine = `export { ${symbolName} } from "${moduleRelImport}";`;
        currentIndex = `${currentIndex.trimEnd()}\n${exportLine}\n`;
        updated = true;
      }
    }
    if (updated) {
      writeFileSync(indexPath, currentIndex, "utf8");
    }
  }

  for (const relPath of changedPaths) {
    const rustModMatch = /^(?:crates\/([^/]+)\/)?src\/([a-z_][a-z0-9_]*)\.rs$/.exec(relPath);
    if (!rustModMatch || rustModMatch[2] === "lib" || rustModMatch[2] === "main") continue;
    const modName = rustModMatch[2];
    const libRel = rustModMatch[1] ? `crates/${rustModMatch[1]}/src/lib.rs` : "src/lib.rs";
    const libAbs = join(repoDir, libRel);
    if (!existsSync(libAbs)) continue;
    const libText = readFileSync(libAbs, "utf8");
    const modDecl = `pub mod ${modName};`;
    if (!libText.includes(modDecl)) {
      writeFileSync(libAbs, `${libText.trimEnd()}\n${modDecl}\n`, "utf8");
      updated = true;
    }
  }

  return updated;
}

async function runCheckCommand(
  workspacePath: string,
  command: string[],
  timeoutMs: number,
): Promise<CheckExecution> {
  const [binary, ...args] = command;
  if (!binary) {
    return {
      command,
      exitCode: 1,
      passed: false,
      durationMs: 0,
      outputSnippet: "Empty check command.",
    };
  }
  const start = Date.now();
  try {
    const extraEnv =
      binary === "cargo" || existsSync(join(workspacePath, "Cargo.toml"))
        ? { CARGO_TARGET_DIR: join(tmpdir(), "featureracer-cargo-target") }
        : undefined;
    const { stdout, stderr } = await execFileAsync(binary, args, {
      cwd: workspacePath,
      env: createSanitizedEnv(extraEnv),
      timeout: timeoutMs,
      maxBuffer: 512 * 1024,
      encoding: "utf8",
    });
    const combined = sanitizeForDisplay(`${stdout}\n${stderr}`.trim());
    return {
      command,
      exitCode: 0,
      passed: true,
      durationMs: Math.max(1, Date.now() - start),
      outputSnippet: combined.slice(0, 3900),
    };
  } catch (err) {
    const e = err as { code?: number | string; stdout?: string; stderr?: string; message?: string };
    const combined = sanitizeForDisplay(
      `${e.stdout ?? ""}\n${e.stderr ?? ""}\n${e.message ?? ""}`.trim(),
    );
    return {
      command,
      exitCode: typeof e.code === "number" ? e.code : 1,
      passed: false,
      durationMs: Math.max(1, Date.now() - start),
      outputSnippet: combined.slice(0, 3900),
    };
  }
}

function parseDiffNameStatus(output: string): Array<{ status: string; path: string }> {
  const entries: Array<{ status: string; path: string }> = [];
  for (const line of output.split("\n")) {
    if (!line.trim()) continue;
    const parts = line.split("\t");
    const status = (parts[0] ?? "").trim();
    const filePath = (parts[parts.length - 1] ?? "").trim();
    if (filePath) {
      entries.push({ status, path: filePath });
    }
  }
  return entries;
}

function auditPullRequestDiff(input: {
  repoDir: string;
  baseRefName: string;
  pr: PullRequestSummary;
  policy: FeatureRacerPolicy;
}): { violations: string[]; changedPaths: string[] } {
  const { repoDir, baseRefName, pr, policy } = input;
  const violations: string[] = [];

  for (const taint of scanCleanRoomTaint({ title: pr.title, body: pr.body })) {
    violations.push(`PR metadata clean-room taint (${taint.rule}) at ${taint.path}`);
  }
  for (const secret of scanSecrets({ title: pr.title, body: pr.body })) {
    violations.push(`PR metadata secret finding (${secret.rule}) at ${secret.path}`);
  }
  for (const mention of scanDownstreamMentions(
    { title: pr.title, body: pr.body },
    policy.intake.trackedSources,
  )) {
    violations.push(`PR metadata disallowed competitor/copy mention (${mention.rule})`);
  }

  let diffBase = baseRefName;
  try {
    const resolvedMergeBase = gitRun(repoDir, ["merge-base", baseRefName, "HEAD"]).trim();
    if (resolvedMergeBase) diffBase = resolvedMergeBase;
  } catch {
    // Fallback to baseRefName directly if merge-base cannot be computed.
  }

  const nameStatus = parseDiffNameStatus(
    gitRun(repoDir, ["diff", "--name-status", `${diffBase}..HEAD`]),
  );
  const changedPaths = nameStatus.map((item) => item.path);

  if (changedPaths.length === 0) {
    violations.push("Pull request has zero diff changes against base branch.");
    return { violations, changedPaths };
  }
  if (changedPaths.length > policy.verification.maxChangedFiles) {
    violations.push(
      `Changed file count (${changedPaths.length}) exceeds maxChangedFiles (${policy.verification.maxChangedFiles}).`,
    );
  }

  const rawDiff = gitRun(repoDir, ["diff", "--no-ext-diff", "--no-textconv", `${diffBase}..HEAD`]);
  const diffBytes = Buffer.byteLength(rawDiff, "utf8");
  if (diffBytes > policy.verification.maxDiffBytes) {
    violations.push(
      `Diff size (${diffBytes}) exceeds maxDiffBytes (${policy.verification.maxDiffBytes}).`,
    );
  }

  const absRoot = resolve(repoDir);
  for (const entry of nameStatus) {
    if (isProtectedPath(entry.path)) {
      violations.push(`Protected path touched: "${entry.path}".`);
      continue;
    }
    if (policy.verification.forbiddenPathPrefixes.some((prefix) => entry.path.startsWith(prefix))) {
      violations.push(`Forbidden path prefix touched: "${entry.path}".`);
      continue;
    }
    if (entry.status.startsWith("D")) continue;

    const absFile = resolve(absRoot, entry.path);
    if (!absFile.startsWith(`${absRoot}/`) || !existsSync(absFile)) continue;
    const content = entry.status.startsWith("A")
      ? readFileSync(absFile, "utf8")
      : extractAddedLinesFromUnifiedDiff(
          gitRun(repoDir, [
            "diff",
            "-U0",
            "--no-ext-diff",
            "--no-textconv",
            `${diffBase}..HEAD`,
            "--",
            entry.path,
          ]),
        );
    for (const secret of scanSecrets(content)) {
      violations.push(`Secret (${secret.rule}) detected in "${entry.path}": ${secret.preview}`);
    }
    for (const mention of scanDownstreamMentions(content, policy.intake.trackedSources)) {
      violations.push(
        `Disallowed competitor/copy mention (${mention.rule}) in "${entry.path}": ${mention.preview}`,
      );
    }
  }

  return { violations, changedPaths };
}

function renderAutomatedReviewBody(input: {
  outcome: PrReviewOutcome;
  policy: FeatureRacerPolicy;
}): string {
  const { outcome, policy } = input;
  const statusHeading = outcome.passed
    ? "Automated Review: Checks Passed"
    : "Automated Review: Action Required";
  const checkRows = outcome.checks.map(
    (c) =>
      `| \`${c.command.join(" ")}\` | ${c.passed ? "PASS" : "FAIL"} | ${c.exitCode} | ${c.durationMs}ms |`,
  );

  const lines = [
    `### ${statusHeading}`,
    "",
    `- **Branch:** \`${outcome.headRef}\``,
    `- **Verified Commit:** \`${outcome.verifiedSha.slice(0, 12)}\``,
    `- **Rebased onto base:** ${outcome.rebased ? "yes" : "no"}`,
    `- **Auto-fix applied:** ${outcome.autoFixed ? "yes" : "no"}`,
    "",
  ];

  if (outcome.fixActions.length > 0) {
    lines.push("#### Automated Fixes", ...outcome.fixActions.map((a) => `- ${a}`), "");
  }

  if (checkRows.length > 0) {
    lines.push(
      "#### Verification Checks",
      "| Command | Status | Exit | Duration |",
      "| --- | --- | --- | --- |",
      ...checkRows,
      "",
    );
  }

  if (outcome.violations.length > 0) {
    lines.push("#### Blocking Findings", ...outcome.violations.map((v) => `- ${v}`), "");
  }

  const sanitized = sanitizeForDisplay(lines.join("\n")).slice(0, policy.github.maxCommentBytes);
  const leaks = scanDownstreamMentions(sanitized, policy.intake.trackedSources);
  if (leaks.length > 0) {
    throw new Error(
      `Refused PR review comment due to disallowed competitor/copy mention: ${leaks.map((l) => l.rule).join(", ")}`,
    );
  }
  return sanitized;
}

export async function reviewAndFixPullRequest(input: {
  repository: string;
  pr: PullRequestSummary;
  policy: FeatureRacerPolicy;
  transport: GitHubTransport;
  targetRepoPath: string;
  githubToken?: string;
  remoteUrl?: string;
}): Promise<PrReviewOutcome> {
  const { repository, pr, policy, transport } = input;
  const transportMode = transport.mode;
  const prAuto = resolvePrAutomationConfig(policy);

  const reviewGate = evaluatePrAutomation(policy, {
    mode: transportMode,
    repository,
    action: "review",
  });
  if (!reviewGate.allowed) {
    throw new Error(`PR review denied (${reviewGate.code}): ${reviewGate.reasons.join("; ")}`);
  }

  const tempRoot = mkdtempSync(join(process.env.TMPDIR || "/tmp", "featureracer-review-"));
  const repoDir = join(tempRoot, "repo");
  const effectiveRemote = input.remoteUrl ?? `https://github.com/${repository}.git`;
  const hasRemoteFetch = Boolean(
    input.remoteUrl || (transportMode === "live" && input.githubToken),
  );
  const fixActions: string[] = [];
  let rebased = false;
  let autoFixed = false;

  try {
    cpSync(input.targetRepoPath, repoDir, { recursive: true });
    if (!existsSync(join(repoDir, ".git"))) {
      throw new Error(`Target repository missing .git directory: ${input.targetRepoPath}`);
    }

    let baseRefRef = `refs/heads/${pr.baseRef}`;
    if (hasRemoteFetch) {
      gitRun(
        repoDir,
        [
          "fetch",
          effectiveRemote,
          `+refs/heads/${pr.baseRef}:refs/remotes/origin/${pr.baseRef}`,
          `+refs/heads/${pr.headRef}:refs/remotes/origin/${pr.headRef}`,
        ],
        { remoteUrl: effectiveRemote, githubToken: input.githubToken },
      );
      baseRefRef = `refs/remotes/origin/${pr.baseRef}`;
      gitRun(repoDir, ["checkout", "-B", pr.headRef, `refs/remotes/origin/${pr.headRef}`]);
    } else {
      const targetHead = existsSync(join(repoDir, ".git/refs/heads", pr.headRef))
        ? pr.headRef
        : `refs/remotes/origin/${pr.headRef}`;
      if (existsSync(join(repoDir, ".git/refs/remotes/origin", pr.baseRef))) {
        baseRefRef = `refs/remotes/origin/${pr.baseRef}`;
      }
      gitRun(repoDir, ["checkout", "-B", pr.headRef, targetHead]);
    }

    const originalSha = gitRun(repoDir, ["rev-parse", "HEAD"]).trim();
    const violations: string[] = [];

    // Rebase if PR head is behind baseRef
    let isBehind = false;
    try {
      gitRun(repoDir, ["merge-base", "--is-ancestor", baseRefRef, "HEAD"]);
    } catch {
      isBehind = true;
    }

    if (isBehind) {
      if (!prAuto.autoFix) {
        violations.push(
          `Branch "${pr.headRef}" is behind "${pr.baseRef}" and autoFix is disabled.`,
        );
      } else {
        const fixGate = evaluatePrAutomation(policy, {
          mode: transportMode,
          repository,
          action: "fix",
        });
        if (!fixGate.allowed) {
          violations.push(...fixGate.reasons);
        } else {
          try {
            gitRun(repoDir, ["rebase", baseRefRef], {
              extraEnv: {
                GIT_AUTHOR_NAME: "Feature Racer",
                GIT_AUTHOR_EMAIL: "featureracer@users.noreply.github.com",
                GIT_COMMITTER_NAME: "Feature Racer",
                GIT_COMMITTER_EMAIL: "featureracer@users.noreply.github.com",
              },
            });
            rebased = true;
            fixActions.push(`Rebased branch onto latest ${pr.baseRef}`);
          } catch {
            const unmergedRaw = gitRun(repoDir, ["diff", "--name-only", "--diff-filter=U"]).trim();
            const unmergedFiles = unmergedRaw ? unmergedRaw.split("\n").map((s) => s.trim()) : [];
            const allBarrel =
              unmergedFiles.length > 0 && unmergedFiles.every((f) => isBarrelFilePath(f));

            if (!allBarrel) {
              try {
                gitRun(repoDir, ["rebase", "--abort"]);
              } catch {
                // Ignore abort failures.
              }
              violations.push(
                `Rebase onto "${pr.baseRef}" had non-barrel conflicts in: ${unmergedFiles.join(", ") || "unknown files"}.`,
              );
            } else {
              let resolvedAll = true;
              for (const conflictFile of unmergedFiles) {
                const absConflict = join(repoDir, conflictFile);
                const resolved = resolveBarrelExportConflict(readFileSync(absConflict, "utf8"));
                if (!resolved) {
                  resolvedAll = false;
                  break;
                }
                writeFileSync(absConflict, resolved, "utf8");
                gitRun(repoDir, ["add", conflictFile]);
              }
              if (!resolvedAll) {
                try {
                  gitRun(repoDir, ["rebase", "--abort"]);
                } catch {
                  // Ignore abort failures.
                }
                violations.push(
                  `Could not safely auto-resolve barrel export conflict in ${unmergedFiles.join(", ")}.`,
                );
              } else {
                gitRun(repoDir, ["rebase", "--continue"], {
                  extraEnv: {
                    GIT_EDITOR: "true",
                    GIT_AUTHOR_NAME: "Feature Racer",
                    GIT_AUTHOR_EMAIL: "featureracer@users.noreply.github.com",
                    GIT_COMMITTER_NAME: "Feature Racer",
                    GIT_COMMITTER_EMAIL: "featureracer@users.noreply.github.com",
                  },
                });
                rebased = true;
                autoFixed = true;
                fixActions.push(
                  `Rebased onto ${pr.baseRef} and resolved barrel export conflict in ${unmergedFiles.join(", ")}`,
                );
              }
            }
          }
        }
      }
    }

    let audit = auditPullRequestDiff({
      repoDir,
      baseRefName: baseRefRef,
      pr,
      policy,
    });
    violations.push(...audit.violations);

    let checks: CheckExecution[] = [];
    if (violations.length === 0) {
      const runAllChecks = async (): Promise<CheckExecution[]> => {
        const list: CheckExecution[] = [];
        const allChecks = [
          ...policy.verification.requiredChecks,
          ...(policy.verification.e2eChecks ?? []),
        ];
        for (const cmd of allChecks) {
          list.push(await runCheckCommand(repoDir, cmd, policy.verification.checkTimeoutMs));
        }
        return list;
      };

      checks = await runAllChecks();

      if (checks.some((c) => !c.passed) && prAuto.autoFix && prAuto.maxFixAttempts > 0) {
        for (let attempt = 1; attempt <= prAuto.maxFixAttempts; attempt += 1) {
          const repaired = autoRepairMissingBarrelExports(repoDir, audit.changedPaths);
          if (!repaired) break;

          gitRun(repoDir, ["add", "-A"]);
          gitRun(repoDir, ["commit", "-m", "fix: export runtime module from barrel index"], {
            extraEnv: {
              GIT_AUTHOR_NAME: "Feature Racer",
              GIT_AUTHOR_EMAIL: "featureracer@users.noreply.github.com",
              GIT_COMMITTER_NAME: "Feature Racer",
              GIT_COMMITTER_EMAIL: "featureracer@users.noreply.github.com",
            },
          });
          autoFixed = true;
          fixActions.push("Repaired missing barrel export declaration");

          audit = auditPullRequestDiff({ repoDir, baseRefName: baseRefRef, pr, policy });
          if (audit.violations.length > 0) {
            violations.push(...audit.violations);
            break;
          }
          checks = await runAllChecks();
          if (checks.every((c) => c.passed)) break;
        }
      }

      for (const check of checks) {
        if (!check.passed) {
          violations.push(
            `Required check "${check.command.join(" ")}" failed (exit ${check.exitCode}).`,
          );
        }
      }
    }

    const verifiedSha = gitRun(repoDir, ["rev-parse", "HEAD"]).trim();
    const allPassed = violations.length === 0 && checks.every((c) => c.passed);

    // Push updated head if rebased or fixed and verification passed (or rebase didn't corrupt).
    if (verifiedSha !== originalSha && hasRemoteFetch && violations.length === 0) {
      gitRun(
        repoDir,
        [
          "push",
          `--force-with-lease=refs/heads/${pr.headRef}:${originalSha}`,
          effectiveRemote,
          `HEAD:refs/heads/${pr.headRef}`,
        ],
        { remoteUrl: effectiveRemote, githubToken: input.githubToken },
      );
    }

    const outcome: PrReviewOutcome = {
      prNumber: pr.number,
      headRef: pr.headRef,
      originalSha,
      verifiedSha,
      rebased,
      autoFixed,
      fixActions,
      checks,
      violations,
      passed: allPassed,
      approved: false,
      selfApprovalRestricted: false,
      merged: false,
    };

    const shouldPostReview = prAuto.autoReview || (allPassed && prAuto.autoApprove) || !allPassed;
    if (shouldPostReview) {
      const reviewBody = renderAutomatedReviewBody({ outcome, policy });
      const desiredEvent = allPassed
        ? prAuto.autoApprove
          ? "APPROVE"
          : "COMMENT"
        : "REQUEST_CHANGES";
      const reviewRes = await transport.submitPullRequestReview({
        repository,
        prNumber: pr.number,
        event: desiredEvent,
        body: reviewBody,
        commitId: verifiedSha,
      });
      outcome.reviewEvent = reviewRes.event;
      outcome.approved = reviewRes.approved;
      outcome.selfApprovalRestricted = reviewRes.selfApprovalRestricted;
    }

    if (allPassed && prAuto.autoMerge) {
      if (pr.isDraft) {
        await transport.markPullRequestReady({
          repository,
          prNumber: pr.number,
          nodeId: pr.nodeId,
        });
      }
      const mergeWithBackoff = async () => {
        const attempts = verifiedSha !== originalSha ? 3 : 1;
        for (let i = 1; i <= attempts; i += 1) {
          try {
            return await transport.mergePullRequest({
              repository,
              prNumber: pr.number,
              sha: verifiedSha,
              headRef: pr.headRef,
              mergeMethod: prAuto.mergeMethod,
              deleteBranch: true,
            });
          } catch (err) {
            const msg = (err as Error).message ?? "";
            const isTransientStatusCode =
              err instanceof GitHubOperationError &&
              (err.status === 405 || err.status === 409 || err.status === 422);
            const isTransient =
              verifiedSha !== originalSha &&
              (isTransientStatusCode || /\b(?:405|409|422)\b|not mergeable|modified/i.test(msg));
            if (!isTransient || i === attempts) {
              throw err;
            }
            await new Promise((resolveDelay) => setTimeout(resolveDelay, 1500));
          }
        }
        throw new Error("Exhausted merge attempts.");
      };
      const mergeRes = await mergeWithBackoff();
      outcome.merged = mergeRes.merged;
    }

    return outcome;
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

export async function reviewOpenPullRequests(input: {
  repository: string;
  policy: FeatureRacerPolicy;
  transport: GitHubTransport;
  targetRepoPath: string;
  prNumber?: number;
  branchPrefix?: string;
  githubToken?: string;
  remoteUrl?: string;
}): Promise<PrReviewOutcome[]> {
  const candidates =
    input.prNumber !== undefined
      ? [await input.transport.getPullRequest(input.repository, input.prNumber)]
      : (await input.transport.listOpenPullRequests(input.repository))
          .filter((pr) => {
            const prefix = input.branchPrefix ?? "featureracer/";
            return prefix ? pr.headRef.startsWith(prefix) : true;
          })
          .sort((a, b) => a.number - b.number);

  const outcomes: PrReviewOutcome[] = [];
  for (const pr of candidates) {
    outcomes.push(
      await reviewAndFixPullRequest({
        repository: input.repository,
        pr,
        policy: input.policy,
        transport: input.transport,
        targetRepoPath: input.targetRepoPath,
        githubToken: input.githubToken,
        remoteUrl: input.remoteUrl,
      }),
    );
  }
  return outcomes;
}
