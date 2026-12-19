import { execFile } from "node:child_process";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import {
  assertValidSchema,
  type ChangedFileEntry,
  type CheckExecution,
  digestValue,
  extractAddedLinesFromUnifiedDiff,
  type FeatureRacerPolicy,
  isProtectedPath,
  type SignedHandoff,
  sanitizeForDisplay,
  type VerificationReceipt,
} from "@featureracer/core";
import { computePolicyDigest, evaluatePatch, type PatchFileReport } from "@featureracer/policy";
import { createSanitizedEnv, safeGit } from "./sandbox.ts";

const execFileAsync = promisify(execFile);

type GitChangedRecord = {
  path: string;
  status: ChangedFileEntry["status"];
};

function formatAddedFileUnifiedDiff(filePath: string, content: string): string {
  if (content.length === 0) {
    return [
      `diff --git a/${filePath} b/${filePath}`,
      "new file mode 100644",
      "index 0000000..e69de29",
    ].join("\n");
  }
  const hasTrailingNewline = content.endsWith("\n");
  const lines = (hasTrailingNewline ? content.slice(0, -1) : content).split("\n");
  const out = [
    `diff --git a/${filePath} b/${filePath}`,
    "new file mode 100644",
    "--- /dev/null",
    `+++ b/${filePath}`,
    `@@ -0,0 +1,${lines.length} @@`,
    ...lines.map((line) => `+${line}`),
  ];
  if (!hasTrailingNewline) {
    out.push("\\ No newline at end of file");
  }
  return out.join("\n");
}

function parseGitStatusZ(raw: string): GitChangedRecord[] {
  const tokens = raw.split("\0").filter((token) => token.length > 0);
  const records: GitChangedRecord[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (!token || token.length < 4) continue;
    const xy = token.slice(0, 2);
    const filePath = token.slice(3);
    if (xy.startsWith("R") || xy.endsWith("R")) {
      records.push({ path: filePath, status: "renamed" });
      i += 1; // Skip old path token emitted after rename.
    } else if (xy === "??" || xy.includes("A")) {
      records.push({ path: filePath, status: "added" });
    } else if (xy.includes("D")) {
      records.push({ path: filePath, status: "deleted" });
    } else {
      records.push({ path: filePath, status: "modified" });
    }
  }
  return records.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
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

export async function verifyWorkspace(input: {
  runId: string;
  handoff: SignedHandoff;
  workspacePath: string;
  policy: FeatureRacerPolicy;
}): Promise<{ receipt: VerificationReceipt; patchText: string }> {
  const { runId, handoff, workspacePath, policy } = input;
  const absRoot = resolve(workspacePath);
  const statusOutput = safeGit(workspacePath, ["status", "--porcelain=v1", "-z", "-uall"]);
  const records = parseGitStatusZ(statusOutput);
  const trackedDiff = safeGit(workspacePath, ["diff", "--no-ext-diff", "--no-textconv", "HEAD"]);

  const changedFiles: ChangedFileEntry[] = [];
  const patchReports: PatchFileReport[] = [];
  const digestInputs: Array<{ path: string; status: string; content: string }> = [];
  const extraPatchChunks: string[] = [];
  const violations: string[] = [];
  let totalDiffBytes = Buffer.byteLength(trackedDiff, "utf8");

  for (const record of records) {
    if (isProtectedPath(record.path)) {
      violations.push(`Protected path touched: ${record.path}`);
      changedFiles.push({ path: record.path, status: record.status, bytes: 0 });
      patchReports.push({ path: record.path, status: record.status, bytes: 0, addedContent: "" });
      continue;
    }

    const absFile = resolve(absRoot, record.path);
    if (!absFile.startsWith(`${absRoot}/`)) {
      violations.push(`Path escapes workspace: ${record.path}`);
      continue;
    }

    if (record.status === "deleted" || !existsSync(absFile)) {
      changedFiles.push({ path: record.path, status: record.status, bytes: 0 });
      patchReports.push({ path: record.path, status: record.status, bytes: 0, addedContent: "" });
      digestInputs.push({ path: record.path, status: record.status, content: "" });
      continue;
    }

    const stats = lstatSync(absFile);
    if (stats.isSymbolicLink()) {
      violations.push(`Symlink file prohibited in candidate patch: ${record.path}`);
      changedFiles.push({ path: record.path, status: record.status, bytes: 0 });
      patchReports.push({ path: record.path, status: record.status, bytes: 0, addedContent: "" });
      continue;
    }

    const fileText = readFileSync(absFile, "utf8");
    const fileBytes = Buffer.byteLength(fileText, "utf8");
    if (record.status === "added") {
      totalDiffBytes += fileBytes;
      extraPatchChunks.push(formatAddedFileUnifiedDiff(record.path, fileText));
    }

    const addedContent =
      record.status === "added"
        ? fileText
        : extractAddedLinesFromUnifiedDiff(
            safeGit(workspacePath, [
              "diff",
              "-U0",
              "--no-ext-diff",
              "--no-textconv",
              "HEAD",
              "--",
              record.path,
            ]),
          );
    changedFiles.push({ path: record.path, status: record.status, bytes: fileBytes });
    patchReports.push({
      path: record.path,
      status: record.status,
      bytes: fileBytes,
      addedContent,
    });
    digestInputs.push({ path: record.path, status: record.status, content: fileText });
  }

  const patchDecision = evaluatePatch(policy, {
    files: patchReports,
    diffBytes: totalDiffBytes,
  });
  if (!patchDecision.allowed) {
    violations.push(...patchDecision.reasons);
  }

  const checks: CheckExecution[] = [];
  if (violations.length === 0) {
    if (policy.verification.forbidPlaceholders) {
      for (const report of patchReports) {
        if (report.status === "deleted" || !report.addedContent) continue;
        const codeLines = report.addedContent
          .split(/\r?\n/)
          .filter((line) => !/^\s*\/\//.test(line))
          .join("\n");
        if (
          /\b(?:todo|unimplemented)!\s*\(/.test(codeLines) ||
          /throw\s+new\s+Error\(\s*["']not implemented["']\s*\)/i.test(codeLines)
        ) {
          violations.push(`Placeholder stub detected in ${report.path}`);
        }
      }
    }

    if (policy.verification.requireTestsInPatch) {
      const hasTests = patchReports.some((report) => {
        if (report.status === "deleted") return false;
        const isTestPath =
          /(?:^|\/)(?:tests?|__tests__)\//.test(report.path) ||
          /\.test\.[^/]+$/.test(report.path) ||
          /_test\.go$/.test(report.path);
        if (isTestPath) return true;
        return /#\[(?:tokio::)?test\]|\btest\s*\(|\bfunc\s+Test[A-Z]/.test(report.addedContent);
      });
      if (!hasTests) {
        violations.push("Patch must include automated unit or E2E test coverage.");
      }
    }
  }

  if (violations.length === 0) {
    const allChecks = [
      ...policy.verification.requiredChecks,
      ...(policy.verification.e2eChecks ?? []),
    ];
    for (const command of allChecks) {
      const checkResult = await runCheckCommand(
        workspacePath,
        command,
        policy.verification.checkTimeoutMs,
      );
      checks.push(checkResult);
      if (!checkResult.passed) {
        violations.push(
          `Check failed (${command.join(" ")}) with exit code ${checkResult.exitCode}.`,
        );
      }
    }
  }

  const patchDigest = digestValue(digestInputs);
  const receipt: VerificationReceipt = {
    schemaVersion: "1.0.0",
    runId,
    handoffId: handoff.handoffId,
    policyDigest: computePolicyDigest(policy),
    specDigest: handoff.specDigest,
    patchDigest,
    passed: violations.length === 0 && checks.every((c) => c.passed),
    changedFiles,
    diffBytes: totalDiffBytes,
    checks,
    violations,
    verifiedAt: new Date().toISOString(),
  };

  assertValidSchema("verification-receipt", receipt);
  const rawCombined = [trackedDiff.replace(/\n+$/, ""), ...extraPatchChunks]
    .filter(Boolean)
    .join("\n");
  const combinedPatch = rawCombined ? `${rawCombined}\n` : "";
  return { receipt, patchText: combinedPatch };
}
