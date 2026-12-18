import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  type ChangedFileEntry,
  digestValue,
  type FeatureRacerPolicy,
  isProtectedPath,
  sanitizeForDisplay,
} from "@featureracer/core";
import { evaluatePublish } from "@featureracer/policy";
import { createSanitizedEnv, safeGit } from "@featureracer/runner";

export type PublishBranchInput = {
  targetRepoPath: string;
  repository: string;
  baseBranch: string;
  headBranch: string;
  commitMessage: string;
  patchText: string;
  expectedPatchDigest?: string;
  policy: FeatureRacerPolicy;
  githubToken?: string;
  remoteUrl?: string;
};

export type PublishBranchResult = {
  commitSha: string;
  branch: string;
  changedFiles: string[];
};

function parseStatusZ(raw: string): Array<{ path: string; status: ChangedFileEntry["status"] }> {
  const tokens = raw.split("\0").filter((token) => token.length > 0);
  const records: Array<{ path: string; status: ChangedFileEntry["status"] }> = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (!token || token.length < 4) continue;
    const xy = token.slice(0, 2);
    const filePath = token.slice(3);
    if (xy.startsWith("R") || xy.endsWith("R")) {
      records.push({ path: filePath, status: "renamed" });
      i += 1;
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

/**
 * Applies a pre-verified unified diff on a fresh isolated branch and pushes it
 * using ephemeral HTTP authorization headers or an explicit test remote URL.
 */
export function publishBranchFromPatch(input: PublishBranchInput): PublishBranchResult {
  const publishCheck = evaluatePublish(input.policy, {
    mode: "live",
    repository: input.repository,
    draft: true,
  });
  if (!publishCheck.allowed) {
    throw new Error(
      `Branch publish denied (${publishCheck.code}): ${publishCheck.reasons.join("; ")}`,
    );
  }
  if (!input.remoteUrl && !input.githubToken) {
    throw new Error("Missing GitHub token or explicit remoteUrl for live branch push.");
  }
  if (!input.patchText.trim()) {
    throw new Error("Cannot publish an empty patch.");
  }

  const tempRoot = mkdtempSync(join(process.env.TMPDIR || "/tmp", "featureracer-publish-"));
  const repoDir = join(tempRoot, "repo");
  const patchFile = join(tempRoot, "verified.patch");

  try {
    cpSync(input.targetRepoPath, repoDir, { recursive: true });
    if (!existsSync(join(repoDir, ".git"))) {
      throw new Error(`Target repository does not contain .git metadata: ${input.targetRepoPath}`);
    }

    safeGit(repoDir, ["checkout", "-B", input.headBranch]);
    writeFileSync(patchFile, input.patchText, "utf8");
    safeGit(repoDir, ["apply", "--check", patchFile]);
    safeGit(repoDir, ["apply", patchFile]);

    const records = parseStatusZ(safeGit(repoDir, ["status", "--porcelain=v1", "-z", "-uall"]));
    if (records.length === 0) {
      throw new Error("Patch produced zero working-tree changes.");
    }

    const digestInputs: Array<{ path: string; status: string; content: string }> = [];
    const changedFiles: string[] = [];
    const absRepoRoot = resolve(repoDir);

    for (const record of records) {
      if (isProtectedPath(record.path)) {
        throw new Error(`Refusing to commit protected path "${record.path}".`);
      }
      if (
        input.policy.verification.forbiddenPathPrefixes.some((prefix) =>
          record.path.startsWith(prefix),
        )
      ) {
        throw new Error(`Refusing to commit forbidden path prefix "${record.path}".`);
      }
      changedFiles.push(record.path);
      const absFile = resolve(absRepoRoot, record.path);
      const content =
        record.status === "deleted" || !existsSync(absFile) ? "" : readFileSync(absFile, "utf8");
      digestInputs.push({ path: record.path, status: record.status, content });
    }

    if (input.expectedPatchDigest && digestValue(digestInputs) !== input.expectedPatchDigest) {
      throw new Error("Applied patch contents do not match expected receipt patchDigest.");
    }

    safeGit(repoDir, ["add", "-A"]);
    const message =
      sanitizeForDisplay(input.commitMessage).replace(/\s+/g, " ").trim().slice(0, 200) ||
      "feat: implement verified clean-room capability";
    execFileSync(
      "git",
      ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "commit", "-m", message],
      {
        cwd: repoDir,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        env: createSanitizedEnv({
          GIT_AUTHOR_NAME: "Feature Racer",
          GIT_AUTHOR_EMAIL: "featureracer@users.noreply.github.com",
          GIT_COMMITTER_NAME: "Feature Racer",
          GIT_COMMITTER_EMAIL: "featureracer@users.noreply.github.com",
        }),
      },
    );

    const commitSha = safeGit(repoDir, ["rev-parse", "HEAD"]).trim();
    const refspec = `HEAD:refs/heads/${input.headBranch}`;

    if (input.remoteUrl) {
      safeGit(repoDir, ["push", "--force", input.remoteUrl, refspec]);
    } else if (input.githubToken) {
      const basicAuth = Buffer.from(`x-access-token:${input.githubToken}`, "utf8").toString(
        "base64",
      );
      const remote = `https://github.com/${input.repository}.git`;
      execFileSync(
        "git",
        [
          "-c",
          "core.hooksPath=/dev/null",
          "-c",
          "core.fsmonitor=false",
          "-c",
          `http.https://github.com/.extraheader=AUTHORIZATION: basic ${basicAuth}`,
          "push",
          "--force",
          remote,
          refspec,
        ],
        {
          cwd: repoDir,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          env: createSanitizedEnv(),
        },
      );
    }

    return {
      commitSha,
      branch: input.headBranch,
      changedFiles,
    };
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}
