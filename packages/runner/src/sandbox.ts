import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const SAFE_SANDBOX_ENV_KEYS = [
  "PATH",
  "HOME",
  "TMPDIR",
  "LANG",
  "LC_ALL",
  "NODE_ENV",
  "CARGO_HOME",
  "RUSTUP_HOME",
  "RUST_BACKTRACE",
] as const;

export function createSanitizedEnv(extra?: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of SAFE_SANDBOX_ENV_KEYS) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      env[k] = v;
    }
  }
  return env;
}

export function safeGit(cwd: string, args: string[]): string {
  return execFileSync(
    "git",
    ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", ...args],
    {
      cwd,
      env: createSanitizedEnv(),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 4 * 1024 * 1024,
    },
  );
}

export class IsolatedSandbox {
  readonly rootDir: string;
  readonly workspacePath: string;
  readonly branchName: string;
  readonly baseCommit: string;

  private constructor(
    rootDir: string,
    workspacePath: string,
    branchName: string,
    baseCommit: string,
  ) {
    this.rootDir = rootDir;
    this.workspacePath = workspacePath;
    this.branchName = branchName;
    this.baseCommit = baseCommit;
  }

  static create(targetRepoPath: string, runId: string): IsolatedSandbox {
    if (!existsSync(targetRepoPath)) {
      throw new Error(`Target repository path does not exist: ${targetRepoPath}`);
    }
    const rootDir = mkdtempSync(join(tmpdir(), "featureracer-sandbox-"));
    const workspacePath = join(rootDir, "repo");
    const branchName = `featureracer/${runId}`;

    try {
      if (
        existsSync(join(targetRepoPath, ".git")) &&
        !existsSync(join(targetRepoPath, ".git", "shallow"))
      ) {
        safeGit(rootDir, ["clone", "--local", "--no-hardlinks", targetRepoPath, workspacePath]);
        safeGit(workspacePath, ["config", "user.name", "Feature Racer Sandbox"]);
        safeGit(workspacePath, ["config", "user.email", "sandbox@featureracer.local"]);
      } else {
        cpSync(targetRepoPath, workspacePath, { recursive: true });
        const hasGitDir = existsSync(join(workspacePath, ".git"));
        if (!hasGitDir) {
          safeGit(workspacePath, ["init", "-b", "main"]);
        }
        safeGit(workspacePath, ["config", "user.name", "Feature Racer Sandbox"]);
        safeGit(workspacePath, ["config", "user.email", "sandbox@featureracer.local"]);
        if (!hasGitDir) {
          safeGit(workspacePath, ["add", "."]);
          safeGit(workspacePath, ["commit", "-m", "chore: baseline snapshot"]);
        }
      }

      safeGit(workspacePath, ["checkout", "-b", branchName]);
      const baseCommit = safeGit(workspacePath, ["rev-parse", "HEAD"]).trim();
      return new IsolatedSandbox(rootDir, workspacePath, branchName, baseCommit);
    } catch (err) {
      rmSync(rootDir, { recursive: true, force: true });
      throw err;
    }
  }

  dispose(): void {
    rmSync(this.rootDir, { recursive: true, force: true });
  }
}
