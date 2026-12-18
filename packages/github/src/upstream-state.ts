import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sanitizeForDisplay, sha256Hex } from "@featureracer/core";
import { createSanitizedEnv } from "@featureracer/runner";

export const OPAQUE_STATE_REF = "refs/heads/featureracer-state";
const OPAQUE_HEX16_RE = /^[a-f0-9]{16}$/;

export function computeOpaqueSourceKey(sourceId: string): string {
  return sha256Hex(sourceId).slice(0, 16);
}

export function computeOpaqueReleaseKey(sourceId: string, tagName: string): string {
  return sha256Hex(`${sourceId}:${tagName}`).slice(0, 16);
}

export function validateOpaqueStateMap(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new TypeError("Opaque upstream state must be a plain object.");
  }
  const validated: Record<string, string> = {};
  for (const key of Object.keys(raw).sort()) {
    const val = (raw as Record<string, unknown>)[key];
    if (!OPAQUE_HEX16_RE.test(key) || typeof val !== "string" || !OPAQUE_HEX16_RE.test(val)) {
      throw new Error("Opaque upstream state keys and values must strictly be 16-char hex hashes.");
    }
    validated[key] = val;
  }
  return validated;
}

/**
 * Builds sanitized Git environment variables for HTTPS token auth without exposing secrets in argv.
 */
export function buildGitAuthEnv(remoteUrl: string, githubToken?: string): Record<string, string> {
  if (!githubToken || !remoteUrl.startsWith("https://github.com/")) {
    return { GIT_TERMINAL_PROMPT: "0" };
  }
  const basicAuth = Buffer.from(`x-access-token:${githubToken}`, "utf8").toString("base64");
  return {
    GIT_TERMINAL_PROMPT: "0",
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
    GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basicAuth}`,
  };
}

function buildRemoteUrl(repository: string, remoteUrl?: string): string {
  return remoteUrl ?? `https://github.com/${repository}.git`;
}

/**
 * Detects whether the target repository uses `sha1` or `sha256` Git object format
 * from its local checkout or remote `ls-remote` ref OIDs.
 */
export function detectRepoObjectFormat(input: {
  targetRepoPath?: string;
  remoteUrl?: string;
  repository?: string;
  githubToken?: string;
}): "sha1" | "sha256" {
  if (input.targetRepoPath && existsSync(input.targetRepoPath)) {
    try {
      const detected = execFileSync(
        "git",
        ["-C", input.targetRepoPath, "rev-parse", "--show-object-format"],
        { env: createSanitizedEnv(), encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
      ).trim();
      if (detected === "sha256" || detected === "sha1") {
        return detected;
      }
    } catch {
      // Fall back to remote ref OID inspection when targetRepoPath has no Git metadata.
    }
  }

  if (input.remoteUrl || input.repository) {
    const remote = buildRemoteUrl(input.repository ?? "", input.remoteUrl);
    try {
      const lsOut = execFileSync(
        "git",
        ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "ls-remote", remote],
        {
          env: createSanitizedEnv(buildGitAuthEnv(remote, input.githubToken)),
          encoding: "utf8",
          stdio: ["ignore", "pipe", "ignore"],
        },
      );
      for (const line of lsOut.split(/\r?\n/)) {
        const match = /^([0-9a-f]{40,64})\s/i.exec(line.trim());
        if (match?.[1]) {
          return match[1].length === 64 ? "sha256" : "sha1";
        }
      }
    } catch {
      // Fall back safely when remote probe fails or repository is offline.
    }
  }

  return "sha1";
}

/**
 * Loads the opaque 16-char hash state map from orphan branch `refs/heads/featureracer-state`
 * (merged with optional seed JSON), storing zero product names or release strings.
 */
export function loadOpaqueUpstreamState(input: {
  repository: string;
  githubToken?: string;
  remoteUrl?: string;
  targetRepoPath?: string;
  seedStateJson?: string;
}): Record<string, string> {
  const seedMap =
    input.seedStateJson && input.seedStateJson.trim().length > 0
      ? validateOpaqueStateMap(JSON.parse(input.seedStateJson))
      : {};

  if (!input.remoteUrl && !input.githubToken) {
    return seedMap;
  }

  const tempRoot = mkdtempSync(join(tmpdir(), "featureracer-state-load-"));
  const remote = buildRemoteUrl(input.repository, input.remoteUrl);
  const objectFormat = detectRepoObjectFormat({
    targetRepoPath: input.targetRepoPath,
    remoteUrl: input.remoteUrl,
    repository: input.repository,
    githubToken: input.githubToken,
  });

  try {
    const env = createSanitizedEnv(buildGitAuthEnv(remote, input.githubToken));
    execFileSync("git", ["init", `--object-format=${objectFormat}`], {
      cwd: tempRoot,
      env,
      stdio: "ignore",
    });
    try {
      execFileSync(
        "git",
        [
          "-c",
          "core.hooksPath=/dev/null",
          "-c",
          "core.fsmonitor=false",
          "fetch",
          "--depth=1",
          remote,
          OPAQUE_STATE_REF,
        ],
        { cwd: tempRoot, env, stdio: "ignore" },
      );
    } catch {
      return seedMap;
    }

    const rawStateText = execFileSync("git", ["show", "FETCH_HEAD:state.json"], {
      cwd: tempRoot,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    const remoteMap = validateOpaqueStateMap(JSON.parse(rawStateText));
    return validateOpaqueStateMap({ ...seedMap, ...remoteMap });
  } catch {
    return seedMap;
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

/**
 * Persists only 16-char hex source->release digests as an orphan commit on `refs/heads/featureracer-state`.
 */
export function saveOpaqueUpstreamState(input: {
  repository: string;
  state: Readonly<Record<string, string>>;
  githubToken?: string;
  remoteUrl?: string;
  targetRepoPath?: string;
}): { pushed: boolean; state: Record<string, string> } {
  const cleanState = validateOpaqueStateMap(input.state);
  if (Object.keys(cleanState).length === 0) {
    return { pushed: false, state: cleanState };
  }
  if (!input.remoteUrl && !input.githubToken) {
    throw new Error("Saving opaque upstream state requires either githubToken or remoteUrl.");
  }

  const tempRoot = mkdtempSync(join(tmpdir(), "featureracer-state-save-"));
  const remote = buildRemoteUrl(input.repository, input.remoteUrl);
  const objectFormat = detectRepoObjectFormat({
    targetRepoPath: input.targetRepoPath,
    remoteUrl: input.remoteUrl,
    repository: input.repository,
    githubToken: input.githubToken,
  });

  try {
    const env = createSanitizedEnv({
      ...buildGitAuthEnv(remote, input.githubToken),
      GIT_AUTHOR_NAME: "Feature Racer",
      GIT_AUTHOR_EMAIL: "featureracer@users.noreply.github.com",
      GIT_COMMITTER_NAME: "Feature Racer",
      GIT_COMMITTER_EMAIL: "featureracer@users.noreply.github.com",
    });
    execFileSync("git", ["init", `--object-format=${objectFormat}`, "-b", "state"], {
      cwd: tempRoot,
      env,
      stdio: "ignore",
    });
    writeFileSync(join(tempRoot, "state.json"), `${JSON.stringify(cleanState, null, 2)}\n`, "utf8");
    execFileSync("git", ["add", "state.json"], { cwd: tempRoot, env, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "chore: update opaque upstream state ledger"], {
      cwd: tempRoot,
      env,
      stdio: "ignore",
    });
    try {
      execFileSync(
        "git",
        [
          "-c",
          "core.hooksPath=/dev/null",
          "-c",
          "core.fsmonitor=false",
          "push",
          "--force",
          remote,
          `HEAD:${OPAQUE_STATE_REF}`,
        ],
        { cwd: tempRoot, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      );
    } catch (err) {
      const stderrText =
        err && typeof err === "object" && "stderr" in err
          ? String((err as { stderr?: string | Buffer }).stderr ?? "")
          : err instanceof Error
            ? err.message
            : String(err);
      throw new Error(
        `Failed to push opaque upstream state to ${OPAQUE_STATE_REF}: ${sanitizeForDisplay(stderrText).replace(/\s+/g, " ").trim().slice(0, 200)}`,
      );
    }
    return { pushed: true, state: cleanState };
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}
