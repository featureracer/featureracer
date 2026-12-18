import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Hex } from "@featureracer/core";
import { createSanitizedEnv } from "@featureracer/runner";

export const OPAQUE_STATE_REF = "refs/featureracer/state";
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

function buildRemoteUrlAndAuth(
  repository: string,
  remoteUrl?: string,
  githubToken?: string,
): { remote: string; authArgs: string[] } {
  const remote = remoteUrl ?? `https://github.com/${repository}.git`;
  const authArgs =
    githubToken && remote.startsWith("https://github.com/")
      ? [
          "-c",
          `http.https://github.com/.extraheader=AUTHORIZATION: basic ${Buffer.from(`x-access-token:${githubToken}`, "utf8").toString("base64")}`,
        ]
      : [];
  return { remote, authArgs };
}

/**
 * Loads the opaque 16-char hash state map from hidden Git ref `refs/featureracer/state`
 * (merged with optional seed JSON), storing zero product names or release strings.
 */
export function loadOpaqueUpstreamState(input: {
  repository: string;
  githubToken?: string;
  remoteUrl?: string;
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
  const { remote, authArgs } = buildRemoteUrlAndAuth(
    input.repository,
    input.remoteUrl,
    input.githubToken,
  );

  try {
    const env = createSanitizedEnv();
    execFileSync("git", ["init"], { cwd: tempRoot, env, stdio: "ignore" });
    try {
      execFileSync(
        "git",
        [
          "-c",
          "core.hooksPath=/dev/null",
          "-c",
          "core.fsmonitor=false",
          ...authArgs,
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
 * Persists only 16-char hex source->release digests as an orphan commit on `refs/featureracer/state`.
 */
export function saveOpaqueUpstreamState(input: {
  repository: string;
  state: Readonly<Record<string, string>>;
  githubToken?: string;
  remoteUrl?: string;
}): { pushed: boolean; state: Record<string, string> } {
  const cleanState = validateOpaqueStateMap(input.state);
  if (Object.keys(cleanState).length === 0) {
    return { pushed: false, state: cleanState };
  }
  if (!input.remoteUrl && !input.githubToken) {
    throw new Error("Saving opaque upstream state requires either githubToken or remoteUrl.");
  }

  const tempRoot = mkdtempSync(join(tmpdir(), "featureracer-state-save-"));
  const { remote, authArgs } = buildRemoteUrlAndAuth(
    input.repository,
    input.remoteUrl,
    input.githubToken,
  );

  try {
    const env = createSanitizedEnv({
      GIT_AUTHOR_NAME: "Feature Racer",
      GIT_AUTHOR_EMAIL: "featureracer@users.noreply.github.com",
      GIT_COMMITTER_NAME: "Feature Racer",
      GIT_COMMITTER_EMAIL: "featureracer@users.noreply.github.com",
    });
    execFileSync("git", ["init", "-b", "state"], { cwd: tempRoot, env, stdio: "ignore" });
    writeFileSync(join(tempRoot, "state.json"), `${JSON.stringify(cleanState, null, 2)}\n`, "utf8");
    execFileSync("git", ["add", "state.json"], { cwd: tempRoot, env, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "chore: update opaque upstream state ledger"], {
      cwd: tempRoot,
      env,
      stdio: "ignore",
    });
    execFileSync(
      "git",
      [
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        ...authArgs,
        "push",
        "--force",
        remote,
        `HEAD:${OPAQUE_STATE_REF}`,
      ],
      { cwd: tempRoot, env, stdio: ["ignore", "pipe", "pipe"] },
    );
    return { pushed: true, state: cleanState };
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}
