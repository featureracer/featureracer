import { sign } from "node:crypto";
import {
  GitHubOperationError,
  isTransientStatus,
  TransientRequestError,
  withTransientRetry,
} from "./transient.ts";

export type AppInstallationInfo = {
  installationId: number;
  repositoryId: number;
};

function encodeBase64Url(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

/**
 * Signs an RS256 GitHub App JWT valid for 8 minutes.
 */
export function createAppJwt(appId: number, privateKeyPem: string): string {
  if (!Number.isInteger(appId) || appId <= 0) {
    throw new TypeError("appId must be a positive integer.");
  }
  if (!privateKeyPem || !privateKeyPem.includes("-----BEGIN ")) {
    throw new TypeError("privateKeyPem must be a valid PEM private key.");
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  const unsigned = `${encodeBase64Url({ alg: "RS256", typ: "JWT" })}.${encodeBase64Url({
    iat: nowSeconds - 60,
    exp: nowSeconds + 480,
    iss: String(appId),
  })}`;
  const sig = sign("RSA-SHA256", Buffer.from(unsigned, "utf8"), privateKeyPem).toString(
    "base64url",
  );
  return `${unsigned}.${sig}`;
}

export async function mintScopedAppToken(input: {
  appId: number;
  installationId: number;
  repositoryId: number;
  permissions: Record<string, "read" | "write">;
  privateKeyPem: string;
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
}): Promise<string> {
  if (!Number.isInteger(input.installationId) || input.installationId <= 0) {
    throw new TypeError("installationId must be a positive integer.");
  }
  if (!Number.isInteger(input.repositoryId) || input.repositoryId <= 0) {
    throw new TypeError("repositoryId must be a positive integer.");
  }
  const apiBaseUrl = (input.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const fetchImpl = input.fetchImpl ?? fetch;
  const jwt = createAppJwt(input.appId, input.privateKeyPem);

  return withTransientRetry(async () => {
    const response = await fetchImpl(
      `${apiBaseUrl}/app/installations/${input.installationId}/access_tokens`,
      {
        method: "POST",
        headers: {
          accept: "application/vnd.github+json",
          authorization: `Bearer ${jwt}`,
          "content-type": "application/json",
          "user-agent": "featureracer-app/0.4",
          "x-github-api-version": "2022-11-28",
        },
        body: JSON.stringify({
          repository_ids: [input.repositoryId],
          permissions: input.permissions,
        }),
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      },
    );
    if (isTransientStatus(response.status)) {
      await response.body?.cancel();
      throw new TransientRequestError("App token mint", response.status);
    }
    if (response.status !== 201) {
      await response.body?.cancel();
      throw new GitHubOperationError(response.status, "App token mint");
    }
    const json = (await response.json()) as { token?: string };
    if (!json.token) {
      throw new GitHubOperationError(502, "App token mint");
    }
    return json.token;
  });
}

export async function revokeAppToken(
  token: string,
  options?: { apiBaseUrl?: string; fetchImpl?: typeof fetch },
): Promise<void> {
  if (!token) return;
  const apiBaseUrl = (options?.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const fetchImpl = options?.fetchImpl ?? fetch;

  const response = await fetchImpl(`${apiBaseUrl}/installation/token`, {
    method: "DELETE",
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "user-agent": "featureracer-app/0.4",
      "x-github-api-version": "2022-11-28",
    },
    redirect: "error",
    signal: AbortSignal.timeout(10000),
  });
  await response.body?.cancel();
  if (response.status !== 204 && response.status !== 401) {
    throw new GitHubOperationError(response.status, "App token revoke");
  }
}

export async function resolveAppInstallation(input: {
  appId: number;
  privateKeyPem: string;
  repository: string;
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
}): Promise<AppInstallationInfo> {
  const apiBaseUrl = (input.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const fetchImpl = input.fetchImpl ?? fetch;
  const jwt = createAppJwt(input.appId, input.privateKeyPem);

  const instRes = await fetchImpl(`${apiBaseUrl}/repos/${input.repository}/installation`, {
    method: "GET",
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${jwt}`,
      "user-agent": "featureracer-app/0.4",
      "x-github-api-version": "2022-11-28",
    },
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  if (!instRes.ok) {
    await instRes.body?.cancel();
    throw new GitHubOperationError(instRes.status, "App installation lookup");
  }
  const instJson = (await instRes.json()) as {
    id?: number;
    repository_id?: number;
  };
  if (!instJson.id || !Number.isInteger(instJson.id)) {
    throw new GitHubOperationError(502, "App installation lookup");
  }

  if (instJson.repository_id && Number.isInteger(instJson.repository_id)) {
    return { installationId: instJson.id, repositoryId: instJson.repository_id };
  }

  // Mint an unrestricted brief installation token only if repository_id wasn't returned, to read repo ID.
  const probeRes = await fetchImpl(`${apiBaseUrl}/app/installations/${instJson.id}/access_tokens`, {
    method: "POST",
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${jwt}`,
      "content-type": "application/json",
      "user-agent": "featureracer-app/0.4",
      "x-github-api-version": "2022-11-28",
    },
    body: JSON.stringify({ permissions: { metadata: "read" } }),
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  if (probeRes.status !== 201) {
    await probeRes.body?.cancel();
    throw new GitHubOperationError(probeRes.status, "App installation probe token");
  }
  const probeJson = (await probeRes.json()) as { token?: string };
  if (!probeJson.token) {
    throw new GitHubOperationError(502, "App installation probe token");
  }

  try {
    const repoRes = await fetchImpl(`${apiBaseUrl}/repos/${input.repository}`, {
      method: "GET",
      headers: {
        accept: "application/vnd.github+json",
        authorization: `Bearer ${probeJson.token}`,
        "user-agent": "featureracer-app/0.4",
        "x-github-api-version": "2022-11-28",
      },
      redirect: "error",
      signal: AbortSignal.timeout(15000),
    });
    if (!repoRes.ok) {
      await repoRes.body?.cancel();
      throw new GitHubOperationError(repoRes.status, "Repository metadata lookup");
    }
    const repoJson = (await repoRes.json()) as { id?: number };
    if (!repoJson.id || !Number.isInteger(repoJson.id)) {
      throw new GitHubOperationError(502, "Repository metadata lookup");
    }
    return { installationId: instJson.id, repositoryId: repoJson.id };
  } finally {
    await revokeAppToken(probeJson.token, { apiBaseUrl, fetchImpl }).catch(() => undefined);
  }
}

/**
 * Mints a single-repository, least-privilege App token and always revokes it in `finally`.
 */
export async function withScopedAppToken<T>(
  input: {
    appId: number;
    privateKeyPem: string;
    repository: string;
    permissions: Record<string, "read" | "write">;
    installationId?: number;
    repositoryId?: number;
    apiBaseUrl?: string;
    fetchImpl?: typeof fetch;
  },
  fn: (token: string) => Promise<T>,
): Promise<T> {
  const resolved =
    input.installationId && input.repositoryId
      ? { installationId: input.installationId, repositoryId: input.repositoryId }
      : await resolveAppInstallation({
          appId: input.appId,
          privateKeyPem: input.privateKeyPem,
          repository: input.repository,
          apiBaseUrl: input.apiBaseUrl,
          fetchImpl: input.fetchImpl,
        });

  const token = await mintScopedAppToken({
    appId: input.appId,
    installationId: resolved.installationId,
    repositoryId: resolved.repositoryId,
    permissions: input.permissions,
    privateKeyPem: input.privateKeyPem,
    apiBaseUrl: input.apiBaseUrl,
    fetchImpl: input.fetchImpl,
  });

  try {
    return await fn(token);
  } finally {
    await revokeAppToken(token, {
      apiBaseUrl: input.apiBaseUrl,
      fetchImpl: input.fetchImpl,
    }).catch(() => undefined);
  }
}
