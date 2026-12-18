import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { join } from "node:path";
import type { IntelligenceSignal } from "@featureracer/core";
import {
  DeliveryDeduplicator,
  DryRunGitHubTransport,
  type IssueCommentEvent,
  RestGitHubTransport,
  verifyWebhookSignature,
} from "@featureracer/github";
import { generateSigningKeyPair } from "@featureracer/handoff";
import { DEFAULT_POLICY, loadPolicyFromFile } from "@featureracer/policy";
import { GitHubBotHandler } from "./handler.ts";

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload, "utf8"),
  });
  res.end(payload);
}

function readRawBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("PAYLOAD_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

export function createBotServer(options: {
  handler: GitHubBotHandler;
  webhookSecret: string;
  maxBodyBytes?: number;
}): Server {
  const { handler, webhookSecret } = options;
  const maxBodyBytes = options.maxBodyBytes ?? 262_144;
  const deduplicator = new DeliveryDeduplicator();

  if (!webhookSecret || webhookSecret.length < 8) {
    throw new Error("Webhook secret must be configured (>= 8 chars) to start Feature Racer bot.");
  }

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      if (req.method === "GET" && url.pathname === "/healthz") {
        sendJson(res, 200, {
          status: "ok",
          transportMode: handler.transport.mode,
          policyDigest: handler.pipeline.policyDigest,
        });
        return;
      }

      if (req.method === "POST" && url.pathname === "/webhooks/github") {
        let rawBody: Buffer;
        try {
          rawBody = await readRawBody(req, maxBodyBytes);
        } catch (err) {
          if ((err as Error).message === "PAYLOAD_TOO_LARGE") {
            sendJson(res, 413, { error: "Webhook payload too large." });
            return;
          }
          throw err;
        }

        const sigHeader = req.headers["x-hub-signature-256"];
        const sigStr = Array.isArray(sigHeader) ? sigHeader[0] : sigHeader;
        const sigResult = verifyWebhookSignature(rawBody, sigStr, webhookSecret);
        if (!sigResult.valid) {
          sendJson(res, 401, { error: sigResult.reason ?? "Invalid webhook signature." });
          return;
        }

        const deliveryHeader = req.headers["x-github-delivery"];
        const deliveryId = Array.isArray(deliveryHeader) ? deliveryHeader[0] : deliveryHeader;
        if (!deliveryId) {
          sendJson(res, 400, { error: "Missing X-GitHub-Delivery header." });
          return;
        }
        if (!deduplicator.checkAndRecord(deliveryId)) {
          sendJson(res, 200, { deduplicated: true, deliveryId });
          return;
        }

        const eventHeader = req.headers["x-github-event"];
        const eventName = Array.isArray(eventHeader) ? eventHeader[0] : eventHeader;
        if (eventName === "ping") {
          sendJson(res, 200, { ok: true, event: "ping" });
          return;
        }
        if (eventName !== "issue_comment") {
          sendJson(res, 202, { ignored: true, event: eventName ?? "unknown" });
          return;
        }

        const payload = JSON.parse(rawBody.toString("utf8")) as IssueCommentEvent;
        const result = await handler.handleIssueComment(payload);
        const statusCode = result.status === "denied" ? 403 : 200;
        sendJson(res, statusCode, result);
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 500, { error: (err as Error).message });
    }
  });
}

export function loadSignalsFromDirectory(dirPath: string): Map<string, IntelligenceSignal> {
  const map = new Map<string, IntelligenceSignal>();
  if (!existsSync(dirPath)) return map;
  for (const name of readdirSync(dirPath)) {
    if (!name.endsWith(".json")) continue;
    const raw = JSON.parse(readFileSync(join(dirPath, name), "utf8")) as IntelligenceSignal;
    if (raw.intelId) {
      map.set(raw.intelId, raw);
    }
  }
  return map;
}

export async function startBotServerFromEnv(options?: {
  port?: number;
  policyPath?: string;
  signalsDir?: string;
  targetRepoPath?: string;
}): Promise<Server> {
  const secret = process.env.FEATURERACER_WEBHOOK_SECRET;
  if (!secret || secret.length < 8) {
    throw new Error(
      "FEATURERACER_WEBHOOK_SECRET must be set (>= 8 chars) before running Feature Racer webhook server.",
    );
  }

  const policyPath = options?.policyPath ?? process.env.FEATURERACER_POLICY_PATH;
  const policy = policyPath
    ? loadPolicyFromFile(policyPath).policy
    : structuredClone(DEFAULT_POLICY);
  const signalsDir =
    options?.signalsDir ??
    process.env.FEATURERACER_SIGNALS_DIR ??
    join(process.cwd(), "fixtures/intelligence");
  const targetRepoPath =
    options?.targetRepoPath ??
    process.env.FEATURERACER_TARGET_REPO ??
    join(process.cwd(), "fixtures/target-repo");

  const signingKeys = generateSigningKeyPair();
  if (policy.approvals.trustedKeyIds.length === 0) {
    policy.approvals.trustedKeyIds = [signingKeys.keyId];
  }

  const token = process.env.FEATURERACER_GITHUB_TOKEN;
  const transport =
    policy.features.productionRepoWrites && token
      ? new RestGitHubTransport({ policy, token })
      : new DryRunGitHubTransport(policy);

  const handler = new GitHubBotHandler({
    policy,
    signals: loadSignalsFromDirectory(signalsDir),
    targetRepoPath,
    signingKeys,
    transport,
  });

  const port = options?.port ?? Number(process.env.PORT ?? 8787);
  const server = createBotServer({ handler, webhookSecret: secret });
  await new Promise<void>((resolve) => {
    server.listen(port, "127.0.0.1", () => resolve());
  });
  return server;
}
