import { sign, verify } from "node:crypto";
import {
  assertValidSchema,
  type CleanRoomMessage,
  type CleanRoomMessageDirection,
  type CleanRoomSenderRole,
  canonicalJson,
  type FeatureRacerPolicy,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  sha256Hex,
  type TrackedProductSource,
  validateAgainstSchema,
} from "@featureracer/core";
import { computePolicyDigest } from "@featureracer/policy";
import { deriveKeyId, derivePublicKeyPem } from "./keys.ts";

function buildUnsignedCleanRoomMessage(message: Omit<CleanRoomMessage, "signature">) {
  return {
    schemaVersion: message.schemaVersion,
    messageId: message.messageId,
    handoffId: message.handoffId,
    direction: message.direction,
    senderRole: message.senderRole,
    body: message.body,
    ...(message.inReplyTo !== undefined ? { inReplyTo: message.inReplyTo } : {}),
    sentAt: message.sentAt,
    policyDigest: message.policyDigest,
    bodyDigest: message.bodyDigest,
    keyId: message.keyId,
    algorithm: message.algorithm,
  };
}

function assertRoleMatchesDirection(
  direction: CleanRoomMessageDirection,
  senderRole: CleanRoomSenderRole,
): void {
  const valid =
    (direction === "zone_b_to_a_question" && senderRole === "zone_b_orchestrator") ||
    (direction === "zone_a_to_b_answer" && senderRole === "zone_a_analyst");
  if (!valid) {
    throw new Error(`Invalid senderRole "${senderRole}" for direction "${direction}".`);
  }
}

function assertCleanRoomMessageText(
  body: string,
  trackedSources?: readonly TrackedProductSource[],
): void {
  const secrets = scanSecrets(body);
  if (secrets.length > 0) {
    throw new Error(`Clean-room channel blocked secret (${secrets[0]?.rule}).`);
  }
  const taint = scanCleanRoomTaint(body);
  if (taint.length > 0) {
    throw new Error(
      `Clean-room channel blocked source code or taint (${taint.map((t) => t.rule).join(", ")}).`,
    );
  }
  const mentions = scanDownstreamMentions(body, trackedSources);
  if (mentions.length > 0) {
    throw new Error(
      `Clean-room channel blocked competitor/copy reference (${mentions.map((m) => m.rule).join(", ")}).`,
    );
  }
}

export function sendCleanRoomMessage(input: {
  handoffId: string;
  direction: CleanRoomMessageDirection;
  senderRole: CleanRoomSenderRole;
  body: string;
  inReplyTo?: string;
  policy: FeatureRacerPolicy;
  privateKeyPem: string;
  messageId?: string;
  sentAt?: string;
}): CleanRoomMessage {
  assertRoleMatchesDirection(input.direction, input.senderRole);
  assertCleanRoomMessageText(input.body, input.policy.intake.trackedSources);

  const keyId = deriveKeyId(derivePublicKeyPem(input.privateKeyPem));
  const bodyDigest = sha256Hex(input.body);
  const messageId = input.messageId ?? `msg-${bodyDigest.slice(0, 12)}`;
  const unsigned = buildUnsignedCleanRoomMessage({
    schemaVersion: "1.0.0",
    messageId,
    handoffId: input.handoffId,
    direction: input.direction,
    senderRole: input.senderRole,
    body: input.body,
    ...(input.inReplyTo !== undefined ? { inReplyTo: input.inReplyTo } : {}),
    sentAt: input.sentAt ?? new Date().toISOString(),
    policyDigest: computePolicyDigest(input.policy),
    bodyDigest,
    keyId,
    algorithm: "ed25519",
  });

  const signature = sign(
    null,
    Buffer.from(canonicalJson(unsigned), "utf8"),
    input.privateKeyPem,
  ).toString("base64url");

  const signed: CleanRoomMessage = { ...unsigned, signature };
  assertValidSchema("clean-room-message", signed);
  return signed;
}

export function verifyCleanRoomMessage(input: {
  message: unknown;
  publicKeyPem: string;
  expectedHandoffId: string;
  expectedPolicyDigest?: string;
  trustedKeyIds?: string[];
  trackedSources?: readonly TrackedProductSource[];
}): { ok: true; messageId: string; keyId: string } | { ok: false; errors: string[] } {
  const schema = validateAgainstSchema("clean-room-message", input.message);
  if (!schema.valid) {
    return { ok: false, errors: schema.errors };
  }

  const msg = input.message as CleanRoomMessage;
  const errors: string[] = [];

  try {
    assertRoleMatchesDirection(msg.direction, msg.senderRole);
  } catch (err) {
    errors.push((err as Error).message);
  }

  if (msg.handoffId !== input.expectedHandoffId) {
    errors.push(
      `handoffId mismatch: expected "${input.expectedHandoffId}", got "${msg.handoffId}".`,
    );
  }

  let derivedKeyId = "";
  try {
    derivedKeyId = deriveKeyId(input.publicKeyPem);
    if (msg.keyId !== derivedKeyId) {
      errors.push(`keyId mismatch: expected "${derivedKeyId}", got "${msg.keyId}".`);
    }
  } catch (err) {
    errors.push(`Invalid public key: ${(err as Error).message}`);
  }

  if (
    input.trustedKeyIds &&
    input.trustedKeyIds.length > 0 &&
    !input.trustedKeyIds.includes(msg.keyId)
  ) {
    errors.push(`Message keyId "${msg.keyId}" is not in trustedKeyIds.`);
  }

  if (input.expectedPolicyDigest && msg.policyDigest !== input.expectedPolicyDigest) {
    errors.push("policyDigest mismatch.");
  }

  if (sha256Hex(msg.body) !== msg.bodyDigest) {
    errors.push("bodyDigest mismatch: message body was modified.");
  }

  const unsigned = buildUnsignedCleanRoomMessage(msg);
  let sigOk = false;
  try {
    sigOk = verify(
      null,
      Buffer.from(canonicalJson(unsigned), "utf8"),
      input.publicKeyPem,
      Buffer.from(msg.signature, "base64url"),
    );
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    errors.push("Ed25519 signature verification failed.");
  }

  try {
    assertCleanRoomMessageText(msg.body, input.trackedSources);
  } catch (err) {
    errors.push((err as Error).message);
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, messageId: msg.messageId, keyId: msg.keyId };
}
