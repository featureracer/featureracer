import { verify } from "node:crypto";
import {
  canonicalJson,
  digestValue,
  type SignedHandoff,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  type TrackedProductSource,
  validateAgainstSchema,
} from "@featureracer/core";
import { deriveKeyId } from "./keys.ts";
import { buildUnsignedHandoffEnvelope } from "./signer.ts";

export type HandoffVerificationResult =
  | {
      ok: true;
      handoffId: string;
      keyId: string;
      specDigest: string;
      payloadDigest: string;
    }
  | {
      ok: false;
      errors: string[];
    };

export function verifyHandoff(input: {
  handoff: unknown;
  publicKeyPem: string;
  expectedPolicyDigest?: string;
  trustedKeyIds?: string[];
  trackedSources?: readonly TrackedProductSource[];
  now?: string | number;
}): HandoffVerificationResult {
  const schema = validateAgainstSchema("signed-handoff", input.handoff);
  if (!schema.valid) {
    return { ok: false, errors: schema.errors };
  }

  const handoff = input.handoff as SignedHandoff;
  const errors: string[] = [];

  let derivedKeyId: string;
  try {
    derivedKeyId = deriveKeyId(input.publicKeyPem);
  } catch (err) {
    return { ok: false, errors: [`Invalid public key: ${(err as Error).message}`] };
  }

  if (handoff.keyId !== derivedKeyId) {
    errors.push(`Key ID mismatch: handoff has "${handoff.keyId}", key is "${derivedKeyId}".`);
  }

  if (
    input.trustedKeyIds &&
    input.trustedKeyIds.length > 0 &&
    !input.trustedKeyIds.includes(handoff.keyId)
  ) {
    errors.push(`Signing key "${handoff.keyId}" is not in trustedKeyIds.`);
  }

  if (input.expectedPolicyDigest && handoff.policyDigest !== input.expectedPolicyDigest) {
    errors.push(
      `Policy digest mismatch: expected ${input.expectedPolicyDigest}, got ${handoff.policyDigest}.`,
    );
  }

  const nowMs =
    typeof input.now === "number"
      ? input.now
      : typeof input.now === "string"
        ? Date.parse(input.now)
        : Date.now();
  const issuedMs = Date.parse(handoff.issuedAt);
  const expiresMs = Date.parse(handoff.expiresAt);
  if (Number.isNaN(nowMs) || Number.isNaN(issuedMs) || Number.isNaN(expiresMs)) {
    errors.push("Invalid timestamp in handoff or verification clock.");
  } else if (nowMs < issuedMs || nowMs >= expiresMs) {
    errors.push(
      `Handoff outside validity window [${handoff.issuedAt}, ${handoff.expiresAt}) at ${new Date(nowMs).toISOString()}.`,
    );
  }

  const actualSpecDigest = digestValue(handoff.spec);
  if (actualSpecDigest !== handoff.specDigest) {
    errors.push("specDigest mismatch: spec payload was modified.");
  }

  const unsignedEnvelope = buildUnsignedHandoffEnvelope(handoff);
  const actualPayloadDigest = digestValue(unsignedEnvelope);
  if (actualPayloadDigest !== handoff.payloadDigest) {
    errors.push("payloadDigest mismatch: handoff envelope was modified.");
  }

  let signatureValid = false;
  try {
    signatureValid = verify(
      null,
      Buffer.from(canonicalJson(unsignedEnvelope), "utf8"),
      input.publicKeyPem,
      Buffer.from(handoff.signature, "base64url"),
    );
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    errors.push("Ed25519 signature verification failed.");
  }

  for (const secret of scanSecrets(handoff.spec)) {
    errors.push(`Secret (${secret.rule}) found in spec at ${secret.path}`);
  }
  for (const taint of scanCleanRoomTaint(handoff.spec)) {
    errors.push(`Clean-room taint (${taint.rule}) found in spec at ${taint.path}`);
  }
  for (const mention of scanDownstreamMentions(handoff.spec, input.trackedSources)) {
    errors.push(`Downstream competitor mention (${mention.rule}) found in spec at ${mention.path}`);
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    handoffId: handoff.handoffId,
    keyId: handoff.keyId,
    specDigest: handoff.specDigest,
    payloadDigest: handoff.payloadDigest,
  };
}
