import { sign } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  type ApprovalRecord,
  assertValidSchema,
  type CleanRoomSpec,
  canonicalJson,
  digestValue,
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  type SignedHandoff,
  sha256Hex,
} from "@featureracer/core";
import {
  computePolicyDigest,
  evaluateApproval,
  evaluateIntelligenceIntake,
  evaluateSpecDraft,
} from "@featureracer/policy";
import { deriveKeyId, derivePublicKeyPem } from "./keys.ts";

const FALLBACK_SPEC_SYNTHESIZER_PROMPT =
  "Zone A Clean-Room Spec Synthesizer: emit purely behavioral requirements, acceptance criteria, non-goals, and opaque provenance digests.";

function loadPromptText(filename: string): string {
  const candidates = [
    new URL(`../../../prompts/${filename}`, import.meta.url),
    new URL(`../prompts/${filename}`, import.meta.url),
    join(process.cwd(), "prompts", filename),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return readFileSync(candidate, "utf8");
    }
  }
  return FALLBACK_SPEC_SYNTHESIZER_PROMPT;
}

function normalizeSpecId(intelId: string): string {
  const raw = intelId.startsWith("intel-")
    ? `spec-${intelId.slice("intel-".length)}`
    : `spec-${intelId}`;
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .slice(0, 64);
}

export function draftCleanRoomSpec(
  signal: IntelligenceSignal,
  policy: FeatureRacerPolicy,
  options?: {
    specId?: string;
    targetModule?: string;
    nonGoals?: string[];
    synthesizedAt?: string;
  },
): CleanRoomSpec {
  const intakeDecision = evaluateIntelligenceIntake(policy, signal);
  if (!intakeDecision.allowed) {
    throw new Error(
      `Intelligence signal denied (${intakeDecision.code}): ${intakeDecision.reasons.join("; ")}`,
    );
  }

  const promptText = loadPromptText("spec-synthesizer.md");
  const spec: CleanRoomSpec = {
    schemaVersion: "1.0.0",
    specId: options?.specId ?? normalizeSpecId(signal.intelId),
    title: signal.title,
    summary: signal.problemStatement,
    behavioralRequirements: [...signal.desiredCapabilities],
    acceptanceCriteria: [
      ...signal.desiredCapabilities.map((cap) => `Verified behavior: ${cap}`),
      ...(signal.constraints ?? []).map((c) => `Constraint honored: ${c}`),
    ],
    nonGoals: options?.nonGoals ?? [
      "Do not modify unrelated existing exports or break backwards compatibility",
      "Do not introduce third-party runtime dependencies",
    ],
    targetModule: options?.targetModule ?? signal.targetModuleHint ?? "src/feature.js",
    testContract: [
      "Deterministic unit tests covering nominal behavior, boundary inputs, and invalid arguments",
      "All existing repository tests remain passing without relaxation",
    ],
    provenanceRef: {
      intelId: signal.intelId,
      intelDigest: digestValue(signal),
      sourceKind: signal.sourceKind,
      synthesizedAt: options?.synthesizedAt ?? new Date().toISOString(),
      promptDigest: sha256Hex(promptText),
    },
  };

  assertValidSchema("clean-room-spec", spec);
  const specDecision = evaluateSpecDraft(policy, spec);
  if (!specDecision.allowed) {
    throw new Error(
      `Clean-room spec denied (${specDecision.code}): ${specDecision.reasons.join("; ")}`,
    );
  }
  return spec;
}

export function buildUnsignedHandoffEnvelope(
  handoff: Omit<SignedHandoff, "payloadDigest" | "signature">,
) {
  return {
    schemaVersion: handoff.schemaVersion,
    handoffId: handoff.handoffId,
    issuedAt: handoff.issuedAt,
    expiresAt: handoff.expiresAt,
    policyDigest: handoff.policyDigest,
    specDigest: handoff.specDigest,
    keyId: handoff.keyId,
    algorithm: handoff.algorithm,
    approval: handoff.approval,
    spec: handoff.spec,
  };
}

export function signHandoff(input: {
  spec: CleanRoomSpec;
  approval: ApprovalRecord;
  policy: FeatureRacerPolicy;
  privateKeyPem: string;
  handoffId?: string;
  issuedAt?: string;
  ttlSeconds?: number;
}): SignedHandoff {
  const { spec, approval, policy, privateKeyPem } = input;
  const approvalDecision = evaluateApproval(policy, approval.actor, approval.actorType, spec);
  if (!approvalDecision.allowed) {
    throw new Error(
      `Approval denied (${approvalDecision.code}): ${approvalDecision.reasons.join("; ")}`,
    );
  }

  const ttl = input.ttlSeconds ?? policy.approvals.handoffTtlSeconds;
  if (!Number.isInteger(ttl) || ttl < 60 || ttl > 86400) {
    throw new Error(`Invalid handoff TTL: ${ttl} (must be integer between 60 and 86400 seconds)`);
  }

  const publicKeyPem = derivePublicKeyPem(privateKeyPem);
  const keyId = deriveKeyId(publicKeyPem);
  if (
    policy.approvals.trustedKeyIds.length > 0 &&
    !policy.approvals.trustedKeyIds.includes(keyId)
  ) {
    throw new Error(`Signing keyId "${keyId}" is not in policy.approvals.trustedKeyIds`);
  }

  const issuedAtMs = input.issuedAt ? Date.parse(input.issuedAt) : Date.now();
  if (Number.isNaN(issuedAtMs)) {
    throw new Error("Invalid issuedAt timestamp");
  }
  const issuedAt = new Date(issuedAtMs).toISOString();
  const expiresAt = new Date(issuedAtMs + ttl * 1000).toISOString();

  const specDigest = digestValue(spec);
  const handoffId =
    input.handoffId ?? `handoff-${spec.specId}-${specDigest.slice(0, 8)}`.slice(0, 64);

  const unsignedEnvelope = buildUnsignedHandoffEnvelope({
    schemaVersion: "1.0.0",
    handoffId,
    issuedAt,
    expiresAt,
    policyDigest: computePolicyDigest(policy),
    specDigest,
    keyId,
    algorithm: "ed25519",
    approval,
    spec,
  });

  const payloadDigest = digestValue(unsignedEnvelope);
  const signature = sign(
    null,
    Buffer.from(canonicalJson(unsignedEnvelope), "utf8"),
    privateKeyPem,
  ).toString("base64url");

  const signed: SignedHandoff = {
    ...unsignedEnvelope,
    payloadDigest,
    signature,
  };
  assertValidSchema("signed-handoff", signed);
  return signed;
}
