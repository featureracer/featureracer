import {
  type AgentResult,
  type CleanRoomSpec,
  digestValue,
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  type ProviderName,
  type SignedHandoff,
  type VerificationReceipt,
} from "@featureracer/core";
import { verifyHandoff } from "@featureracer/handoff";
import { computePolicyDigest } from "@featureracer/policy";
import { buildProvenanceManifest, ProvenanceLedger } from "@featureracer/provenance";
import { FeatureRacerPipeline } from "@featureracer/runner";
import type { GitHubTransport } from "./client.ts";
import { renderDraftPrBody } from "./render.ts";

const MAX_PACKET_BASE64_BYTES = 96_000;

export type ActionContext = {
  repository: string;
  runId: string;
  actor: string;
  defaultBranch: string;
};

export function encodeActionPacket(value: unknown): string {
  const encoded = Buffer.from(JSON.stringify(value), "utf8").toString("base64");
  if (encoded.length > MAX_PACKET_BASE64_BYTES) {
    throw new Error(`Action packet exceeds ${MAX_PACKET_BASE64_BYTES} base64 bytes.`);
  }
  return encoded;
}

export function decodeActionPacket<T>(packet: string): T {
  if (!packet || packet.length > MAX_PACKET_BASE64_BYTES) {
    throw new Error("Action packet is missing or exceeds size limit.");
  }
  return JSON.parse(Buffer.from(packet, "base64").toString("utf8")) as T;
}

export function computeActionBinding(ctx: ActionContext, policy: FeatureRacerPolicy): string {
  return digestValue({
    repository: ctx.repository,
    runId: ctx.runId,
    actor: ctx.actor,
    policyDigest: computePolicyDigest(policy),
  });
}

type IntakePacket = {
  binding: string;
  pipelineRunId: string;
  specDigest: string;
  spec: CleanRoomSpec;
};

type HandoffPacket = {
  binding: string;
  pipelineRunId: string;
  handoff: SignedHandoff;
};

type VerifiedExecutionPacket = {
  binding: string;
  pipelineRunId: string;
  handoff: SignedHandoff;
  agentResult: AgentResult;
  receipt: VerificationReceipt;
};

export function runIntakePhase(input: {
  ctx: ActionContext;
  policy: FeatureRacerPolicy;
  signal: IntelligenceSignal;
}): string {
  const pipeline = new FeatureRacerPipeline({ policy: input.policy });
  const { runId, spec } = pipeline.intakeAndDraft(input.signal, { actor: input.ctx.actor });
  const packet: IntakePacket = {
    binding: computeActionBinding(input.ctx, input.policy),
    pipelineRunId: runId,
    specDigest: digestValue(spec),
    spec,
  };
  return encodeActionPacket(packet);
}

export function runSignPhase(input: {
  ctx: ActionContext;
  policy: FeatureRacerPolicy;
  intakePacket: string;
  privateKeyPem: string;
  actorType?: "User" | "Automation";
  reason?: string;
}): string {
  const parsed = decodeActionPacket<IntakePacket>(input.intakePacket);
  const expectedBinding = computeActionBinding(input.ctx, input.policy);
  if (parsed.binding !== expectedBinding) {
    throw new Error("Stale or cross-run intake packet binding.");
  }
  if (digestValue(parsed.spec) !== parsed.specDigest) {
    throw new Error("Intake packet specDigest mismatch.");
  }
  const actorType =
    input.actorType ??
    (input.policy.approvals.mode === "automated" &&
    input.ctx.actor === input.policy.approvals.automationPrincipal
      ? "Automation"
      : "User");
  const pipeline = new FeatureRacerPipeline({ policy: input.policy });
  const handoff = pipeline.approveAndSign({
    runId: parsed.pipelineRunId,
    spec: parsed.spec,
    approval: {
      actor: input.ctx.actor,
      actorType,
      approvedAt: new Date().toISOString(),
      ...(input.reason ? { reason: input.reason } : {}),
    },
    privateKeyPem: input.privateKeyPem,
  });

  const out: HandoffPacket = {
    binding: expectedBinding,
    pipelineRunId: parsed.pipelineRunId,
    handoff,
  };
  return encodeActionPacket(out);
}

export async function runEngineerAndVerifyPhase(input: {
  ctx: ActionContext;
  policy: FeatureRacerPolicy;
  handoffPacket: string;
  publicKeyPem: string;
  targetRepoPath: string;
  provider?: ProviderName;
}): Promise<string> {
  const parsed = decodeActionPacket<HandoffPacket>(input.handoffPacket);
  const expectedBinding = computeActionBinding(input.ctx, input.policy);
  if (parsed.binding !== expectedBinding) {
    throw new Error("Stale or cross-run handoff packet binding.");
  }

  const pipeline = new FeatureRacerPipeline({ policy: input.policy });
  const result = await pipeline.engineerAndVerify({
    runId: parsed.pipelineRunId,
    handoff: parsed.handoff,
    publicKeyPem: input.publicKeyPem,
    targetRepoPath: input.targetRepoPath,
    provider: input.provider ?? "synthetic",
  });

  const out: VerifiedExecutionPacket = {
    binding: expectedBinding,
    pipelineRunId: parsed.pipelineRunId,
    handoff: parsed.handoff,
    agentResult: result.agentResult,
    receipt: result.verificationReceipt,
  };
  return encodeActionPacket(out);
}

export async function runPublishPhase(input: {
  ctx: ActionContext;
  policy: FeatureRacerPolicy;
  verificationPacket: string;
  transport: GitHubTransport;
  publicKeyPem?: string;
}): Promise<{ number: number; url: string; dryRun: boolean }> {
  const parsed = decodeActionPacket<VerifiedExecutionPacket>(input.verificationPacket);
  const expectedBinding = computeActionBinding(input.ctx, input.policy);
  if (parsed.binding !== expectedBinding) {
    throw new Error("Stale or cross-run verification packet binding.");
  }
  if (!parsed.receipt.passed) {
    throw new Error(
      `Cannot publish failed verification receipt: ${parsed.receipt.violations.join("; ")}`,
    );
  }
  if (input.publicKeyPem) {
    const handoffCheck = verifyHandoff({
      handoff: parsed.handoff,
      publicKeyPem: input.publicKeyPem,
      expectedPolicyDigest: computePolicyDigest(input.policy),
      trustedKeyIds: input.policy.approvals.trustedKeyIds,
      trackedSources: input.policy.intake.trackedSources,
    });
    if (!handoffCheck.ok) {
      throw new Error(`Publish handoff re-verification failed: ${handoffCheck.errors.join("; ")}`);
    }
  }

  const ledger = new ProvenanceLedger();
  ledger.append({
    runId: parsed.pipelineRunId,
    stage: "patch_verified",
    outcome: "passed",
    actor: "action-publish-gate",
    policyDigest: computePolicyDigest(input.policy),
    inputDigests: [parsed.handoff.specDigest],
    outputDigest: parsed.receipt.patchDigest,
  });

  const manifest = buildProvenanceManifest(ledger.all(), parsed.pipelineRunId);
  const body = renderDraftPrBody({
    handoff: parsed.handoff,
    agentResult: parsed.agentResult,
    receipt: parsed.receipt,
    manifest,
    maxBytes: input.policy.github.maxCommentBytes,
    trackedSources: input.policy.intake.trackedSources,
  });

  return input.transport.createDraftPullRequest({
    repository: input.ctx.repository,
    title: `feat: ${parsed.handoff.spec.title}`,
    head: `featureracer/${parsed.pipelineRunId}`,
    base: input.ctx.defaultBranch,
    body,
    draft: true,
  });
}
