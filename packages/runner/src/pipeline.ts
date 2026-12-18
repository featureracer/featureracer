import { randomBytes } from "node:crypto";
import { AgentRegistry, type CodingAgentAdapter, SyntheticCodingAgent } from "@featureracer/agents";
import {
  type AgentResult,
  type ApprovalRecord,
  type CleanRoomSpec,
  digestValue,
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  type ProviderName,
  type SignedHandoff,
  type VerificationReceipt,
} from "@featureracer/core";
import { draftCleanRoomSpec, signHandoff, verifyHandoff } from "@featureracer/handoff";
import {
  computePolicyDigest,
  evaluateApproval,
  evaluateIntelligenceIntake,
} from "@featureracer/policy";
import { ProvenanceLedger } from "@featureracer/provenance";
import { IsolatedSandbox } from "./sandbox.ts";
import { verifyWorkspace } from "./verifier.ts";

export function createRunId(prefix = "run"): string {
  const cleanPrefix = prefix
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 24);
  return `${cleanPrefix || "run"}-${randomBytes(4).toString("hex")}`;
}

export function createDefaultAgentRegistry(extraAdapters?: CodingAgentAdapter[]): AgentRegistry {
  const registry = new AgentRegistry();
  registry.register(new SyntheticCodingAgent());
  if (extraAdapters) {
    for (const adapter of extraAdapters) {
      registry.register(adapter);
    }
  }
  return registry;
}

export type EngineerAndVerifyOutput = {
  runId: string;
  agentResult: AgentResult;
  verificationReceipt: VerificationReceipt;
  patchText: string;
};

export class FeatureRacerPipeline {
  readonly policy: FeatureRacerPolicy;
  readonly policyDigest: string;
  readonly ledger: ProvenanceLedger;

  constructor(options: { policy: FeatureRacerPolicy; ledger?: ProvenanceLedger }) {
    this.policy = options.policy;
    this.policyDigest = computePolicyDigest(options.policy);
    this.ledger = options.ledger ?? new ProvenanceLedger();
  }

  intakeAndDraft(
    signal: IntelligenceSignal,
    options?: { runId?: string; actor?: string; targetModule?: string; signingKeyPem?: string },
  ): { runId: string; spec: CleanRoomSpec } {
    const runId = options?.runId ?? createRunId("race");
    const actor = options?.actor ?? "zone-a-intake";
    const intelDigest = digestValue(signal);

    const intakeDecision = evaluateIntelligenceIntake(this.policy, signal);
    if (!intakeDecision.allowed) {
      this.ledger.append({
        runId,
        stage: "intel_ingested",
        outcome: "denied",
        actor,
        policyDigest: this.policyDigest,
        inputDigests: [intelDigest],
        outputDigest: intelDigest,
        signingKeyPem: options?.signingKeyPem,
        metadata: { code: intakeDecision.code, reasons: intakeDecision.reasons },
      });
      throw new Error(
        `Intelligence intake denied (${intakeDecision.code}): ${intakeDecision.reasons.join("; ")}`,
      );
    }

    this.ledger.append({
      runId,
      stage: "intel_ingested",
      outcome: "allowed",
      actor,
      policyDigest: this.policyDigest,
      inputDigests: [intelDigest],
      outputDigest: intelDigest,
      signingKeyPem: options?.signingKeyPem,
      metadata: { intelId: signal.intelId, sourceKind: signal.sourceKind },
    });

    const spec = draftCleanRoomSpec(signal, this.policy, {
      targetModule: options?.targetModule,
    });
    const specDigest = digestValue(spec);

    this.ledger.append({
      runId,
      stage: "spec_drafted",
      outcome: "passed",
      actor: "zone-a-synthesizer",
      policyDigest: this.policyDigest,
      inputDigests: [intelDigest],
      outputDigest: specDigest,
      signingKeyPem: options?.signingKeyPem,
      metadata: { specId: spec.specId, targetModule: spec.targetModule },
    });

    return { runId, spec };
  }

  approveAndSign(input: {
    runId: string;
    spec: CleanRoomSpec;
    approval: ApprovalRecord;
    privateKeyPem: string;
    ttlSeconds?: number;
  }): SignedHandoff {
    const specDigest = digestValue(input.spec);
    const decision = evaluateApproval(
      this.policy,
      input.approval.actor,
      input.approval.actorType,
      input.spec,
    );

    if (!decision.allowed) {
      this.ledger.append({
        runId: input.runId,
        stage: "spec_rejected",
        outcome: "denied",
        actor: input.approval.actor,
        policyDigest: this.policyDigest,
        inputDigests: [specDigest],
        outputDigest: specDigest,
        metadata: { code: decision.code, reasons: decision.reasons },
      });
      throw new Error(`Spec approval denied (${decision.code}): ${decision.reasons.join("; ")}`);
    }

    this.ledger.append({
      runId: input.runId,
      stage: "spec_approved",
      outcome: "allowed",
      actor: input.approval.actor,
      policyDigest: this.policyDigest,
      inputDigests: [specDigest],
      outputDigest: specDigest,
      signingKeyPem: input.privateKeyPem,
    });

    const handoff = signHandoff({
      spec: input.spec,
      approval: input.approval,
      policy: this.policy,
      privateKeyPem: input.privateKeyPem,
      ttlSeconds: input.ttlSeconds,
    });

    this.ledger.append({
      runId: input.runId,
      stage: "handoff_signed",
      outcome: "passed",
      actor: input.approval.actor,
      policyDigest: this.policyDigest,
      inputDigests: [specDigest],
      outputDigest: handoff.payloadDigest,
      signingKeyPem: input.privateKeyPem,
      metadata: { handoffId: handoff.handoffId, keyId: handoff.keyId },
    });

    return handoff;
  }

  async engineerAndVerify(input: {
    runId?: string;
    handoff: SignedHandoff;
    publicKeyPem: string;
    targetRepoPath: string;
    provider?: ProviderName;
    registry?: AgentRegistry;
    now?: string | number;
  }): Promise<EngineerAndVerifyOutput> {
    const runId = input.runId ?? createRunId("exec");
    const verification = verifyHandoff({
      handoff: input.handoff,
      publicKeyPem: input.publicKeyPem,
      expectedPolicyDigest: this.policyDigest,
      trustedKeyIds: this.policy.approvals.trustedKeyIds,
      now: input.now,
    });

    if (!verification.ok) {
      this.ledger.append({
        runId,
        stage: "handoff_verified",
        outcome: "failed",
        actor: "zone-b-gate",
        policyDigest: this.policyDigest,
        inputDigests: [input.handoff.payloadDigest],
        outputDigest: input.handoff.specDigest,
        metadata: { errors: verification.errors },
      });
      throw new Error(`Handoff verification failed: ${verification.errors.join("; ")}`);
    }

    this.ledger.append({
      runId,
      stage: "handoff_verified",
      outcome: "passed",
      actor: "zone-b-gate",
      policyDigest: this.policyDigest,
      inputDigests: [verification.payloadDigest],
      outputDigest: verification.specDigest,
      metadata: { handoffId: verification.handoffId, keyId: verification.keyId },
    });

    const registry = input.registry ?? createDefaultAgentRegistry();
    const provider = input.provider ?? "synthetic";
    const sandbox = IsolatedSandbox.create(input.targetRepoPath, runId);

    try {
      const agentResult = await registry.execute(provider, {
        runId,
        handoff: input.handoff,
        workspacePath: sandbox.workspacePath,
        policy: this.policy,
        timeoutMs: this.policy.agents.timeoutMs,
      });

      this.ledger.append({
        runId,
        stage: "agent_executed",
        outcome: "passed",
        actor: `${agentResult.provider}:${agentResult.model}`,
        policyDigest: this.policyDigest,
        inputDigests: [verification.specDigest, agentResult.promptDigest],
        outputDigest: digestValue(agentResult),
        metadata: { changedFiles: agentResult.changedFiles },
      });

      const { receipt, patchText } = await verifyWorkspace({
        runId,
        handoff: input.handoff,
        workspacePath: sandbox.workspacePath,
        policy: this.policy,
      });

      this.ledger.append({
        runId,
        stage: "patch_verified",
        outcome: receipt.passed ? "passed" : "failed",
        actor: "zone-b-verifier",
        policyDigest: this.policyDigest,
        inputDigests: [digestValue(agentResult)],
        outputDigest: receipt.patchDigest,
        metadata: {
          passed: receipt.passed,
          diffBytes: receipt.diffBytes,
          violations: receipt.violations,
        },
      });

      return {
        runId,
        agentResult,
        verificationReceipt: receipt,
        patchText,
      };
    } finally {
      sandbox.dispose();
    }
  }
}
