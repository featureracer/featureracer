import { randomBytes } from "node:crypto";
import {
  AgentRegistry,
  AnthropicAdapter,
  type CodingAgentAdapter,
  OpenAICompatibleAdapter,
  SyntheticCodingAgent,
} from "@featureracer/agents";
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
import {
  draftCleanRoomSpecFromSignals,
  type SigningKeyPair,
  signHandoff,
  verifyHandoff,
} from "@featureracer/handoff";
import {
  computePolicyDigest,
  evaluateApproval,
  evaluateIntelligenceIntake,
  resolveSourceLicenseRule,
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
  registry.register(new OpenAICompatibleAdapter());
  registry.register(new AnthropicAdapter());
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
    return this.intakeBatchAndDraft([signal], options);
  }

  intakeBatchAndDraft(
    signals: readonly IntelligenceSignal[],
    options?: {
      runId?: string;
      actor?: string;
      specId?: string;
      title?: string;
      targetModule?: string;
      signingKeyPem?: string;
    },
  ): { runId: string; spec: CleanRoomSpec } {
    if (signals.length === 0) {
      throw new Error("At least one intelligence signal is required.");
    }
    const runId = options?.runId ?? createRunId("race");
    const actor = options?.actor ?? "zone-a-intake";
    const intelDigests: string[] = [];

    for (const signal of signals) {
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
          metadata: {
            intelId: signal.intelId,
            code: intakeDecision.code,
            reasons: intakeDecision.reasons,
          },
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
        metadata: {
          intelId: signal.intelId,
          sourceKind: signal.sourceKind,
          ...(signal.trackedSourceId ? { trackedSourceId: signal.trackedSourceId } : {}),
          ...(signal.releaseTag ? { releaseTag: signal.releaseTag } : {}),
        },
      });

      if (signal.trackedSourceId) {
        const trackedSource = this.policy.intake.trackedSources?.find(
          (s) => s.sourceId === signal.trackedSourceId,
        );
        if (trackedSource) {
          const licenseResolution = resolveSourceLicenseRule(this.policy, trackedSource);
          if (licenseResolution.legalEvidenceRequired || this.policy.intake.retainLegalEvidence) {
            this.ledger.append({
              runId,
              stage: "license_evaluated",
              outcome: "allowed",
              actor: "policy-license-governance",
              policyDigest: this.policyDigest,
              inputDigests: [intelDigest],
              outputDigest: digestValue(licenseResolution),
              signingKeyPem: options?.signingKeyPem,
              metadata: {
                ...licenseResolution,
                ...(signal.releaseTag ? { releaseTag: signal.releaseTag } : {}),
              },
            });
          }
        }
      }

      intelDigests.push(intelDigest);
    }

    const spec = draftCleanRoomSpecFromSignals(signals, this.policy, {
      specId: options?.specId,
      title: options?.title,
      targetModule: options?.targetModule,
    });
    const specDigest = digestValue(spec);

    this.ledger.append({
      runId,
      stage: "spec_drafted",
      outcome: "passed",
      actor: "zone-a-synthesizer",
      policyDigest: this.policyDigest,
      inputDigests: intelDigests,
      outputDigest: specDigest,
      signingKeyPem: options?.signingKeyPem,
      metadata: {
        specId: spec.specId,
        targetModule: spec.targetModule,
        sourceCount: signals.length,
      },
    });

    return { runId, spec };
  }

  async runAutomated(input: {
    signals: readonly IntelligenceSignal[];
    targetRepoPath: string;
    signingKeys: SigningKeyPair;
    provider?: ProviderName;
    registry?: AgentRegistry;
    runId?: string;
    targetModule?: string;
  }): Promise<{
    runId: string;
    spec: CleanRoomSpec;
    handoff: SignedHandoff;
    execution: EngineerAndVerifyOutput;
  }> {
    if (this.policy.approvals.mode !== "automated" || this.policy.approvals.requireHumanApproval) {
      throw new Error(
        'Automated execution denied: approvals.mode must be "automated" with requireHumanApproval=false.',
      );
    }
    const { runId, spec } = this.intakeBatchAndDraft(input.signals, {
      runId: input.runId,
      actor: this.policy.approvals.automationPrincipal,
      targetModule: input.targetModule,
      signingKeyPem: input.signingKeys.privateKeyPem,
    });
    const handoff = this.approveAndSign({
      runId,
      spec,
      approval: {
        actor: this.policy.approvals.automationPrincipal,
        actorType: "Automation",
        approvedAt: new Date().toISOString(),
        reason: "Automated standing policy approval",
      },
      privateKeyPem: input.signingKeys.privateKeyPem,
    });
    const execution = await this.engineerAndVerify({
      runId,
      handoff,
      publicKeyPem: input.signingKeys.publicKeyPem,
      targetRepoPath: input.targetRepoPath,
      provider: input.provider,
      registry: input.registry,
    });
    return { runId, spec, handoff, execution };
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
      trackedSources: this.policy.intake.trackedSources,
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
      const adapter = registry.get(provider);
      let agentResult = await registry.execute(provider, {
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
        metadata: { changedFiles: agentResult.changedFiles, attempt: 1 },
      });

      let verificationOut = await verifyWorkspace({
        runId,
        handoff: input.handoff,
        workspacePath: sandbox.workspacePath,
        policy: this.policy,
      });

      const mergedFiles = new Set(agentResult.changedFiles);
      let totalCostUsd = agentResult.estimatedCostUsd;
      let totalDurationMs = agentResult.durationMs;

      // Bounded test-driven self-repair loop for paid coding agents within maxBudgetUsd.
      const maxRepairAttempts = adapter?.isPaid ? 2 : 0;
      for (let attempt = 1; attempt <= maxRepairAttempts; attempt += 1) {
        if (verificationOut.receipt.passed) break;
        const unsafeViolation = verificationOut.receipt.violations.some((v) =>
          /Protected path|forbidden|Secret|competitor|Symlink|escapes/i.test(v),
        );
        if (unsafeViolation) break;

        const repairReq = {
          runId,
          handoff: input.handoff,
          workspacePath: sandbox.workspacePath,
          policy: this.policy,
          timeoutMs: this.policy.agents.timeoutMs,
          repairContext: {
            attempt,
            previousSummary: agentResult.summary,
            failedChecks: verificationOut.receipt.checks
              .filter((c) => !c.passed)
              .map((c) => ({
                command: c.command,
                exitCode: c.exitCode,
                outputSnippet: c.outputSnippet,
              })),
            violations: verificationOut.receipt.violations,
          },
        };
        const nextCost = adapter ? adapter.estimateCostUsd(repairReq) : 0;
        if (totalCostUsd + nextCost > this.policy.agents.maxBudgetUsd) break;

        const repairResult = await registry.execute(provider, repairReq);
        for (const changed of repairResult.changedFiles) {
          mergedFiles.add(changed);
        }
        totalCostUsd += repairResult.estimatedCostUsd;
        totalDurationMs += repairResult.durationMs;
        agentResult = {
          ...repairResult,
          changedFiles: [...mergedFiles],
          estimatedCostUsd: totalCostUsd,
          durationMs: totalDurationMs,
        };

        this.ledger.append({
          runId,
          stage: "agent_executed",
          outcome: "passed",
          actor: `${agentResult.provider}:${agentResult.model}`,
          policyDigest: this.policyDigest,
          inputDigests: [verification.specDigest, agentResult.promptDigest],
          outputDigest: digestValue(agentResult),
          metadata: { changedFiles: agentResult.changedFiles, attempt: attempt + 1, repair: true },
        });

        verificationOut = await verifyWorkspace({
          runId,
          handoff: input.handoff,
          workspacePath: sandbox.workspacePath,
          policy: this.policy,
        });
      }

      const { receipt, patchText } = verificationOut;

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
