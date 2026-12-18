import {
  type ApprovalRecord,
  type CleanRoomSpec,
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  type ProviderName,
  sanitizeForDisplay,
} from "@featureracer/core";
import {
  DryRunGitHubTransport,
  type GitHubTransport,
  type IssueCommentEvent,
  parseBotCommand,
  renderDraftPrBody,
  renderProposalComment,
  renderRejectionComment,
} from "@featureracer/github";
import type { SigningKeyPair } from "@featureracer/handoff";
import { evaluateApproval } from "@featureracer/policy";
import { buildProvenanceManifest, ProvenanceLedger } from "@featureracer/provenance";
import { FeatureRacerPipeline } from "@featureracer/runner";

export type BotHandleResult = {
  handled: boolean;
  action?: string;
  status:
    | "ignored"
    | "proposed"
    | "approved_and_drafted"
    | "rejected"
    | "denied"
    | "status"
    | "error";
  runId?: string;
  commentUrl?: string;
  prUrl?: string;
  reasons?: string[];
};

type DraftRecord = {
  runId: string;
  spec: CleanRoomSpec;
};

export class GitHubBotHandler {
  readonly policy: FeatureRacerPolicy;
  readonly pipeline: FeatureRacerPipeline;
  readonly transport: GitHubTransport;
  private readonly signals: ReadonlyMap<string, IntelligenceSignal>;
  private readonly targetRepoPath: string;
  private readonly signingKeys: SigningKeyPair;
  private readonly provider: ProviderName;
  private readonly drafts = new Map<string, DraftRecord>();

  constructor(options: {
    policy: FeatureRacerPolicy;
    signals: ReadonlyMap<string, IntelligenceSignal>;
    targetRepoPath: string;
    signingKeys: SigningKeyPair;
    transport?: GitHubTransport;
    ledger?: ProvenanceLedger;
    provider?: ProviderName;
  }) {
    this.policy = options.policy;
    this.signals = options.signals;
    this.targetRepoPath = options.targetRepoPath;
    this.signingKeys = options.signingKeys;
    this.provider = options.provider ?? "synthetic";
    this.transport = options.transport ?? new DryRunGitHubTransport(options.policy);
    this.pipeline = new FeatureRacerPipeline({
      policy: options.policy,
      ledger: options.ledger ?? new ProvenanceLedger(),
    });
  }

  private async executeAndPublishDraft(input: {
    action: string;
    targetId: string;
    draft: DraftRecord;
    approval: ApprovalRecord;
    repository: string;
    defaultBranch: string;
    issueNumber: number;
  }): Promise<BotHandleResult> {
    const approvalDecision = evaluateApproval(
      this.policy,
      input.approval.actor,
      input.approval.actorType,
      input.draft.spec,
    );
    if (!approvalDecision.allowed) {
      return {
        handled: true,
        action: input.action,
        status: "denied",
        runId: input.draft.runId,
        reasons: approvalDecision.reasons,
      };
    }

    const handoff = this.pipeline.approveAndSign({
      runId: input.draft.runId,
      spec: input.draft.spec,
      approval: input.approval,
      privateKeyPem: this.signingKeys.privateKeyPem,
    });

    const execution = await this.pipeline.engineerAndVerify({
      runId: input.draft.runId,
      handoff,
      publicKeyPem: this.signingKeys.publicKeyPem,
      targetRepoPath: this.targetRepoPath,
      provider: this.provider,
    });

    if (!execution.verificationReceipt.passed) {
      return {
        handled: true,
        action: input.action,
        status: "error",
        runId: input.draft.runId,
        reasons: execution.verificationReceipt.violations,
      };
    }

    const manifest = buildProvenanceManifest(this.pipeline.ledger.all(), input.draft.runId);
    const prBody = renderDraftPrBody({
      handoff,
      agentResult: execution.agentResult,
      receipt: execution.verificationReceipt,
      manifest,
      maxBytes: this.policy.github.maxCommentBytes,
      trackedSources: this.policy.intake.trackedSources,
    });

    const pr = await this.transport.createDraftPullRequest({
      repository: input.repository,
      title: `feat: ${input.draft.spec.title}`,
      head: `featureracer/${input.draft.runId}`,
      base: input.defaultBranch,
      body: prBody,
      draft: true,
    });

    const comment = await this.transport.postComment({
      repository: input.repository,
      issueNumber: input.issueNumber,
      body: `Verified implementation for \`${input.targetId}\` (run \`${input.draft.runId}\`, mode \`${this.policy.approvals.mode}\`). Draft PR: ${pr.url}`,
    });

    this.pipeline.ledger.append({
      runId: input.draft.runId,
      stage: "publish_completed",
      outcome: "passed",
      actor: input.approval.actor,
      policyDigest: this.pipeline.policyDigest,
      inputDigests: [execution.verificationReceipt.patchDigest],
      outputDigest: execution.verificationReceipt.patchDigest,
      signingKeyPem: this.signingKeys.privateKeyPem,
      metadata: { prUrl: pr.url, dryRun: pr.dryRun },
    });

    return {
      handled: true,
      action: input.action,
      status: "approved_and_drafted",
      runId: input.draft.runId,
      prUrl: pr.url,
      commentUrl: comment.url,
    };
  }

  async handleIssueComment(event: IssueCommentEvent): Promise<BotHandleResult> {
    const command = parseBotCommand(event, this.policy.github.botMention);
    if (!command) {
      return { handled: false, status: "ignored" };
    }

    if (!this.policy.github.allowedRepos.includes(command.repository)) {
      return {
        handled: true,
        action: command.action,
        status: "denied",
        reasons: [`Repository "${command.repository}" is not allowlisted.`],
      };
    }

    const defaultBranch = event.repository?.default_branch ?? "main";

    if (command.action === "propose" || command.action === "race") {
      const signal = this.signals.get(command.targetId);
      if (!signal) {
        return {
          handled: true,
          action: command.action,
          status: "error",
          reasons: [`Unknown intelligence ID "${command.targetId}".`],
        };
      }

      try {
        const drafted = this.pipeline.intakeAndDraft(signal, {
          actor: command.actor,
          signingKeyPem: this.signingKeys.privateKeyPem,
        });
        this.drafts.set(command.targetId, drafted);

        if (
          this.policy.approvals.mode === "automated" &&
          !this.policy.approvals.requireHumanApproval
        ) {
          return this.executeAndPublishDraft({
            action: command.action,
            targetId: command.targetId,
            draft: drafted,
            approval: {
              actor: this.policy.approvals.automationPrincipal,
              actorType: "Automation",
              approvedAt: new Date().toISOString(),
              reason: `Automated workflow triggered by ${command.actor} (${command.action})`,
            },
            repository: command.repository,
            defaultBranch,
            issueNumber: command.issueNumber,
          });
        }

        const body = renderProposalComment({
          spec: drafted.spec,
          policyDigest: this.pipeline.policyDigest,
          botMention: this.policy.github.botMention,
          maxBytes: this.policy.github.maxCommentBytes,
          trackedSources: this.policy.intake.trackedSources,
        });
        const posted = await this.transport.postComment({
          repository: command.repository,
          issueNumber: command.issueNumber,
          body,
        });
        return {
          handled: true,
          action: command.action,
          status: "proposed",
          runId: drafted.runId,
          commentUrl: posted.url,
        };
      } catch (err) {
        return {
          handled: true,
          action: command.action,
          status: "denied",
          reasons: [sanitizeForDisplay((err as Error).message)],
        };
      }
    }

    if (command.action === "reject") {
      const draft = this.drafts.get(command.targetId);
      if (!this.policy.approvals.allowedApprovers.includes(command.actor)) {
        return {
          handled: true,
          action: "reject",
          status: "denied",
          reasons: [`Actor "${command.actor}" is not authorized to reject specs.`],
        };
      }
      if (draft) {
        this.pipeline.ledger.append({
          runId: draft.runId,
          stage: "spec_rejected",
          outcome: "denied",
          actor: command.actor,
          policyDigest: this.pipeline.policyDigest,
          inputDigests: [draft.spec.provenanceRef.intelDigest],
          outputDigest: draft.spec.provenanceRef.intelDigest,
          signingKeyPem: this.signingKeys.privateKeyPem,
          metadata: { reason: command.reason ?? "Rejected by maintainer" },
        });
        this.drafts.delete(command.targetId);
      }
      const posted = await this.transport.postComment({
        repository: command.repository,
        issueNumber: command.issueNumber,
        body: renderRejectionComment({
          targetId: command.targetId,
          actor: command.actor,
          reason: command.reason ?? "Rejected by maintainer",
          maxBytes: this.policy.github.maxCommentBytes,
        }),
      });
      return {
        handled: true,
        action: "reject",
        status: "rejected",
        runId: draft?.runId,
        commentUrl: posted.url,
      };
    }

    if (command.action === "approve") {
      let draft = this.drafts.get(command.targetId);
      if (!draft) {
        const signal = this.signals.get(command.targetId);
        if (!signal) {
          return {
            handled: true,
            action: "approve",
            status: "error",
            reasons: [`No drafted spec or intelligence signal found for "${command.targetId}".`],
          };
        }
        try {
          draft = this.pipeline.intakeAndDraft(signal, {
            actor: command.actor,
            signingKeyPem: this.signingKeys.privateKeyPem,
          });
          this.drafts.set(command.targetId, draft);
        } catch (err) {
          return {
            handled: true,
            action: "approve",
            status: "denied",
            reasons: [sanitizeForDisplay((err as Error).message)],
          };
        }
      }

      return this.executeAndPublishDraft({
        action: "approve",
        targetId: command.targetId,
        draft,
        approval: {
          actor: command.actor,
          actorType: "User",
          approvedAt: new Date().toISOString(),
          ...(command.reason ? { reason: command.reason } : {}),
        },
        repository: command.repository,
        defaultBranch,
        issueNumber: command.issueNumber,
      });
    }

    const existing = this.drafts.get(command.targetId);
    const body = existing
      ? `Status for \`${command.targetId}\`: drafted as \`${existing.spec.specId}\` (run \`${existing.runId}\`).`
      : `Status for \`${command.targetId}\`: no active draft.`;
    const posted = await this.transport.postComment({
      repository: command.repository,
      issueNumber: command.issueNumber,
      body,
    });
    return {
      handled: true,
      action: command.action,
      status: "status",
      runId: existing?.runId,
      commentUrl: posted.url,
    };
  }
}
