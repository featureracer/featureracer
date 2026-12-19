import {
  type AgentResult,
  type CleanRoomMessage,
  type CleanRoomSpec,
  digestValue,
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  type ProviderName,
  type SignedHandoff,
  sanitizeForDisplay,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  sha256Hex,
  type VerificationReceipt,
} from "@featureracer/core";
import { sendCleanRoomMessage, verifyHandoff } from "@featureracer/handoff";
import {
  computePolicyDigest,
  resolveTargetStack,
  routeTargetModuleForSignal,
} from "@featureracer/policy";
import { buildProvenanceManifest, ProvenanceLedger } from "@featureracer/provenance";
import { FeatureRacerPipeline } from "@featureracer/runner";
import type { GitHubTransport } from "./client.ts";
import { publishBranchFromPatch } from "./git-publish.ts";
import { renderDraftPrBody, renderSpecIssueBody, SPEC_ISSUE_MARKER_PREFIX } from "./render.ts";

const MAX_PACKET_BASE64_BYTES = 196_000;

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
  patchText: string;
  patchTextDigest: string;
};

export function runIntakePhase(input: {
  ctx: ActionContext;
  policy: FeatureRacerPolicy;
  signal?: IntelligenceSignal;
  signals?: readonly IntelligenceSignal[];
}): string {
  const batch =
    input.signals && input.signals.length > 0 ? input.signals : input.signal ? [input.signal] : [];
  const pipeline = new FeatureRacerPipeline({ policy: input.policy });
  const { runId, spec } = pipeline.intakeBatchAndDraft(batch, { actor: input.ctx.actor });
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
  const isAutomated =
    input.policy.approvals.mode === "automated" &&
    !input.policy.approvals.requireHumanApproval &&
    input.actorType !== "User";
  const actorType: "User" | "Automation" = isAutomated ? "Automation" : "User";
  const approvalActor = isAutomated ? input.policy.approvals.automationPrincipal : input.ctx.actor;
  const triggerNote =
    isAutomated && input.ctx.actor !== approvalActor ? `triggeredBy=${input.ctx.actor}` : undefined;
  const reason = [input.reason?.trim(), triggerNote].filter(Boolean).join("; ") || undefined;

  const pipeline = new FeatureRacerPipeline({ policy: input.policy });
  const handoff = pipeline.approveAndSign({
    runId: parsed.pipelineRunId,
    spec: parsed.spec,
    approval: {
      actor: approvalActor,
      actorType,
      approvedAt: new Date().toISOString(),
      ...(reason ? { reason } : {}),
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
    patchText: result.patchText,
    patchTextDigest: sha256Hex(result.patchText),
  };
  return encodeActionPacket(out);
}

export async function runPublishPhase(input: {
  ctx: ActionContext;
  policy: FeatureRacerPolicy;
  verificationPacket: string;
  transport: GitHubTransport;
  publicKeyPem?: string;
  targetRepoPath?: string;
  githubToken?: string;
  publishBranch?: (args: {
    head: string;
    base: string;
    commitMessage: string;
    patchText: string;
  }) => void | Promise<void>;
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
  if (
    typeof parsed.patchText !== "string" ||
    typeof parsed.patchTextDigest !== "string" ||
    sha256Hex(parsed.patchText) !== parsed.patchTextDigest
  ) {
    throw new Error("Publish patchDigest mismatch: verified patch differs from packet digest.");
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

  const headBranch = `featureracer/${parsed.pipelineRunId}`;
  const prTitle = `feat: ${parsed.handoff.spec.title}`;

  if (input.transport.mode === "live") {
    if (input.publishBranch) {
      await input.publishBranch({
        head: headBranch,
        base: input.ctx.defaultBranch,
        commitMessage: prTitle,
        patchText: parsed.patchText,
      });
    } else if (input.targetRepoPath && input.githubToken) {
      publishBranchFromPatch({
        targetRepoPath: input.targetRepoPath,
        repository: input.ctx.repository,
        baseBranch: input.ctx.defaultBranch,
        headBranch,
        commitMessage: prTitle,
        patchText: parsed.patchText,
        expectedPatchDigest: parsed.receipt.patchDigest,
        policy: input.policy,
        githubToken: input.githubToken,
      });
    } else {
      throw new Error(
        "Live publish requires either publishBranch callback or targetRepoPath with githubToken.",
      );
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
    title: prTitle,
    head: headBranch,
    base: input.ctx.defaultBranch,
    body,
    draft: true,
  });
}

export async function runPublishSpecPhase(input: {
  ctx: ActionContext;
  policy: FeatureRacerPolicy;
  handoffPacket: string;
  transport: GitHubTransport;
  publicKeyPem: string;
}): Promise<{
  number: number;
  url: string;
  specId: string;
  deduplicated: boolean;
  dryRun: boolean;
}> {
  const parsed = decodeActionPacket<HandoffPacket>(input.handoffPacket);
  const expectedBinding = computeActionBinding(input.ctx, input.policy);
  if (parsed.binding !== expectedBinding) {
    throw new Error("Stale or cross-run handoff packet binding.");
  }

  const handoffCheck = verifyHandoff({
    handoff: parsed.handoff,
    publicKeyPem: input.publicKeyPem,
    expectedPolicyDigest: computePolicyDigest(input.policy),
    trustedKeyIds: input.policy.approvals.trustedKeyIds,
    trackedSources: input.policy.intake.trackedSources,
  });
  if (!handoffCheck.ok) {
    throw new Error(`Publish-spec handoff verification failed: ${handoffCheck.errors.join("; ")}`);
  }

  const specId = parsed.handoff.spec.specId;
  const specMarker = `\`${specId}\``;
  const openIssues = await input.transport.listOpenIssues(input.ctx.repository);
  const existing = openIssues.find((issue) => issue.body.includes(specMarker));
  if (existing) {
    return {
      number: existing.number,
      url: existing.url,
      specId,
      deduplicated: true,
      dryRun: input.transport.mode === "dry_run",
    };
  }

  const rendered = renderSpecIssueBody(parsed.handoff, {
    maxBytes: input.policy.github.maxCommentBytes,
    trackedSources: input.policy.intake.trackedSources,
    peerBotMention: input.policy.github.issueHandoff?.peerBotMention,
  });
  const labels = input.policy.github.issueHandoff?.labels ?? ["enhancement", "spec:clean-room"];
  const created = await input.transport.createIssue({
    repository: input.ctx.repository,
    title: rendered.title,
    body: rendered.body,
    labels,
  });
  return {
    number: created.number,
    url: created.url,
    specId,
    deduplicated: false,
    dryRun: created.dryRun,
  };
}

export function extractSpecFromIssueBody(issueBody: string): SignedHandoff | null {
  const start = issueBody.indexOf(SPEC_ISSUE_MARKER_PREFIX);
  if (start === -1) return null;
  const payloadStart = start + SPEC_ISSUE_MARKER_PREFIX.length;
  const end = issueBody.indexOf("-->", payloadStart);
  if (end === -1) return null;
  const encoded = issueBody.slice(payloadStart, end).trim();
  if (!encoded || !/^[A-Za-z0-9_-]+$/.test(encoded)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as unknown;
    if (!parsed || typeof parsed !== "object" || !("spec" in parsed)) {
      return null;
    }
    return parsed as SignedHandoff;
  } catch {
    return null;
  }
}

export function buildSignalFromSignedSpecIssue(input: {
  issueBody: string;
  issueNumber?: number;
  publicKeyPem?: string;
  policy: FeatureRacerPolicy;
  targetRepoPath?: string;
}): IntelligenceSignal {
  const handoff = extractSpecFromIssueBody(input.issueBody);
  if (!handoff) {
    throw new Error("Issue body does not contain a valid signed specification envelope.");
  }
  if (input.publicKeyPem) {
    const check = verifyHandoff({
      handoff,
      publicKeyPem: input.publicKeyPem,
      trustedKeyIds: input.policy.approvals.trustedKeyIds,
      trackedSources: input.policy.intake.trackedSources,
      now: handoff.issuedAt,
    });
    if (!check.ok) {
      throw new Error(`Signed spec issue verification failed: ${check.errors.join("; ")}`);
    }
  }

  let targetModuleHint = handoff.spec.targetModule;
  const constraints: string[] = [];
  if (input.targetRepoPath) {
    const stack = resolveTargetStack({
      policy: input.policy,
      targetRepoPath: input.targetRepoPath,
      upstreamHints: [handoff.spec.title, ...handoff.spec.behavioralRequirements],
    });
    const routed = routeTargetModuleForSignal({
      title: handoff.spec.title,
      capabilities: handoff.spec.behavioralRequirements,
      stack,
    });
    if (routed.surface === "mobile") {
      targetModuleHint = routed.primaryModule;
    }
    if (routed.companionFiles.length > 0) {
      constraints.push(`Wire into ${routed.companionFiles.join(", ")} with deterministic tests`);
    }
  }
  if (input.issueNumber && Number.isInteger(input.issueNumber) && input.issueNumber > 0) {
    constraints.push(`Closes #${input.issueNumber}`);
  }

  const baseIntelId = handoff.spec.specId.startsWith("spec-")
    ? `intel-${handoff.spec.specId.slice("spec-".length)}`
    : `intel-${handoff.spec.specId}`;
  const intelId = baseIntelId.slice(0, 63).replace(/-+$/g, "");

  return {
    schemaVersion: "1.0.0",
    intelId,
    sourceKind: "internal_prd",
    sourceLabel: "signed-spec-issue",
    collectedAt: new Date().toISOString(),
    title: handoff.spec.title.slice(0, 140),
    problemStatement: handoff.spec.summary.slice(0, 2000),
    desiredCapabilities: handoff.spec.behavioralRequirements.slice(0, 20),
    targetModuleHint,
    ...(constraints.length > 0 ? { constraints } : {}),
  };
}

const QUESTION_STOPWORDS = new Set([
  "what",
  "when",
  "where",
  "which",
  "does",
  "should",
  "would",
  "could",
  "that",
  "this",
  "with",
  "from",
  "have",
  "into",
  "about",
  "there",
  "their",
  "spec",
  "need",
  "want",
  "will",
]);

export function respondToCleanRoomQuestion(input: {
  policy: FeatureRacerPolicy;
  spec: CleanRoomSpec;
  handoffId?: string;
  question: string;
  questionAuthor: string;
  privateKeyPem?: string;
}): { body: string; signedMessage?: CleanRoomMessage } {
  const qSecrets = scanSecrets(input.question);
  if (qSecrets.length > 0) {
    throw new Error(`Clean-room Q&A blocked secret in question (${qSecrets[0]?.rule}).`);
  }
  const qTaint = scanCleanRoomTaint(input.question);
  if (qTaint.length > 0) {
    throw new Error(
      `Clean-room Q&A blocked disallowed content in question (${qTaint.map((t) => t.rule).join(", ")}).`,
    );
  }
  const qMentions = scanDownstreamMentions(input.question, input.policy.intake.trackedSources);
  if (qMentions.length > 0) {
    throw new Error(
      `Clean-room Q&A blocked external reference in question (${qMentions.map((m) => m.rule).join(", ")}).`,
    );
  }

  const keywords = input.question
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 4 && !QUESTION_STOPWORDS.has(w));

  const candidates: string[] = [
    ...input.spec.behavioralRequirements.map((r) => `Requirement: ${r}`),
    ...input.spec.acceptanceCriteria.map((a) => `Acceptance: ${a}`),
    ...input.spec.nonGoals.map((n) => `Non-goal: ${n}`),
    ...input.spec.testContract.map((t) => `Verification: ${t}`),
  ];

  const matched =
    keywords.length > 0
      ? candidates.filter((line) => {
          const lower = line.toLowerCase();
          return keywords.some((kw) => lower.includes(kw));
        })
      : [];

  const selected = (matched.length > 0 ? matched : candidates).slice(0, 6);
  const answerLines = [
    `Behavioral clarification for \`${input.spec.specId}\` (target module: \`${input.spec.targetModule}\`):`,
    "",
    input.spec.summary.trim(),
    "",
    ...selected.map((line) => `- ${line}`),
  ];
  const answerBody = sanitizeForDisplay(answerLines.join("\n")).slice(0, 1800).trim();

  let signedMessage: CleanRoomMessage | undefined;
  if (input.privateKeyPem && input.handoffId) {
    signedMessage = sendCleanRoomMessage({
      handoffId: input.handoffId,
      direction: "zone_a_to_b_answer",
      senderRole: "zone_a_analyst",
      body: answerBody,
      policy: input.policy,
      privateKeyPem: input.privateKeyPem,
    });
  } else {
    const aSecrets = scanSecrets(answerBody);
    const aTaint = scanCleanRoomTaint(answerBody);
    const aMentions = scanDownstreamMentions(answerBody, input.policy.intake.trackedSources);
    if (aSecrets.length > 0 || aTaint.length > 0 || aMentions.length > 0) {
      throw new Error(
        `Clean-room Q&A blocked unsafe answer (${[...aSecrets, ...aTaint, ...aMentions].map((f) => f.rule).join(", ")}).`,
      );
    }
  }

  const header = `### Clean-Room Clarification (\`${input.spec.specId}\`)\n\nIn response to \`${input.questionAuthor}\`:`;
  const footer = signedMessage ? `\n\n_Signed message ID: \`${signedMessage.messageId}\`_` : "";
  const formatted = sanitizeForDisplay(`${header}\n\n${answerBody}${footer}`);

  return signedMessage ? { body: formatted, signedMessage } : { body: formatted };
}
