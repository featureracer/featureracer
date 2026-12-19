export type SourceKind =
  | "synthetic_fixture"
  | "internal_prd"
  | "customer_feedback"
  | "public_docs"
  | "live_web_scrape"
  | "competitor_source_code";

export type ProviderName = "synthetic" | "openai-compatible" | "anthropic" | "external-cli";

export type LicenseClass = "permissive_oss" | "copyleft_oss" | "proprietary_or_other" | "unknown";

export type LicensePolicyMode = "always_clean_room" | "license_aware";

export type IngestionMode = "public_behavioral_only" | "licensed_oss_reference";

export type TrackedProductSource = {
  sourceId: string;
  label: string;
  repoOrProductUrl: string;
  licenseClass: LicenseClass;
  spdxLicense?: string;
  ingestionMode: IngestionMode;
  enabled: boolean;
  publicDocsUrls?: string[];
};

export type ApprovalMode = "automated" | "approval_required";

export type FeatureFlags = {
  liveCompetitorMonitoring: boolean;
  sourceCodeResearch: boolean;
  paidModelCalls: boolean;
  productionRepoWrites: boolean;
  externalCliAgents: boolean;
};

export type PrAutomationPolicy = {
  autoReview: boolean;
  autoFix: boolean;
  autoApprove: boolean;
  autoMerge: boolean;
  mergeMethod: "squash" | "merge" | "rebase";
  maxFixAttempts: number;
};

export type IssueHandoffPolicy = {
  mode: "builtin" | "github_issue";
  labels?: string[];
  peerBotMention?: string;
  trustedPeerBotLogins?: string[];
};

export type StackLanguage = "rust" | "go" | "zig" | "typescript" | "javascript" | "python";

export type TargetFormFactor = "cli" | "tui" | "server" | "desktop" | "library" | "web" | "mobile";

export type MobileFramework = "react_native" | "native_swift_kotlin" | "flutter";

export type TargetProjectPolicy = {
  stackResolutionMode: "explicit" | "infer_if_empty";
  primaryLanguage?: StackLanguage;
  languagePreference: StackLanguage[];
  formFactors?: TargetFormFactor[];
  mobileFramework?: MobileFramework;
  containerized: boolean;
  basicRequirements?: string[];
  moduleDir?: string;
  autoBootstrapEmptyRepo: boolean;
};

export type FeatureRacerPolicy = {
  schemaVersion: "1.0.0";
  features: FeatureFlags;
  intake: {
    licensePolicyMode: LicensePolicyMode;
    retainLegalEvidence: boolean;
    allowedSourceKinds: SourceKind[];
    maxSignalBytes: number;
    trackedSources?: TrackedProductSource[];
    redactedTerms?: string[];
    llmSpecNormalizer?: boolean;
  };
  approvals: {
    mode: ApprovalMode;
    requireHumanApproval: boolean;
    automationPrincipal: string;
    allowedApprovers: string[];
    handoffTtlSeconds: number;
    trustedKeyIds: string[];
  };
  agents: {
    allowedProviders: ProviderName[];
    maxBudgetUsd: number;
    allowedCliBinaries: string[];
    timeoutMs: number;
  };
  verification: {
    maxChangedFiles: number;
    maxDiffBytes: number;
    forbiddenPathPrefixes: string[];
    requiredChecks: string[][];
    e2eChecks?: string[][];
    requireTestsInPatch?: boolean;
    forbidPlaceholders?: boolean;
    checkTimeoutMs: number;
  };
  github: {
    allowedRepos: string[];
    draftPrOnly: boolean;
    botMention: string;
    maxCommentBytes: number;
    prAutomation?: PrAutomationPolicy;
    issueHandoff?: IssueHandoffPolicy;
  };
  targetProject?: TargetProjectPolicy;
};

export type IntelligenceSignal = {
  schemaVersion: "1.0.0";
  intelId: string;
  sourceKind: SourceKind;
  sourceLabel: string;
  trackedSourceId?: string;
  releaseTag?: string;
  collectedAt: string;
  title: string;
  problemStatement: string;
  desiredCapabilities: string[];
  targetModuleHint?: string;
  constraints?: string[];
};

export type CleanRoomProvenanceRef = {
  intelId: string;
  intelDigest: string;
  sourceKind: SourceKind;
  synthesizedAt: string;
  promptDigest: string;
};

export type CleanRoomSpec = {
  schemaVersion: "1.0.0";
  specId: string;
  title: string;
  summary: string;
  behavioralRequirements: string[];
  acceptanceCriteria: string[];
  nonGoals: string[];
  targetModule: string;
  testContract: string[];
  provenanceRef: CleanRoomProvenanceRef;
  provenanceRefs?: CleanRoomProvenanceRef[];
};

export type ApprovalRecord = {
  actor: string;
  actorType: "User" | "Automation";
  approvedAt: string;
  reason?: string;
};

export type SignedHandoff = {
  schemaVersion: "1.0.0";
  handoffId: string;
  issuedAt: string;
  expiresAt: string;
  policyDigest: string;
  specDigest: string;
  payloadDigest: string;
  keyId: string;
  algorithm: "ed25519";
  signature: string;
  approval: ApprovalRecord;
  spec: CleanRoomSpec;
};

export type AgentResult = {
  schemaVersion: "1.0.0";
  runId: string;
  handoffId: string;
  specDigest: string;
  provider: ProviderName;
  model: string;
  promptDigest: string;
  summary: string;
  changedFiles: string[];
  estimatedCostUsd: number;
  durationMs: number;
  completedAt: string;
};

export type ChangedFileEntry = {
  path: string;
  status: "added" | "modified" | "deleted" | "renamed";
  bytes: number;
};

export type CheckExecution = {
  command: string[];
  exitCode: number;
  passed: boolean;
  durationMs: number;
  outputSnippet: string;
};

export type VerificationReceipt = {
  schemaVersion: "1.0.0";
  runId: string;
  handoffId: string;
  policyDigest: string;
  specDigest: string;
  patchDigest: string;
  passed: boolean;
  changedFiles: ChangedFileEntry[];
  diffBytes: number;
  checks: CheckExecution[];
  violations: string[];
  verifiedAt: string;
};

export type ProvenanceStage =
  | "intel_ingested"
  | "license_evaluated"
  | "spec_drafted"
  | "spec_approved"
  | "spec_rejected"
  | "handoff_signed"
  | "handoff_verified"
  | "clean_room_qa"
  | "agent_executed"
  | "patch_verified"
  | "publish_completed";

export type ProvenanceOutcome = "allowed" | "denied" | "passed" | "failed";

export type ProvenanceEntry = {
  schemaVersion: "1.0.0";
  seq: number;
  runId: string;
  stage: ProvenanceStage;
  outcome: ProvenanceOutcome;
  actor: string;
  timestamp: string;
  policyDigest: string;
  inputDigests: string[];
  outputDigest: string;
  prevHash: string;
  entryHash: string;
  keyId?: string;
  signature?: string;
  metadata?: Record<string, unknown>;
};

export type CleanRoomMessageDirection = "zone_b_to_a_question" | "zone_a_to_b_answer";

export type CleanRoomSenderRole = "zone_a_analyst" | "zone_b_orchestrator";

export type CleanRoomMessage = {
  schemaVersion: "1.0.0";
  messageId: string;
  handoffId: string;
  direction: CleanRoomMessageDirection;
  senderRole: CleanRoomSenderRole;
  body: string;
  inReplyTo?: string;
  sentAt: string;
  policyDigest: string;
  bodyDigest: string;
  keyId: string;
  algorithm: "ed25519";
  signature: string;
};

export type SchemaName =
  | "policy"
  | "intelligence-signal"
  | "clean-room-spec"
  | "clean-room-message"
  | "signed-handoff"
  | "agent-result"
  | "verification-receipt"
  | "provenance-entry";

export type TaintFinding = {
  kind: "secret" | "clean_room_taint" | "unsafe_char";
  rule: string;
  path: string;
  preview: string;
};

export type PolicyDecision = {
  allowed: boolean;
  code: string;
  reasons: string[];
  policyDigest: string;
};
