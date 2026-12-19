import { appendFileSync, readFileSync } from "node:fs";
import {
  type IntelligenceSignal,
  type ProviderName,
  sanitizeForDisplay,
  scanSecrets,
} from "@featureracer/core";
import {
  type ActionContext,
  buildSignalFromIssue,
  buildSignalFromSignedSpecIssue,
  classifyIssueReport,
  DryRunGitHubTransport,
  extractSpecFromIssueBody,
  fetchPublicReleaseSignals,
  loadOpaqueUpstreamState,
  normalizeSignalWithLlm,
  parseBotCommand,
  RestGitHubTransport,
  respondToCleanRoomQuestion,
  reviewOpenPullRequests,
  runEngineerAndVerifyPhase,
  runIntakePhase,
  runPublishPhase,
  runPublishSpecPhase,
  runSignPhase,
  saveOpaqueUpstreamState,
  withScopedAppToken,
} from "@featureracer/github";
import { verifyHandoff } from "@featureracer/handoff";
import { DEFAULT_POLICY, loadPolicyFromFile, parsePolicy } from "@featureracer/policy";

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable ${name}.`);
  }
  return value;
}

function optionalInput(name: string): string | undefined {
  const upper = name.toUpperCase();
  const hyphenKey = `INPUT_${upper}`;
  if (process.env[hyphenKey]) return process.env[hyphenKey];
  const underscoreKey = `INPUT_${upper.replace(/-/g, "_")}`;
  if (process.env[underscoreKey]) return process.env[underscoreKey];
  return undefined;
}

function requiredInput(name: string): string {
  const value = optionalInput(name);
  if (!value) {
    throw new Error(`Missing required action input "${name}".`);
  }
  return value;
}

function buildSignalFromDispatch(ctx: ActionContext): IntelligenceSignal {
  const title = requiredInput("capability-title").trim();
  const targetModule = requiredInput("target-module").trim();
  const problemRaw = (optionalInput("capability-problem") || "").trim();
  const problemStatement =
    problemRaw.length >= 10
      ? problemRaw
      : `Implement ${title} cleanly inside ${targetModule} with deterministic unit tests.`;
  const itemsRaw = (optionalInput("capability-items") || "").trim();
  const parsedItems = itemsRaw
    .split(/\||\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 3);
  const desiredCapabilities =
    parsedItems.length > 0
      ? parsedItems
      : [`Implement ${title} with validation and full node:test coverage`];

  const safeRunId =
    ctx.runId
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "")
      .slice(0, 16) || "dispatch";
  const slug =
    title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || "capability";
  const intelId = `intel-${slug}-${safeRunId}`.slice(0, 63).replace(/-+$/g, "");

  return {
    schemaVersion: "1.0.0",
    intelId,
    sourceKind: "internal_prd",
    sourceLabel: "workflow-dispatch",
    collectedAt: new Date().toISOString(),
    title: title.slice(0, 140),
    problemStatement: problemStatement.slice(0, 2000),
    desiredCapabilities: desiredCapabilities.slice(0, 20),
    targetModuleHint: targetModule,
  };
}

function decodeJsonOrBase64(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return JSON.parse(trimmed);
  }
  const decoded = Buffer.from(trimmed.replace(/\s+/g, ""), "base64").toString("utf8");
  return JSON.parse(decoded);
}

function decodePemOrBase64(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.includes("-----BEGIN ")) {
    return trimmed;
  }
  return Buffer.from(trimmed.replace(/\s+/g, ""), "base64").toString("utf8").trim();
}

function toSignalArray(raw: unknown): IntelligenceSignal[] {
  if (Array.isArray(raw)) {
    if (raw.length === 0) {
      throw new Error("Signal array input must contain at least one signal.");
    }
    return raw as IntelligenceSignal[];
  }
  return [raw as IntelligenceSignal];
}

async function runAction(): Promise<void> {
  const phase = requiredInput("phase");
  if (requiredEnv("GITHUB_RUN_ATTEMPT") !== "1") {
    throw new Error("Refusing re-run attempt (GITHUB_RUN_ATTEMPT must be 1).");
  }

  const event = JSON.parse(readFileSync(requiredEnv("GITHUB_EVENT_PATH"), "utf8")) as {
    repository?: { default_branch?: string };
  };
  const ctx: ActionContext = {
    repository: requiredEnv("GITHUB_REPOSITORY"),
    runId: requiredEnv("GITHUB_RUN_ID"),
    actor: requiredEnv("GITHUB_ACTOR"),
    defaultBranch: event.repository?.default_branch ?? "main",
  };

  const policyJsonInput = optionalInput("policy-json");
  const policyPath = optionalInput("policy-path");
  const policy = policyJsonInput
    ? parsePolicy(decodeJsonOrBase64(policyJsonInput)).policy
    : policyPath
      ? loadPolicyFromFile(policyPath).policy
      : structuredClone(DEFAULT_POLICY);
  const outputPath = requiredEnv("GITHUB_OUTPUT");

  if (phase === "intake") {
    let signals: IntelligenceSignal[];
    const monitorFlag = optionalInput("monitor");
    const signalJson = optionalInput("signal-json");
    const signalPath = optionalInput("signal-path");
    const specIssueBody = optionalInput("spec-issue-body");
    const capabilityTitle = optionalInput("capability-title");
    const targetRepoPath = optionalInput("target-repo") || process.cwd();
    let nextUpstreamState: string | undefined;

    if (monitorFlag === "true") {
      const seenTagsRaw = optionalInput("seen-tags");
      const seenTags = seenTagsRaw
        ? (JSON.parse(seenTagsRaw) as Record<string, string>)
        : undefined;
      const token = optionalInput("github-token");
      const opaqueSeenState = loadOpaqueUpstreamState({
        repository: ctx.repository,
        githubToken: token,
        targetRepoPath,
        seedStateJson: optionalInput("upstream-state-json"),
      });
      const monitored = await fetchPublicReleaseSignals({
        policy,
        seenTags,
        opaqueSeenState,
        targetRepoPath,
        maxReleasesPerRun: 1,
        githubToken: token,
      });
      if (monitored.signals.length === 0) {
        appendFileSync(outputPath, "has_signal=false\npacket=\nnext_upstream_state=\n");
        return;
      }
      signals = monitored.signals;
      nextUpstreamState = JSON.stringify(monitored.nextOpaqueState);
    } else if (specIssueBody) {
      const rawIssueNum = optionalInput("issue-number")?.trim();
      const issueNumber = rawIssueNum ? Number.parseInt(rawIssueNum, 10) : undefined;
      const rawPublicKey = optionalInput("public-key");
      signals = [
        buildSignalFromSignedSpecIssue({
          issueBody: specIssueBody,
          issueNumber:
            issueNumber && Number.isInteger(issueNumber) && issueNumber > 0
              ? issueNumber
              : undefined,
          publicKeyPem: rawPublicKey ? decodePemOrBase64(rawPublicKey) : undefined,
          policy,
          targetRepoPath,
        }),
      ];
    } else if (signalJson) {
      signals = toSignalArray(decodeJsonOrBase64(signalJson));
    } else if (signalPath) {
      signals = toSignalArray(JSON.parse(readFileSync(signalPath, "utf8")));
    } else if (capabilityTitle) {
      signals = [buildSignalFromDispatch(ctx)];
    } else {
      throw new Error(
        'Intake requires one of: monitor="true", spec-issue-body, signal-json, signal-path, or capability-title + target-module.',
      );
    }

    if (policy.intake.llmSpecNormalizer && policy.features.paidModelCalls) {
      const normalized: IntelligenceSignal[] = [];
      for (const sig of signals) {
        if (sig.sourceLabel === "signed-spec-issue") {
          normalized.push(sig);
          continue;
        }
        const out = await normalizeSignalWithLlm({
          signal: sig,
          policy,
          targetRepoPath,
        });
        normalized.push(out.signal);
      }
      signals = normalized;
    }

    const packet = runIntakePhase({ ctx, policy, signals });
    if (nextUpstreamState !== undefined) {
      appendFileSync(
        outputPath,
        `has_signal=true\npacket=${packet}\nnext_upstream_state=${nextUpstreamState}\n`,
      );
    } else {
      appendFileSync(outputPath, `has_signal=true\npacket=${packet}\n`);
    }
    return;
  }

  if (phase === "sign") {
    const actorTypeInput = optionalInput("actor-type");
    const actorType =
      actorTypeInput === "Automation" || actorTypeInput === "User" ? actorTypeInput : undefined;
    const packet = runSignPhase({
      ctx,
      policy,
      intakePacket: requiredInput("packet"),
      privateKeyPem: decodePemOrBase64(requiredInput("signing-key")),
      actorType,
      reason: optionalInput("reason"),
    });
    appendFileSync(outputPath, `packet=${packet}\n`);
    return;
  }

  if (phase === "engineer") {
    const rawProvider = optionalInput("provider") || "synthetic";
    const provider: ProviderName =
      rawProvider === "auto"
        ? policy.features.paidModelCalls &&
          process.env.OPENAI_API_KEY &&
          policy.agents.allowedProviders.includes("openai-compatible")
          ? "openai-compatible"
          : policy.features.paidModelCalls &&
              process.env.ANTHROPIC_API_KEY &&
              policy.agents.allowedProviders.includes("anthropic")
            ? "anthropic"
            : "synthetic"
        : (rawProvider as ProviderName);
    const packet = await runEngineerAndVerifyPhase({
      ctx,
      policy,
      handoffPacket: requiredInput("packet"),
      publicKeyPem: decodePemOrBase64(requiredInput("public-key")),
      targetRepoPath: optionalInput("target-repo") || process.cwd(),
      provider,
    });
    appendFileSync(outputPath, `packet=${packet}\n`);
    return;
  }

  if (phase === "publish") {
    const token = optionalInput("github-token");
    const rawPublicKey = optionalInput("public-key");
    const targetRepoPath = optionalInput("target-repo") || process.cwd();
    const rawAppId = optionalInput("app-id");
    const rawAppKey = optionalInput("app-private-key");

    const runWithTransport = async (
      transport: DryRunGitHubTransport | RestGitHubTransport,
      gitToken?: string,
    ) => {
      const pr = await runPublishPhase({
        ctx,
        policy,
        verificationPacket: requiredInput("packet"),
        transport,
        publicKeyPem: rawPublicKey ? decodePemOrBase64(rawPublicKey) : undefined,
        targetRepoPath,
        githubToken: gitToken,
      });
      const nextStateRaw = optionalInput("next-upstream-state")?.trim();
      if (nextStateRaw && transport.mode === "live" && gitToken) {
        saveOpaqueUpstreamState({
          repository: ctx.repository,
          state: JSON.parse(nextStateRaw) as Record<string, string>,
          githubToken: gitToken,
          targetRepoPath,
        });
      }
      appendFileSync(outputPath, `pr_url=${pr.url}\npr_number=${pr.number}\n`);
    };

    if (policy.features.productionRepoWrites && rawAppId && rawAppKey) {
      const appId = Number.parseInt(rawAppId, 10);
      await withScopedAppToken(
        {
          appId,
          privateKeyPem: decodePemOrBase64(rawAppKey),
          repository: ctx.repository,
          permissions: { pull_requests: "write", contents: token ? "read" : "write" },
        },
        async (appToken) => {
          const transport = new RestGitHubTransport({ policy, token: appToken });
          // Split Git branch push onto workflow github-token when provided so App keeps minimal PR scope.
          if (token) {
            await runWithTransport(transport, token);
          } else {
            await runWithTransport(transport, appToken);
          }
        },
      );
    } else {
      const transport =
        policy.features.productionRepoWrites && token
          ? new RestGitHubTransport({ policy, token })
          : new DryRunGitHubTransport(policy);
      await runWithTransport(transport, token);
    }
    return;
  }

  if (phase === "publish-spec") {
    const token = optionalInput("github-token");
    const publicKeyPem = decodePemOrBase64(requiredInput("public-key"));
    const targetRepoPath = optionalInput("target-repo") || process.cwd();
    const rawAppId = optionalInput("app-id");
    const rawAppKey = optionalInput("app-private-key");

    const runWithTransport = async (
      transport: DryRunGitHubTransport | RestGitHubTransport,
      gitToken?: string,
    ) => {
      const issued = await runPublishSpecPhase({
        ctx,
        policy,
        handoffPacket: requiredInput("packet"),
        transport,
        publicKeyPem,
      });
      const nextStateRaw = optionalInput("next-upstream-state")?.trim();
      if (nextStateRaw && transport.mode === "live" && gitToken) {
        saveOpaqueUpstreamState({
          repository: ctx.repository,
          state: JSON.parse(nextStateRaw) as Record<string, string>,
          githubToken: gitToken,
          targetRepoPath,
        });
      }
      appendFileSync(
        outputPath,
        `issue_number=${issued.number}\nissue_url=${issued.url}\nspec_id=${issued.specId}\ndeduplicated=${issued.deduplicated}\n`,
      );
    };

    if (policy.features.productionRepoWrites && rawAppId && rawAppKey) {
      const appId = Number.parseInt(rawAppId, 10);
      await withScopedAppToken(
        {
          appId,
          privateKeyPem: decodePemOrBase64(rawAppKey),
          repository: ctx.repository,
          permissions: { issues: "write", contents: token ? "read" : "write" },
        },
        async (appToken) => {
          const transport = new RestGitHubTransport({ policy, token: appToken });
          await runWithTransport(transport, token ?? appToken);
        },
      );
    } else {
      const transport =
        policy.features.productionRepoWrites && token
          ? new RestGitHubTransport({ policy, token })
          : new DryRunGitHubTransport(policy);
      await runWithTransport(transport, token);
    }
    return;
  }

  if (phase === "qa-respond") {
    const issueNumRaw = requiredInput("issue-number");
    const issueNumber = Number.parseInt(issueNumRaw, 10);
    if (!Number.isInteger(issueNumber) || issueNumber < 1) {
      throw new Error(`Invalid issue-number "${issueNumRaw}".`);
    }
    const commentBody = requiredInput("comment-body");
    const commentAuthor = requiredInput("comment-author");
    const commentAuthorType = optionalInput("comment-author-type") ?? "";
    const specIssueBody = requiredInput("spec-issue-body");
    const rawSigningKey = optionalInput("signing-key");
    const rawPublicKey = optionalInput("public-key");
    const token = optionalInput("github-token");

    const parsed = parseBotCommand(
      {
        action: "created",
        repository: { full_name: ctx.repository, default_branch: ctx.defaultBranch },
        issue: { number: issueNumber },
        comment: {
          id: 0,
          body: commentBody,
          user: { login: commentAuthor, type: commentAuthorType },
        },
        sender: { login: commentAuthor, type: commentAuthorType },
      },
      policy.github.botMention,
      { allowBotSenders: policy.github.issueHandoff?.trustedPeerBotLogins },
    );

    if (parsed?.action !== "question") {
      appendFileSync(outputPath, "answered=false\ncomment_url=\n");
      return;
    }

    const handoff = extractSpecFromIssueBody(specIssueBody);
    if (!handoff || handoff.spec.specId !== parsed.targetId) {
      appendFileSync(outputPath, "answered=false\ncomment_url=\n");
      return;
    }

    if (rawPublicKey) {
      const check = verifyHandoff({
        handoff,
        publicKeyPem: decodePemOrBase64(rawPublicKey),
        trustedKeyIds: policy.approvals.trustedKeyIds,
        trackedSources: policy.intake.trackedSources,
        now: handoff.issuedAt,
      });
      if (!check.ok) {
        throw new Error(`QA spec verification failed: ${check.errors.join("; ")}`);
      }
    }

    const reply = respondToCleanRoomQuestion({
      policy,
      spec: handoff.spec,
      handoffId: handoff.handoffId,
      question: parsed.reason ?? "Please clarify behavioral expectations and acceptance criteria.",
      questionAuthor: parsed.actor,
      privateKeyPem: rawSigningKey ? decodePemOrBase64(rawSigningKey) : undefined,
    });

    const transport =
      policy.features.productionRepoWrites && token
        ? new RestGitHubTransport({ policy, token })
        : new DryRunGitHubTransport(policy);
    const posted = await transport.postComment({
      repository: ctx.repository,
      issueNumber,
      body: reply.body,
    });
    appendFileSync(outputPath, `answered=true\ncomment_url=${posted.url}\n`);
    return;
  }

  if (phase === "review") {
    const token = optionalInput("github-token");
    const reviewerToken = optionalInput("reviewer-token");
    const rawPrNumber = optionalInput("pr-number")?.trim();
    const prNumber = rawPrNumber ? Number.parseInt(rawPrNumber, 10) : undefined;
    if (rawPrNumber && (!Number.isInteger(prNumber) || (prNumber ?? 0) < 1)) {
      throw new Error(`Invalid pr-number "${rawPrNumber}".`);
    }
    const branchPrefixInput = optionalInput("branch-prefix");
    const branchPrefix =
      branchPrefixInput !== undefined ? branchPrefixInput.trim() : "featureracer/";
    const targetRepoPath = optionalInput("target-repo") || process.cwd();
    const rawAppId = optionalInput("app-id");
    const rawAppKey = optionalInput("app-private-key");

    const runReview = async (transport: DryRunGitHubTransport | RestGitHubTransport) => {
      const outcomes = await reviewOpenPullRequests({
        repository: ctx.repository,
        policy,
        transport,
        targetRepoPath,
        prNumber,
        branchPrefix,
        githubToken: token,
      });
      appendFileSync(outputPath, `review_summary=${JSON.stringify(outcomes)}\n`);
      const failed = outcomes.filter((o) => !o.passed);
      if (failed.length > 0) {
        throw new Error(
          `Automated PR review failed on PR(s): ${failed.map((f) => `#${f.prNumber}`).join(", ")}`,
        );
      }
    };

    if (policy.features.productionRepoWrites && rawAppId && rawAppKey && !reviewerToken && token) {
      const appId = Number.parseInt(rawAppId, 10);
      await withScopedAppToken(
        {
          appId,
          privateKeyPem: decodePemOrBase64(rawAppKey),
          repository: ctx.repository,
          permissions: { pull_requests: "write" },
        },
        async (appReviewerToken) => {
          await runReview(
            new RestGitHubTransport({ policy, token, reviewerToken: appReviewerToken }),
          );
        },
      );
    } else {
      const transport =
        policy.features.productionRepoWrites && token
          ? new RestGitHubTransport({ policy, token, reviewerToken })
          : new DryRunGitHubTransport(policy);
      await runReview(transport);
    }
    return;
  }

  if (phase === "app-check") {
    const appId = Number.parseInt(requiredInput("app-id"), 10);
    const privateKeyPem = decodePemOrBase64(requiredInput("app-private-key"));
    await withScopedAppToken(
      {
        appId,
        privateKeyPem,
        repository: ctx.repository,
        permissions: { metadata: "read" },
      },
      async () => undefined,
    );
    return;
  }

  if (phase === "issue-intake") {
    const issueTitle = requiredInput("issue-title");
    const issueBody = optionalInput("issue-body") ?? "";
    const issueNumRaw = optionalInput("issue-number");
    const issueNumber = issueNumRaw ? Number.parseInt(issueNumRaw, 10) : 0;
    const targetRepoPath = optionalInput("target-repo") || process.cwd();
    const headCommitSha = process.env.GITHUB_SHA || "0".repeat(40);
    const classification = classifyIssueReport(
      { number: issueNumber, title: issueTitle, body: issueBody },
      policy.intake.trackedSources,
    );
    if (classification.clarify) {
      appendFileSync(
        outputPath,
        `issue_label=${classification.label}\nissue_clarify=true\nhas_signal=false\nsignal_json=\n`,
      );
      return;
    }
    const signal = buildSignalFromIssue({
      issue: { number: issueNumber, title: issueTitle, body: issueBody },
      headCommitSha,
      targetRepoPath,
      policy,
      trackedSources: policy.intake.trackedSources,
    });
    appendFileSync(
      outputPath,
      `issue_label=${classification.label}\nissue_clarify=false\nhas_signal=true\nsignal_json=${JSON.stringify(signal)}\n`,
    );
    return;
  }

  throw new Error(`Unsupported phase "${phase}".`);
}

try {
  await runAction();
} catch (err) {
  const msg = err instanceof Error ? err.message : String(err);
  const safeMsg =
    scanSecrets(msg).length === 0
      ? sanitizeForDisplay(msg).replace(/\s+/g, " ").trim().slice(0, 240)
      : "redacted due to sensitive token pattern";
  console.error(`::error::Feature Racer action phase failed: ${safeMsg}`);
  process.exitCode = 1;
}
