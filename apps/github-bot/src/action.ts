import { appendFileSync, readFileSync } from "node:fs";
import type { IntelligenceSignal, ProviderName } from "@featureracer/core";
import {
  type ActionContext,
  DryRunGitHubTransport,
  RestGitHubTransport,
  runEngineerAndVerifyPhase,
  runIntakePhase,
  runPublishPhase,
  runSignPhase,
} from "@featureracer/github";
import { DEFAULT_POLICY, loadPolicyFromFile } from "@featureracer/policy";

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

  const policyPath = optionalInput("policy-path");
  const policy = policyPath
    ? loadPolicyFromFile(policyPath).policy
    : structuredClone(DEFAULT_POLICY);
  const outputPath = requiredEnv("GITHUB_OUTPUT");

  if (phase === "intake") {
    const signal = JSON.parse(
      readFileSync(requiredInput("signal-path"), "utf8"),
    ) as IntelligenceSignal;
    const packet = runIntakePhase({ ctx, policy, signal });
    appendFileSync(outputPath, `packet=${packet}\n`);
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
      privateKeyPem: requiredInput("signing-key"),
      actorType,
      reason: optionalInput("reason"),
    });
    appendFileSync(outputPath, `packet=${packet}\n`);
    return;
  }

  if (phase === "engineer") {
    const provider = (optionalInput("provider") || "synthetic") as ProviderName;
    const packet = await runEngineerAndVerifyPhase({
      ctx,
      policy,
      handoffPacket: requiredInput("packet"),
      publicKeyPem: requiredInput("public-key"),
      targetRepoPath: optionalInput("target-repo") || process.cwd(),
      provider,
    });
    appendFileSync(outputPath, `packet=${packet}\n`);
    return;
  }

  if (phase === "publish") {
    const token = optionalInput("github-token");
    const transport =
      policy.features.productionRepoWrites && token
        ? new RestGitHubTransport({ policy, token })
        : new DryRunGitHubTransport(policy);
    const pr = await runPublishPhase({
      ctx,
      policy,
      verificationPacket: requiredInput("packet"),
      transport,
      publicKeyPem: optionalInput("public-key"),
    });
    appendFileSync(outputPath, `pr_url=${pr.url}\n`);
    return;
  }

  throw new Error(`Unsupported phase "${phase}".`);
}

try {
  await runAction();
} catch {
  console.error(
    "::error::Feature Racer action phase failed. Check policy gates, clean-room checks, handoff signature, or run attempt.",
  );
  process.exitCode = 1;
}
