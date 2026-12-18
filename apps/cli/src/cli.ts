import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import type {
  CleanRoomSpec,
  IntelligenceSignal,
  ProviderName,
  SignedHandoff,
} from "@featureracer/core";
import { sanitizeForDisplay } from "@featureracer/core";
import { DryRunGitHubTransport, renderDraftPrBody } from "@featureracer/github";
import { startBotServerFromEnv } from "@featureracer/github-bot/server";
import {
  deriveKeyId,
  generateSigningKeyPair,
  verifyHandoff,
  writeKeyPairFiles,
} from "@featureracer/handoff";
import { computePolicyDigest, DEFAULT_POLICY, loadPolicyFromFile } from "@featureracer/policy";
import {
  buildProvenanceManifest,
  loadProvenanceJsonl,
  ProvenanceLedger,
  verifyLedger,
} from "@featureracer/provenance";
import { FeatureRacerPipeline } from "@featureracer/runner";

class CliUsageError extends Error {}

function resolveAssetPath(relativePath: string): string {
  const candidates = [
    join(process.cwd(), relativePath),
    new URL(`../${relativePath}`, import.meta.url).pathname,
    new URL(`../../../${relativePath}`, import.meta.url).pathname,
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(`Unable to locate asset "${relativePath}".`);
}

function loadPolicy(configPath?: string) {
  return configPath
    ? loadPolicyFromFile(resolve(configPath))
    : {
        policy: structuredClone(DEFAULT_POLICY),
        policyDigest: computePolicyDigest(DEFAULT_POLICY),
      };
}

function parseOptionArgs(
  args: string[],
  options: Record<string, { type: "string" | "boolean"; short?: string; multiple?: boolean }>,
) {
  try {
    return parseArgs({ args, options, strict: true, allowPositionals: false });
  } catch (err) {
    throw new CliUsageError((err as Error).message);
  }
}

function printUsage(): void {
  console.log(`Feature Racer CLI

Usage:
  featureracer init --dir <dir> [--license-mode <always_clean_room|license_aware>] [--approval-mode <automated|approval_required>]
  featureracer policy check [--config <path>]
  featureracer intake --intel <path> [--config <path>] --out <path> [--ledger <path>]
  featureracer approve --spec <path> --approver <actor> [--actor-type <User|Automation>] --key <pem> [--config <path>] --out <path> [--reason <text>] [--ledger <path>]
  featureracer verify-handoff --handoff <path> --pubkey <pem> [--config <path>]
  featureracer run --handoff <path> --pubkey <pem> --repo <path> [--config <path>] [--provider synthetic] [--ledger <path>] [--out <path>] [--patch-out <path>] [--pr-body-out <path>]
  featureracer provenance verify --ledger <path> [--pubkey <pem>]
  featureracer demo [--out <dir>]
  featureracer bot serve [--port <port>] [--config <path>]
`);
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === "--help" || cmd === "-h") {
    printUsage();
    return 0;
  }

  if (cmd === "init") {
    const { values } = parseOptionArgs(argv.slice(1), {
      dir: { type: "string" },
      "license-mode": { type: "string" },
      "approval-mode": { type: "string" },
    });
    if (typeof values.dir !== "string" || !values.dir) {
      throw new CliUsageError("Missing required --dir <dir>.");
    }
    const licenseMode =
      typeof values["license-mode"] === "string" ? values["license-mode"] : "always_clean_room";
    if (licenseMode !== "always_clean_room" && licenseMode !== "license_aware") {
      throw new CliUsageError(
        'Invalid --license-mode (expected "always_clean_room" or "license_aware").',
      );
    }
    const approvalMode =
      typeof values["approval-mode"] === "string" ? values["approval-mode"] : "automated";
    if (approvalMode !== "automated" && approvalMode !== "approval_required") {
      throw new CliUsageError(
        'Invalid --approval-mode (expected "automated" or "approval_required").',
      );
    }

    const targetDir = resolve(values.dir);
    mkdirSync(targetDir, { recursive: true });
    const keys = writeKeyPairFiles(join(targetDir, "keys"), "handoff");
    const policy = structuredClone(DEFAULT_POLICY);
    policy.intake.licensePolicyMode = licenseMode;
    policy.approvals.mode = approvalMode;
    policy.approvals.requireHumanApproval = approvalMode === "approval_required";
    policy.approvals.trustedKeyIds = [keys.keyId];
    const configPath = join(targetDir, "featureracer.policy.json");
    writeFileSync(configPath, `${JSON.stringify(policy, null, 2)}\n`, "utf8");
    console.log(
      JSON.stringify(
        {
          initialized: true,
          configPath,
          licensePolicyMode: policy.intake.licensePolicyMode,
          approvalMode: policy.approvals.mode,
          keyId: keys.keyId,
          publicKeyPath: keys.publicKeyPath,
          privateKeyPath: keys.privateKeyPath,
        },
        null,
        2,
      ),
    );
    return 0;
  }

  if (cmd === "policy" && argv[1] === "check") {
    const { values } = parseOptionArgs(argv.slice(2), {
      config: { type: "string" },
    });
    const { policy, policyDigest } = loadPolicy(
      typeof values.config === "string" ? values.config : undefined,
    );
    console.log(
      JSON.stringify(
        {
          valid: true,
          policyDigest,
          licensePolicyMode: policy.intake.licensePolicyMode,
          retainLegalEvidence: policy.intake.retainLegalEvidence,
          approvalMode: policy.approvals.mode,
          trackedSources: policy.intake.trackedSources?.length ?? 0,
          features: policy.features,
          allowedProviders: policy.agents.allowedProviders,
          draftPrOnly: policy.github.draftPrOnly,
        },
        null,
        2,
      ),
    );
    return 0;
  }

  if (cmd === "intake") {
    const { values } = parseOptionArgs(argv.slice(1), {
      intel: { type: "string", multiple: true },
      config: { type: "string" },
      out: { type: "string" },
      ledger: { type: "string" },
    });
    const intelPaths = Array.isArray(values.intel) ? values.intel : [];
    if (intelPaths.length === 0 || typeof values.out !== "string") {
      throw new CliUsageError("intake requires at least one --intel <path> and --out <path>.");
    }
    const { policy } = loadPolicy(typeof values.config === "string" ? values.config : undefined);
    const ledger = new ProvenanceLedger(
      typeof values.ledger === "string" ? { filePath: resolve(values.ledger) } : undefined,
    );
    const signals = intelPaths.map(
      (p) => JSON.parse(readFileSync(resolve(String(p)), "utf8")) as IntelligenceSignal,
    );
    const pipeline = new FeatureRacerPipeline({ policy, ledger });
    const result = pipeline.intakeBatchAndDraft(signals);
    writeFileSync(resolve(values.out), `${JSON.stringify(result.spec, null, 2)}\n`, "utf8");
    console.log(
      JSON.stringify(
        {
          runId: result.runId,
          specId: result.spec.specId,
          sourceCount: signals.length,
          intelDigest: result.spec.provenanceRef.intelDigest,
          outPath: resolve(values.out),
        },
        null,
        2,
      ),
    );
    return 0;
  }

  if (cmd === "approve") {
    const { values } = parseOptionArgs(argv.slice(1), {
      spec: { type: "string" },
      approver: { type: "string" },
      "actor-type": { type: "string" },
      key: { type: "string" },
      config: { type: "string" },
      out: { type: "string" },
      reason: { type: "string" },
      ledger: { type: "string" },
    });
    if (
      typeof values.spec !== "string" ||
      typeof values.approver !== "string" ||
      typeof values.key !== "string" ||
      typeof values.out !== "string"
    ) {
      throw new CliUsageError("approve requires --spec, --approver, --key, and --out.");
    }
    const rawActorType = typeof values["actor-type"] === "string" ? values["actor-type"] : "User";
    if (rawActorType !== "User" && rawActorType !== "Automation") {
      throw new CliUsageError('Invalid --actor-type (expected "User" or "Automation").');
    }
    const { policy } = loadPolicy(typeof values.config === "string" ? values.config : undefined);
    const ledger = new ProvenanceLedger(
      typeof values.ledger === "string" ? { filePath: resolve(values.ledger) } : undefined,
    );
    const spec = JSON.parse(readFileSync(resolve(values.spec), "utf8")) as CleanRoomSpec;
    const privateKeyPem = readFileSync(resolve(values.key), "utf8");
    const pipeline = new FeatureRacerPipeline({ policy, ledger });
    const handoff = pipeline.approveAndSign({
      runId: `approve-${spec.specId}`.slice(0, 64),
      spec,
      approval: {
        actor: values.approver,
        actorType: rawActorType,
        approvedAt: new Date().toISOString(),
        ...(typeof values.reason === "string" ? { reason: values.reason } : {}),
      },
      privateKeyPem,
    });
    writeFileSync(resolve(values.out), `${JSON.stringify(handoff, null, 2)}\n`, "utf8");
    console.log(
      JSON.stringify(
        {
          handoffId: handoff.handoffId,
          keyId: handoff.keyId,
          payloadDigest: handoff.payloadDigest,
          expiresAt: handoff.expiresAt,
          outPath: resolve(values.out),
        },
        null,
        2,
      ),
    );
    return 0;
  }

  if (cmd === "verify-handoff") {
    const { values } = parseOptionArgs(argv.slice(1), {
      handoff: { type: "string" },
      pubkey: { type: "string" },
      config: { type: "string" },
    });
    if (typeof values.handoff !== "string" || typeof values.pubkey !== "string") {
      throw new CliUsageError("verify-handoff requires --handoff <path> and --pubkey <pem>.");
    }
    const handoff = JSON.parse(readFileSync(resolve(values.handoff), "utf8")) as SignedHandoff;
    const publicKeyPem = readFileSync(resolve(values.pubkey), "utf8");
    const policyInfo = typeof values.config === "string" ? loadPolicy(values.config) : undefined;
    const result = verifyHandoff({
      handoff,
      publicKeyPem,
      expectedPolicyDigest: policyInfo?.policyDigest,
      trustedKeyIds: policyInfo?.policy.approvals.trustedKeyIds,
    });
    console.log(JSON.stringify(result, null, 2));
    return result.ok ? 0 : 1;
  }

  if (cmd === "run") {
    const { values } = parseOptionArgs(argv.slice(1), {
      handoff: { type: "string" },
      pubkey: { type: "string" },
      repo: { type: "string" },
      config: { type: "string" },
      provider: { type: "string" },
      ledger: { type: "string" },
      out: { type: "string" },
      "patch-out": { type: "string" },
      "pr-body-out": { type: "string" },
    });
    if (
      typeof values.handoff !== "string" ||
      typeof values.pubkey !== "string" ||
      typeof values.repo !== "string"
    ) {
      throw new CliUsageError("run requires --handoff <path>, --pubkey <pem>, and --repo <path>.");
    }
    const { policy } = loadPolicy(typeof values.config === "string" ? values.config : undefined);
    const ledger = new ProvenanceLedger(
      typeof values.ledger === "string" ? { filePath: resolve(values.ledger) } : undefined,
    );
    const handoff = JSON.parse(readFileSync(resolve(values.handoff), "utf8")) as SignedHandoff;
    const publicKeyPem = readFileSync(resolve(values.pubkey), "utf8");
    const provider = (
      typeof values.provider === "string" ? values.provider : "synthetic"
    ) as ProviderName;

    const pipeline = new FeatureRacerPipeline({ policy, ledger });
    const execution = await pipeline.engineerAndVerify({
      handoff,
      publicKeyPem,
      targetRepoPath: resolve(values.repo),
      provider,
    });

    if (typeof values.out === "string") {
      writeFileSync(
        resolve(values.out),
        `${JSON.stringify(execution.verificationReceipt, null, 2)}\n`,
        "utf8",
      );
    }
    if (execution.verificationReceipt.passed) {
      if (typeof values["patch-out"] === "string") {
        const patchContent = execution.patchText.endsWith("\n")
          ? execution.patchText
          : `${execution.patchText}\n`;
        writeFileSync(resolve(values["patch-out"]), patchContent, "utf8");
      }
      if (typeof values["pr-body-out"] === "string") {
        const manifest = buildProvenanceManifest(ledger.all(), execution.runId);
        const body = renderDraftPrBody({
          handoff,
          agentResult: execution.agentResult,
          receipt: execution.verificationReceipt,
          manifest,
          maxBytes: policy.github.maxCommentBytes,
          trackedSources: policy.intake.trackedSources,
        });
        writeFileSync(resolve(values["pr-body-out"]), `${body}\n`, "utf8");
      }
    }

    console.log(
      JSON.stringify(
        {
          runId: execution.runId,
          passed: execution.verificationReceipt.passed,
          patchDigest: execution.verificationReceipt.patchDigest,
          changedFiles: execution.verificationReceipt.changedFiles,
          checks: execution.verificationReceipt.checks.map((c) => ({
            command: c.command.join(" "),
            passed: c.passed,
            exitCode: c.exitCode,
          })),
          violations: execution.verificationReceipt.violations,
        },
        null,
        2,
      ),
    );
    return execution.verificationReceipt.passed ? 0 : 1;
  }

  if (cmd === "provenance" && argv[1] === "verify") {
    const { values } = parseOptionArgs(argv.slice(2), {
      ledger: { type: "string" },
      pubkey: { type: "string" },
    });
    if (typeof values.ledger !== "string") {
      throw new CliUsageError("provenance verify requires --ledger <path>.");
    }
    const entries = loadProvenanceJsonl(resolve(values.ledger));
    let keyMap: Map<string, string> | undefined;
    if (typeof values.pubkey === "string") {
      const pubPem = readFileSync(resolve(values.pubkey), "utf8");
      keyMap = new Map([[deriveKeyId(pubPem), pubPem]]);
    }
    const result = verifyLedger(entries, keyMap);
    console.log(
      JSON.stringify(
        {
          valid: result.valid,
          entryCount: entries.length,
          errors: result.errors,
        },
        null,
        2,
      ),
    );
    return result.valid ? 0 : 1;
  }

  if (cmd === "demo") {
    const { values } = parseOptionArgs(argv.slice(1), {
      out: { type: "string" },
    });
    const outDir =
      typeof values.out === "string"
        ? resolve(values.out)
        : mkdtempSync(join(tmpdir(), "featureracer-demo-"));
    const ephemeralTemp = typeof values.out !== "string";

    try {
      mkdirSync(outDir, { recursive: true });
      const keys = generateSigningKeyPair();
      const policy = structuredClone(DEFAULT_POLICY);
      policy.approvals.trustedKeyIds = [keys.keyId];

      const primarySignalPath = resolveAssetPath(
        "fixtures/intelligence/approved-rate-limit-header.json",
      );
      const secondarySignalPath = resolveAssetPath(
        "fixtures/intelligence/approved-retry-jitter-guidance.json",
      );
      const targetFixtureDir = resolveAssetPath("fixtures/target-repo");
      const demoRepo = join(outDir, "demo-target-repo");
      cpSync(targetFixtureDir, demoRepo, { recursive: true });

      const signals = [primarySignalPath, secondarySignalPath].map(
        (p) => JSON.parse(readFileSync(p, "utf8")) as IntelligenceSignal,
      );
      const ledgerPath = join(outDir, "provenance.jsonl");
      const ledger = new ProvenanceLedger({ filePath: ledgerPath });
      const pipeline = new FeatureRacerPipeline({ policy, ledger });

      const { runId, spec, handoff, execution } = await pipeline.runAutomated({
        signals,
        targetRepoPath: demoRepo,
        signingKeys: keys,
        provider: "synthetic",
      });

      const manifest = buildProvenanceManifest(ledger.all(), runId);
      const transport = new DryRunGitHubTransport(policy);
      const pr = await transport.createDraftPullRequest({
        repository: "featureracer/sandbox-demo",
        title: `feat: ${spec.title}`,
        head: `featureracer/${runId}`,
        base: "main",
        body: renderDraftPrBody({
          handoff,
          agentResult: execution.agentResult,
          receipt: execution.verificationReceipt,
          manifest,
        }),
        draft: true,
      });

      ledger.append({
        runId,
        stage: "publish_completed",
        outcome: "passed",
        actor: policy.approvals.automationPrincipal,
        policyDigest: pipeline.policyDigest,
        inputDigests: [execution.verificationReceipt.patchDigest],
        outputDigest: execution.verificationReceipt.patchDigest,
        signingKeyPem: keys.privateKeyPem,
        metadata: { dryRun: pr.dryRun, url: pr.url },
      });

      const ledgerCheck = ledger.verify(new Map([[keys.keyId, keys.publicKeyPem]]));
      if (!execution.verificationReceipt.passed || !ledgerCheck.valid) {
        console.error("Demo failed verification or provenance integrity.");
        return 1;
      }

      console.log(
        JSON.stringify(
          {
            demo: "passed",
            approvalMode: policy.approvals.mode,
            sourceCount: signals.length,
            runId,
            policyDigest: pipeline.policyDigest,
            keyId: keys.keyId,
            specId: spec.specId,
            handoffId: handoff.handoffId,
            patchDigest: execution.verificationReceipt.patchDigest,
            checksPassed: execution.verificationReceipt.checks.every((c) => c.passed),
            provenanceEntries: ledger.all().length,
            provenanceChainValid: ledgerCheck.valid,
            dryRunPrUrl: pr.url,
          },
          null,
          2,
        ),
      );
      return 0;
    } finally {
      if (ephemeralTemp) {
        rmSync(outDir, { recursive: true, force: true });
      }
    }
  }

  if (cmd === "bot" && argv[1] === "serve") {
    const { values } = parseOptionArgs(argv.slice(2), {
      port: { type: "string" },
      config: { type: "string" },
    });
    const port = typeof values.port === "string" ? Number(values.port) : 8787;
    if (!Number.isInteger(port) || port <= 0 || port > 65535) {
      throw new CliUsageError("Invalid --port value.");
    }
    const server = await startBotServerFromEnv({
      port,
      policyPath: typeof values.config === "string" ? resolve(values.config) : undefined,
    });
    const addr = server.address();
    const actualPort = typeof addr === "object" && addr ? addr.port : port;
    console.log(`Feature Racer webhook server listening on http://127.0.0.1:${actualPort}`);
    return 0;
  }

  throw new CliUsageError(`Unknown command: ${argv.join(" ")}`);
}

try {
  const code = await main();
  if (code !== 0) {
    process.exitCode = code;
  }
} catch (err) {
  if (err instanceof CliUsageError) {
    console.error(`Usage error: ${sanitizeForDisplay(err.message)}`);
    process.exitCode = 2;
  } else {
    console.error(`Error: ${sanitizeForDisplay((err as Error).message)}`);
    process.exitCode = 1;
  }
}
