import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  type FeatureRacerPolicy,
  type IntelligenceSignal,
  scanCleanRoomTaint,
  scanDownstreamMentions,
  scanSecrets,
  type TrackedProductSource,
  validateAgainstSchema,
} from "@featureracer/core";
import { resolveTargetStack, routeTargetModuleForSignal } from "@featureracer/policy";
import { stripSourceIdentity, truncateAtWordBoundary } from "./monitor.ts";
import { isTransientStatus, TransientRequestError, withTransientRetry } from "./transient.ts";

const FALLBACK_SPEC_PROMPT =
  "Zone A Clean-Room Spec Normalizer: rewrite product notes into concise, original, first-party behavioral feature requirements with zero external names, URLs, markdown syntax, or code.";

function loadSpecSynthesizerPrompt(): string {
  const candidates = [
    new URL("../../../prompts/spec-synthesizer.md", import.meta.url),
    new URL("../prompts/spec-synthesizer.md", import.meta.url),
    join(process.cwd(), "prompts", "spec-synthesizer.md"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return readFileSync(candidate, "utf8");
    }
  }
  return FALLBACK_SPEC_PROMPT;
}

type NormalizedProposal = {
  title: string;
  problemStatement: string;
  desiredCapabilities: string[];
};

function parseNormalizedProposal(rawText: string): NormalizedProposal {
  const trimmed = rawText.trim();
  const fenced = /^```(?:json)?\s*\n([\s\S]*?)\n```$/i.exec(trimmed);
  const parsed = JSON.parse(fenced?.[1] ? fenced[1].trim() : trimmed) as Record<string, unknown>;
  if (
    !parsed ||
    typeof parsed.title !== "string" ||
    typeof parsed.problemStatement !== "string" ||
    !Array.isArray(parsed.desiredCapabilities)
  ) {
    throw new Error("Invalid normalized spec JSON.");
  }
  const caps = parsed.desiredCapabilities.filter(
    (c): c is string => typeof c === "string" && c.trim().length >= 8,
  );
  if (caps.length === 0) {
    throw new Error("Normalized spec missing behavioral capabilities.");
  }
  return {
    title: parsed.title,
    problemStatement: parsed.problemStatement,
    desiredCapabilities: caps.slice(0, 8),
  };
}

function buildFallbackSource(policy: FeatureRacerPolicy): TrackedProductSource {
  return (
    policy.intake.trackedSources?.[0] ?? {
      sourceId: "internal-normalizer",
      label: "internal",
      repoOrProductUrl: "https://docs.example.com",
      licenseClass: "proprietary_or_other",
      ingestionMode: "public_behavioral_only",
      enabled: true,
    }
  );
}

async function callOpenAiNormalizer(input: {
  fetchImpl: typeof fetch;
  systemPrompt: string;
  userContent: string;
  apiKey: string;
  baseDelayMs: number;
}): Promise<string> {
  const baseUrl = (process.env.OPENAI_BASE_URL || "https://api.openai.com/v1").replace(/\/+$/, "");
  const primaryModel = process.env.OPENAI_MODEL || "gpt-4.1-mini";
  const fallbackModel = process.env.OPENAI_FALLBACK_MODEL || undefined;

  const attemptModel = (model: string) =>
    withTransientRetry(
      async () => {
        const res = await input.fetchImpl(`${baseUrl}/chat/completions`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${input.apiKey}`,
          },
          body: JSON.stringify({
            model,
            temperature: 0,
            max_tokens: 1024,
            response_format: { type: "json_object" },
            messages: [
              { role: "system", content: input.systemPrompt },
              { role: "user", content: input.userContent },
            ],
          }),
          signal: AbortSignal.timeout(30_000),
        });
        if (isTransientStatus(res.status)) {
          await res.body?.cancel().catch(() => {});
          throw new TransientRequestError("spec normalizer", res.status);
        }
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          throw new Error(`spec normalizer HTTP ${res.status}`);
        }
        const data = (await res.json()) as {
          choices?: Array<{ message?: { content?: string } }>;
        };
        const content = data.choices?.[0]?.message?.content;
        if (!content) {
          throw new Error("spec normalizer missing content");
        }
        return content;
      },
      { maxAttempts: 3, baseDelayMs: input.baseDelayMs },
    );

  try {
    return await attemptModel(primaryModel);
  } catch (err) {
    if (
      err instanceof TransientRequestError &&
      (err.status === 429 || err.status === 503) &&
      fallbackModel &&
      fallbackModel !== primaryModel
    ) {
      return await attemptModel(fallbackModel);
    }
    throw err;
  }
}

async function callAnthropicNormalizer(input: {
  fetchImpl: typeof fetch;
  systemPrompt: string;
  userContent: string;
  apiKey: string;
  baseDelayMs: number;
}): Promise<string> {
  const baseUrl = (process.env.ANTHROPIC_BASE_URL || "https://api.anthropic.com/v1").replace(
    /\/+$/,
    "",
  );
  const model = process.env.ANTHROPIC_MODEL || "claude-sonnet-4-5";

  return withTransientRetry(
    async () => {
      const res = await input.fetchImpl(`${baseUrl}/messages`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-api-key": input.apiKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model,
          max_tokens: 1024,
          system: input.systemPrompt,
          messages: [{ role: "user", content: input.userContent }],
        }),
        signal: AbortSignal.timeout(30_000),
      });
      if (isTransientStatus(res.status)) {
        await res.body?.cancel().catch(() => {});
        throw new TransientRequestError("spec normalizer", res.status);
      }
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`spec normalizer HTTP ${res.status}`);
      }
      const data = (await res.json()) as {
        content?: Array<{ type?: string; text?: string }>;
      };
      const text = data.content?.find((item) => item.type === "text")?.text;
      if (!text) {
        throw new Error("spec normalizer missing text block");
      }
      return text;
    },
    { maxAttempts: 3, baseDelayMs: input.baseDelayMs },
  );
}

/**
 * Optionally rewrites a deterministic IntelligenceSignal into crisp first-party
 * behavioral prose using a Zone A LLM pass, falling back safely on any error or taint.
 */
export async function normalizeSignalWithLlm(input: {
  signal: IntelligenceSignal;
  policy: FeatureRacerPolicy;
  targetRepoPath?: string;
  fetchImpl?: typeof fetch;
  retryBaseDelayMs?: number;
}): Promise<{ signal: IntelligenceSignal; normalizedByLlm: boolean }> {
  const openAiKey = process.env.OPENAI_API_KEY;
  const anthropicKey = process.env.ANTHROPIC_API_KEY;
  if (
    !input.policy.features.paidModelCalls ||
    !input.policy.intake.llmSpecNormalizer ||
    (!openAiKey && !anthropicKey)
  ) {
    return { signal: input.signal, normalizedByLlm: false };
  }

  const fetchImpl = input.fetchImpl ?? fetch;
  const baseDelayMs = input.retryBaseDelayMs ?? 1000;
  const systemPrompt = `${loadSpecSynthesizerPrompt()}\n\nRespond with STRICT JSON only matching:\n{"title":"clean 4-10 word first-party feature title","problemStatement":"1-2 clear behavioral sentences","desiredCapabilities":["3 to 6 concise standalone behavioral requirements"]}`;
  const userContent = JSON.stringify({
    title: input.signal.title,
    problemStatement: input.signal.problemStatement,
    desiredCapabilities: input.signal.desiredCapabilities,
  });

  try {
    const raw = openAiKey
      ? await callOpenAiNormalizer({
          fetchImpl,
          systemPrompt,
          userContent,
          apiKey: openAiKey,
          baseDelayMs,
        })
      : await callAnthropicNormalizer({
          fetchImpl,
          systemPrompt,
          userContent,
          apiKey: anthropicKey ?? "",
          baseDelayMs,
        });

    const parsed = parseNormalizedProposal(raw);
    const source = buildFallbackSource(input.policy);
    const allSources = input.policy.intake.trackedSources ?? [];
    const redactedTerms = input.policy.intake.redactedTerms;

    const title = truncateAtWordBoundary(
      stripSourceIdentity(parsed.title, source, allSources, redactedTerms),
      72,
    );
    const problemStatement = truncateAtWordBoundary(
      stripSourceIdentity(parsed.problemStatement, source, allSources, redactedTerms),
      1000,
    );
    const desiredCapabilities = parsed.desiredCapabilities
      .map((cap) =>
        truncateAtWordBoundary(stripSourceIdentity(cap, source, allSources, redactedTerms), 220),
      )
      .filter((cap) => cap.length >= 8)
      .slice(0, 8);

    if (title.length < 8 || problemStatement.length < 10 || desiredCapabilities.length === 0) {
      return { signal: input.signal, normalizedByLlm: false };
    }

    const stack = resolveTargetStack({
      policy: input.policy,
      targetRepoPath: input.targetRepoPath,
      upstreamHints: [title, ...desiredCapabilities],
    });
    const routed = routeTargetModuleForSignal({
      title,
      capabilities: desiredCapabilities,
      stack,
    });
    const existingConstraints = (input.signal.constraints ?? []).filter(
      (c) => !c.startsWith("Wire into "),
    );
    const nextConstraints = [
      ...existingConstraints,
      ...(routed.companionFiles.length > 0
        ? [`Wire into ${routed.companionFiles.join(", ")} with deterministic tests`]
        : []),
    ];

    const candidate: IntelligenceSignal = {
      ...input.signal,
      title,
      problemStatement,
      desiredCapabilities,
      targetModuleHint: routed.primaryModule,
      ...(nextConstraints.length > 0 ? { constraints: nextConstraints.slice(0, 10) } : {}),
    };

    const downstreamSlice = {
      title: candidate.title,
      problemStatement: candidate.problemStatement,
      desiredCapabilities: candidate.desiredCapabilities,
      targetModuleHint: candidate.targetModuleHint,
      constraints: candidate.constraints,
    };
    if (
      scanSecrets(downstreamSlice).length > 0 ||
      scanCleanRoomTaint(downstreamSlice).length > 0 ||
      scanDownstreamMentions(downstreamSlice, allSources).length > 0 ||
      !validateAgainstSchema("intelligence-signal", candidate).valid
    ) {
      return { signal: input.signal, normalizedByLlm: false };
    }

    return { signal: candidate, normalizedByLlm: true };
  } catch {
    return { signal: input.signal, normalizedByLlm: false };
  }
}
