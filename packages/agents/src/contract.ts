import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  type AgentResult,
  type FeatureRacerPolicy,
  type ProviderName,
  type SignedHandoff,
  sha256Hex,
} from "@featureracer/core";

export type RepairContext = {
  attempt: number;
  previousSummary: string;
  failedChecks: Array<{ command: string[]; exitCode: number; outputSnippet: string }>;
  violations: string[];
};

export type AgentExecutionRequest = {
  runId: string;
  handoff: SignedHandoff;
  workspacePath: string;
  policy: FeatureRacerPolicy;
  timeoutMs: number;
  repairContext?: RepairContext;
};

export type CodingAgentAdapter = {
  readonly provider: ProviderName;
  readonly model: string;
  readonly isPaid: boolean;
  readonly requiresExternalCli: boolean;
  readonly cliBinary?: string;
  estimateCostUsd(request: AgentExecutionRequest): number;
  execute(request: AgentExecutionRequest): Promise<AgentResult>;
};

const FALLBACK_ENGINEER_PROMPT =
  "Zone B Independent Feature Engineer: implement strictly from the signed CleanRoomSpec and target workspace conventions with unit tests and zero protected path edits.";

export function loadAgentPrompt(filename = "feature-engineer.md"): {
  text: string;
  digest: string;
} {
  const candidates = [
    new URL(`../../../prompts/${filename}`, import.meta.url),
    new URL(`../../prompts/${filename}`, import.meta.url),
    new URL(`../prompts/${filename}`, import.meta.url),
    join(process.cwd(), "prompts", filename),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      const text = readFileSync(candidate, "utf8");
      return { text, digest: sha256Hex(text) };
    }
  }
  return {
    text: FALLBACK_ENGINEER_PROMPT,
    digest: sha256Hex(FALLBACK_ENGINEER_PROMPT),
  };
}
