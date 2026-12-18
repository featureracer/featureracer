import { containsUnsafeChars } from "@featureracer/core";

export type BotCommandAction = "propose" | "race" | "approve" | "reject" | "status" | "verify";

export type ParsedBotCommand = {
  action: BotCommandAction;
  targetId: string;
  reason?: string;
  actor: string;
  actorType: string;
  repository: string;
  issueNumber: number;
  commentId: number;
};

export type IssueCommentEvent = {
  action?: string;
  repository?: {
    full_name?: string;
    default_branch?: string;
  };
  issue?: {
    number?: number;
    title?: string;
  };
  comment?: {
    id?: number;
    body?: string;
    user?: {
      login?: string;
      type?: string;
    };
  };
  sender?: {
    login?: string;
    type?: string;
  };
};

const ID_RE = /^[a-z0-9][a-z0-9-]{2,63}$/;

function stripFencedCodeAndQuotes(body: string): string[] {
  const lines = body.replace(/\r\n/g, "\n").split("\n");
  const eligible: string[] = [];
  let inFence = false;
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    if (trimmed.startsWith(">")) continue;
    if (trimmed.length > 0) {
      eligible.push(trimmed);
    }
  }
  return eligible;
}

export function parseBotCommand(
  event: IssueCommentEvent,
  botMention = "@featureracer",
): ParsedBotCommand | null {
  if (event.action !== "created") return null;
  const senderLogin = event.sender?.login;
  const senderType = event.sender?.type;
  const commentUser = event.comment?.user?.login;
  const commentUserType = event.comment?.user?.type;
  const body = event.comment?.body;
  const repository = event.repository?.full_name;
  const issueNumber = event.issue?.number;
  const commentId = event.comment?.id;

  if (
    !senderLogin ||
    senderType !== "User" ||
    !commentUser ||
    commentUserType !== "User" ||
    senderLogin !== commentUser ||
    !body ||
    !repository ||
    typeof issueNumber !== "number" ||
    typeof commentId !== "number"
  ) {
    return null;
  }

  const slashPrefix = `/${botMention.replace(/^@/, "")}`;
  const mentions = [botMention, slashPrefix];
  const lines = stripFencedCodeAndQuotes(body);

  for (const line of lines) {
    const prefix = mentions.find(
      (m) => line === m || line.startsWith(`${m} `) || line.startsWith(`${m}\t`),
    );
    if (!prefix) continue;

    const rest = line.slice(prefix.length).trim();
    if (!rest || containsUnsafeChars(rest, false)) return null;

    const parts = rest.split(/\s+/);
    const verb = parts[0];
    const targetId = parts[1];
    if (!verb || !targetId || !ID_RE.test(targetId)) {
      return null;
    }

    if (
      verb !== "propose" &&
      verb !== "race" &&
      verb !== "approve" &&
      verb !== "reject" &&
      verb !== "status" &&
      verb !== "verify"
    ) {
      return null;
    }

    const reasonRaw = parts.slice(2).join(" ").trim();
    return {
      action: verb,
      targetId,
      ...(reasonRaw ? { reason: reasonRaw.slice(0, 500) } : {}),
      actor: commentUser,
      actorType: commentUserType,
      repository,
      issueNumber,
      commentId,
    };
  }

  return null;
}
