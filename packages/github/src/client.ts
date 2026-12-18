import { type FeatureRacerPolicy, sanitizeForDisplay } from "@featureracer/core";
import { evaluatePrAutomation, evaluatePublish } from "@featureracer/policy";
import {
  GitHubOperationError,
  isTransientStatus,
  TransientRequestError,
  withTransientRetry,
} from "./transient.ts";

export type PostCommentRequest = {
  repository: string;
  issueNumber: number;
  body: string;
};

export type CreateIssueRequest = {
  repository: string;
  title: string;
  body: string;
  labels?: string[];
};

export type IssueSummary = {
  number: number;
  title: string;
  body: string;
  state: "open" | "closed";
  labels: string[];
  authorLogin: string;
  url: string;
};

export type CreateDraftPrRequest = {
  repository: string;
  title: string;
  head: string;
  base: string;
  body: string;
  draft: boolean;
};

export type PullRequestSummary = {
  number: number;
  nodeId: string;
  title: string;
  body: string;
  headRef: string;
  headSha: string;
  baseRef: string;
  isDraft: boolean;
  authorLogin: string;
  url: string;
  mergeable?: boolean | null;
};

export type SubmitReviewRequest = {
  repository: string;
  prNumber: number;
  event: "APPROVE" | "COMMENT" | "REQUEST_CHANGES";
  body: string;
  commitId?: string;
};

export type SubmitReviewResult = {
  dryRun: boolean;
  id: number;
  url: string;
  event: "APPROVE" | "COMMENT" | "REQUEST_CHANGES";
  approved: boolean;
  selfApprovalRestricted: boolean;
};

export type MarkReadyRequest = {
  repository: string;
  prNumber: number;
  nodeId: string;
};

export type MergePullRequestRequest = {
  repository: string;
  prNumber: number;
  sha: string;
  headRef: string;
  mergeMethod: "squash" | "merge" | "rebase";
  deleteBranch?: boolean;
};

export type MergePullRequestResult = {
  dryRun: boolean;
  merged: boolean;
  sha: string;
  branchDeleted: boolean;
};

export type GitHubTransport = {
  readonly mode: "dry_run" | "live";
  postComment(req: PostCommentRequest): Promise<{ dryRun: boolean; id: number; url: string }>;
  createIssue(req: CreateIssueRequest): Promise<{ dryRun: boolean; number: number; url: string }>;
  listOpenIssues(repository: string): Promise<IssueSummary[]>;
  createDraftPullRequest(
    req: CreateDraftPrRequest,
  ): Promise<{ dryRun: boolean; number: number; url: string }>;
  listOpenPullRequests(repository: string): Promise<PullRequestSummary[]>;
  getPullRequest(repository: string, prNumber: number): Promise<PullRequestSummary>;
  submitPullRequestReview(req: SubmitReviewRequest): Promise<SubmitReviewResult>;
  markPullRequestReady(req: MarkReadyRequest): Promise<{ dryRun: boolean; isDraft: boolean }>;
  mergePullRequest(req: MergePullRequestRequest): Promise<MergePullRequestResult>;
};

type RestIssueJson = {
  number: number;
  title?: string;
  body?: string | null;
  state?: string;
  labels?: Array<string | { name?: string }>;
  user?: { login?: string };
  html_url?: string;
  pull_request?: unknown;
};

function mapRestIssue(raw: RestIssueJson): IssueSummary {
  const labels = (raw.labels ?? [])
    .map((label) => (typeof label === "string" ? label : (label.name ?? "")))
    .filter(Boolean);
  return {
    number: raw.number,
    title: raw.title ?? "",
    body: raw.body ?? "",
    state: raw.state === "closed" ? "closed" : "open",
    labels,
    authorLogin: raw.user?.login ?? "",
    url: raw.html_url ?? "",
  };
}

type RestPrJson = {
  number: number;
  node_id?: string;
  title?: string;
  body?: string | null;
  head?: { ref?: string; sha?: string };
  base?: { ref?: string };
  draft?: boolean;
  user?: { login?: string };
  html_url?: string;
  mergeable?: boolean | null;
};

function mapRestPr(raw: RestPrJson): PullRequestSummary {
  return {
    number: raw.number,
    nodeId: raw.node_id ?? `PR_${raw.number}`,
    title: raw.title ?? "",
    body: raw.body ?? "",
    headRef: raw.head?.ref ?? "",
    headSha: raw.head?.sha ?? "",
    baseRef: raw.base?.ref ?? "main",
    isDraft: Boolean(raw.draft),
    authorLogin: raw.user?.login ?? "",
    url: raw.html_url ?? "",
    mergeable: raw.mergeable ?? null,
  };
}

export class DryRunGitHubTransport implements GitHubTransport {
  readonly mode = "dry_run" as const;
  readonly comments: Array<PostCommentRequest & { id: number }> = [];
  readonly issues: Array<CreateIssueRequest & { number: number; url: string }> = [];
  readonly pullRequests: Array<CreateDraftPrRequest & { number: number }> = [];
  readonly reviews: Array<SubmitReviewRequest & { id: number; approved: boolean }> = [];
  readonly readyPrs: number[] = [];
  readonly mergedPrs: Array<MergePullRequestRequest> = [];
  private readonly policy: FeatureRacerPolicy;
  private seededOpenPrs: PullRequestSummary[];
  private seededOpenIssues: IssueSummary[];

  constructor(
    policy: FeatureRacerPolicy,
    seededOpenPrs: PullRequestSummary[] = [],
    seededOpenIssues: IssueSummary[] = [],
  ) {
    this.policy = policy;
    this.seededOpenPrs = seededOpenPrs.map((pr) => ({ ...pr }));
    this.seededOpenIssues = seededOpenIssues.map((issue) => ({
      ...issue,
      labels: [...issue.labels],
    }));
  }

  setSeededOpenPullRequests(prs: PullRequestSummary[]): void {
    this.seededOpenPrs = prs.map((pr) => ({ ...pr }));
  }

  async postComment(
    req: PostCommentRequest,
  ): Promise<{ dryRun: boolean; id: number; url: string }> {
    const decision = evaluatePublish(this.policy, {
      mode: "dry_run",
      repository: req.repository,
      draft: true,
    });
    if (!decision.allowed) {
      throw new Error(`Dry-run publish denied (${decision.code}): ${decision.reasons.join("; ")}`);
    }
    const id = this.comments.length + 1;
    this.comments.push({ ...req, id });
    return {
      dryRun: true,
      id,
      url: `https://github.com/${req.repository}/issues/${req.issueNumber}#issuecomment-dryrun-${id}`,
    };
  }

  async createIssue(
    req: CreateIssueRequest,
  ): Promise<{ dryRun: boolean; number: number; url: string }> {
    const decision = evaluatePublish(this.policy, {
      mode: "dry_run",
      repository: req.repository,
      draft: true,
    });
    if (!decision.allowed) {
      throw new Error(`Dry-run issue denied (${decision.code}): ${decision.reasons.join("; ")}`);
    }
    const number = this.issues.length + 200;
    const url = `https://github.com/${req.repository}/issues/${number}`;
    const labels = [...(req.labels ?? [])];
    this.issues.push({ ...req, labels, number, url });
    this.seededOpenIssues.push({
      number,
      title: req.title,
      body: req.body,
      state: "open",
      labels,
      authorLogin: "dry-run-bot",
      url,
    });
    return { dryRun: true, number, url };
  }

  async listOpenIssues(repository: string): Promise<IssueSummary[]> {
    if (!this.policy.github.allowedRepos.includes(repository)) {
      throw new Error(`Repository "${repository}" is not in github.allowedRepos.`);
    }
    return this.seededOpenIssues.map((issue) => ({ ...issue, labels: [...issue.labels] }));
  }

  async createDraftPullRequest(
    req: CreateDraftPrRequest,
  ): Promise<{ dryRun: boolean; number: number; url: string }> {
    const decision = evaluatePublish(this.policy, {
      mode: "dry_run",
      repository: req.repository,
      draft: req.draft,
    });
    if (!decision.allowed) {
      throw new Error(`Dry-run PR denied (${decision.code}): ${decision.reasons.join("; ")}`);
    }
    const number = this.pullRequests.length + 100;
    this.pullRequests.push({ ...req, number });
    this.seededOpenPrs.push({
      number,
      nodeId: `PR_dry_${number}`,
      title: req.title,
      body: req.body,
      headRef: req.head,
      headSha: "0".repeat(40),
      baseRef: req.base,
      isDraft: req.draft,
      authorLogin: "dry-run-bot",
      url: `https://github.com/${req.repository}/pull/${number}`,
      mergeable: true,
    });
    return {
      dryRun: true,
      number,
      url: `https://github.com/${req.repository}/pull/${number}`,
    };
  }

  async listOpenPullRequests(repository: string): Promise<PullRequestSummary[]> {
    if (!this.policy.github.allowedRepos.includes(repository)) {
      throw new Error(`Repository "${repository}" is not in github.allowedRepos.`);
    }
    return this.seededOpenPrs.map((pr) => ({ ...pr }));
  }

  async getPullRequest(repository: string, prNumber: number): Promise<PullRequestSummary> {
    if (!this.policy.github.allowedRepos.includes(repository)) {
      throw new Error(`Repository "${repository}" is not in github.allowedRepos.`);
    }
    const found = this.seededOpenPrs.find((pr) => pr.number === prNumber);
    if (!found) {
      throw new Error(`Dry-run pull request #${prNumber} not found.`);
    }
    return { ...found };
  }

  async submitPullRequestReview(req: SubmitReviewRequest): Promise<SubmitReviewResult> {
    const decision = evaluatePrAutomation(this.policy, {
      mode: "dry_run",
      repository: req.repository,
      action: req.event === "APPROVE" ? "approve" : "review",
      verificationPassed: req.event !== "REQUEST_CHANGES",
    });
    if (!decision.allowed) {
      throw new Error(`Dry-run review denied (${decision.code}): ${decision.reasons.join("; ")}`);
    }
    const id = this.reviews.length + 1;
    const approved = req.event === "APPROVE";
    this.reviews.push({ ...req, id, approved });
    return {
      dryRun: true,
      id,
      url: `https://github.com/${req.repository}/pull/${req.prNumber}#pullrequestreview-dryrun-${id}`,
      event: req.event,
      approved,
      selfApprovalRestricted: false,
    };
  }

  async markPullRequestReady(
    req: MarkReadyRequest,
  ): Promise<{ dryRun: boolean; isDraft: boolean }> {
    const decision = evaluatePrAutomation(this.policy, {
      mode: "dry_run",
      repository: req.repository,
      action: "ready",
      verificationPassed: true,
    });
    if (!decision.allowed) {
      throw new Error(`Dry-run ready denied (${decision.code}): ${decision.reasons.join("; ")}`);
    }
    this.readyPrs.push(req.prNumber);
    const pr = this.seededOpenPrs.find((item) => item.number === req.prNumber);
    if (pr) pr.isDraft = false;
    return { dryRun: true, isDraft: false };
  }

  async mergePullRequest(req: MergePullRequestRequest): Promise<MergePullRequestResult> {
    const decision = evaluatePrAutomation(this.policy, {
      mode: "dry_run",
      repository: req.repository,
      action: "merge",
      verificationPassed: true,
    });
    if (!decision.allowed) {
      throw new Error(`Dry-run merge denied (${decision.code}): ${decision.reasons.join("; ")}`);
    }
    this.mergedPrs.push({ ...req });
    this.seededOpenPrs = this.seededOpenPrs.filter((item) => item.number !== req.prNumber);
    return {
      dryRun: true,
      merged: true,
      sha: req.sha,
      branchDeleted: req.deleteBranch !== false,
    };
  }
}

export class RestGitHubTransport implements GitHubTransport {
  readonly mode = "live" as const;
  private readonly policy: FeatureRacerPolicy;
  private readonly token: string;
  private readonly reviewerToken?: string;
  private readonly apiBaseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: {
    policy: FeatureRacerPolicy;
    token: string;
    reviewerToken?: string;
    apiBaseUrl?: string;
    fetchImpl?: typeof fetch;
  }) {
    this.policy = options.policy;
    this.token = options.token;
    this.reviewerToken = options.reviewerToken || undefined;
    this.apiBaseUrl = (options.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private assertRepoAllowed(repository: string): void {
    if (!this.token) {
      throw new Error("Missing GitHub token for REST transport.");
    }
    if (!this.policy.github.allowedRepos.includes(repository)) {
      throw new Error(`Repository "${repository}" is not in github.allowedRepos.`);
    }
  }

  private assertLiveAuthorized(repository: string, draft = true): void {
    if (!this.token) {
      throw new Error("Missing GitHub token for live transport.");
    }
    const decision = evaluatePublish(this.policy, {
      mode: "live",
      repository,
      draft,
    });
    if (!decision.allowed) {
      throw new Error(
        `Live GitHub write denied (${decision.code}): ${decision.reasons.join("; ")}`,
      );
    }
  }

  private assertPrAutomationAuthorized(
    repository: string,
    action: "review" | "fix" | "approve" | "ready" | "merge",
    verificationPassed?: boolean,
  ): void {
    if (!this.token) {
      throw new Error("Missing GitHub token for live PR automation.");
    }
    const decision = evaluatePrAutomation(this.policy, {
      mode: "live",
      repository,
      action,
      verificationPassed,
    });
    if (!decision.allowed) {
      throw new Error(
        `Live PR automation denied (${decision.code}): ${decision.reasons.join("; ")}`,
      );
    }
  }

  private buildHeaders(bearerToken = this.token): Record<string, string> {
    return {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${bearerToken}`,
      "content-type": "application/json",
      "user-agent": "featureracer-bot/0.4",
      "x-github-api-version": "2022-11-28",
    };
  }

  private async requestJson<T>(url: string, init: RequestInit, operation: string): Promise<T> {
    return withTransientRetry(async () => {
      const response = await this.fetchImpl(url, {
        ...init,
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
      if (isTransientStatus(response.status)) {
        await response.body?.cancel();
        throw new TransientRequestError(operation, response.status);
      }
      if (!response.ok) {
        await response.body?.cancel();
        throw new GitHubOperationError(response.status, operation);
      }
      return (await response.json()) as T;
    });
  }

  async postComment(
    req: PostCommentRequest,
  ): Promise<{ dryRun: boolean; id: number; url: string }> {
    this.assertLiveAuthorized(req.repository, true);
    const body = sanitizeForDisplay(req.body).slice(0, this.policy.github.maxCommentBytes);
    const json = await this.requestJson<{ id: number; html_url: string }>(
      `${this.apiBaseUrl}/repos/${req.repository}/issues/${req.issueNumber}/comments`,
      {
        method: "POST",
        headers: this.buildHeaders(),
        body: JSON.stringify({ body }),
      },
      "comment post",
    );
    return { dryRun: false, id: json.id, url: json.html_url };
  }

  async createIssue(
    req: CreateIssueRequest,
  ): Promise<{ dryRun: boolean; number: number; url: string }> {
    this.assertLiveAuthorized(req.repository, true);
    if (Buffer.byteLength(req.body, "utf8") > this.policy.github.maxCommentBytes) {
      throw new Error(
        `Issue body exceeds github.maxCommentBytes (${this.policy.github.maxCommentBytes}).`,
      );
    }
    const payload: { title: string; body: string; labels?: string[] } = {
      title: sanitizeForDisplay(req.title).slice(0, 240),
      body: req.body,
    };
    if (req.labels && req.labels.length > 0) {
      payload.labels = req.labels;
    }
    const json = await this.requestJson<{ number: number; html_url: string }>(
      `${this.apiBaseUrl}/repos/${req.repository}/issues`,
      {
        method: "POST",
        headers: this.buildHeaders(),
        body: JSON.stringify(payload),
      },
      "issue create",
    );
    return { dryRun: false, number: json.number, url: json.html_url };
  }

  async listOpenIssues(repository: string): Promise<IssueSummary[]> {
    this.assertRepoAllowed(repository);
    const list = await this.requestJson<RestIssueJson[]>(
      `${this.apiBaseUrl}/repos/${repository}/issues?state=open&per_page=100`,
      {
        method: "GET",
        headers: this.buildHeaders(),
      },
      "issue list",
    );
    return list.filter((item) => item.pull_request === undefined).map(mapRestIssue);
  }

  async createDraftPullRequest(
    req: CreateDraftPrRequest,
  ): Promise<{ dryRun: boolean; number: number; url: string }> {
    this.assertLiveAuthorized(req.repository, req.draft);
    const body = sanitizeForDisplay(req.body).slice(0, this.policy.github.maxCommentBytes);
    const json = await this.requestJson<{ number: number; html_url: string }>(
      `${this.apiBaseUrl}/repos/${req.repository}/pulls`,
      {
        method: "POST",
        headers: this.buildHeaders(),
        body: JSON.stringify({
          title: sanitizeForDisplay(req.title).slice(0, 240),
          head: req.head,
          base: req.base,
          body,
          draft: true,
        }),
      },
      "pull request create",
    );
    return { dryRun: false, number: json.number, url: json.html_url };
  }

  async listOpenPullRequests(repository: string): Promise<PullRequestSummary[]> {
    this.assertRepoAllowed(repository);
    const list = await this.requestJson<RestPrJson[]>(
      `${this.apiBaseUrl}/repos/${repository}/pulls?state=open&per_page=30&direction=asc`,
      {
        method: "GET",
        headers: this.buildHeaders(),
      },
      "pull request list",
    );
    return list.map(mapRestPr);
  }

  async getPullRequest(repository: string, prNumber: number): Promise<PullRequestSummary> {
    this.assertRepoAllowed(repository);
    const raw = await this.requestJson<RestPrJson>(
      `${this.apiBaseUrl}/repos/${repository}/pulls/${prNumber}`,
      {
        method: "GET",
        headers: this.buildHeaders(),
      },
      `pull request #${prNumber} get`,
    );
    return mapRestPr(raw);
  }

  async submitPullRequestReview(req: SubmitReviewRequest): Promise<SubmitReviewResult> {
    this.assertPrAutomationAuthorized(
      req.repository,
      req.event === "APPROVE" ? "approve" : "review",
      req.event !== "REQUEST_CHANGES",
    );
    const bearer = this.reviewerToken ?? this.token;
    const body = sanitizeForDisplay(req.body).slice(0, this.policy.github.maxCommentBytes);

    const postReview = async (
      event: SubmitReviewRequest["event"],
      reviewBody: string,
    ): Promise<Response> =>
      this.fetchImpl(`${this.apiBaseUrl}/repos/${req.repository}/pulls/${req.prNumber}/reviews`, {
        method: "POST",
        headers: this.buildHeaders(bearer),
        body: JSON.stringify({
          event,
          body: reviewBody,
          ...(req.commitId ? { commit_id: req.commitId } : {}),
        }),
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });

    const first = await postReview(req.event, body);
    if (first.ok) {
      const json = (await first.json()) as { id: number; html_url: string };
      return {
        dryRun: false,
        id: json.id,
        url: json.html_url,
        event: req.event,
        approved: req.event === "APPROVE",
        selfApprovalRestricted: false,
      };
    }

    const errText = await first.text();
    if (
      first.status === 422 &&
      (req.event === "APPROVE" || req.event === "REQUEST_CHANGES") &&
      /(?:approve|request changes).*your own|your own pull request/i.test(errText)
    ) {
      const fallbackNote =
        req.event === "APPROVE"
          ? "\n\n_Note: GitHub prevented formal APPROVE because the active token matches the pull request author; automated verification checks passed under standing policy._"
          : "\n\n_Note: GitHub prevented REQUEST_CHANGES because the active token matches the pull request author; manual remediation is requested._";
      const fallbackBody = `${body.slice(0, this.policy.github.maxCommentBytes - fallbackNote.length)}${fallbackNote}`;
      const retry = await postReview("COMMENT", fallbackBody);
      if (!retry.ok) {
        await retry.body?.cancel();
        throw new GitHubOperationError(
          retry.status,
          `pull request #${req.prNumber} review comment`,
        );
      }
      const json = (await retry.json()) as { id: number; html_url: string };
      return {
        dryRun: false,
        id: json.id,
        url: json.html_url,
        event: "COMMENT",
        approved: false,
        selfApprovalRestricted: true,
      };
    }

    throw new GitHubOperationError(first.status, `pull request #${req.prNumber} review submit`);
  }

  async markPullRequestReady(
    req: MarkReadyRequest,
  ): Promise<{ dryRun: boolean; isDraft: boolean }> {
    this.assertPrAutomationAuthorized(req.repository, "ready", true);
    const json = await this.requestJson<{
      data?: { markPullRequestReadyForReview?: { pullRequest?: { isDraft?: boolean } } };
      errors?: Array<{ message?: string }>;
    }>(
      `${this.apiBaseUrl}/graphql`,
      {
        method: "POST",
        headers: this.buildHeaders(),
        body: JSON.stringify({
          query:
            "mutation($id: ID!) { markPullRequestReadyForReview(input: { pullRequestId: $id }) { pullRequest { number isDraft } } }",
          variables: { id: req.nodeId },
        }),
      },
      `pull request #${req.prNumber} mark ready`,
    );
    if (json.errors && json.errors.length > 0) {
      throw new GitHubOperationError(422, `pull request #${req.prNumber} mark ready GraphQL`);
    }
    return {
      dryRun: false,
      isDraft: Boolean(json.data?.markPullRequestReadyForReview?.pullRequest?.isDraft ?? false),
    };
  }

  async mergePullRequest(req: MergePullRequestRequest): Promise<MergePullRequestResult> {
    this.assertPrAutomationAuthorized(req.repository, "merge", true);
    const json = await this.requestJson<{ merged?: boolean; sha?: string }>(
      `${this.apiBaseUrl}/repos/${req.repository}/pulls/${req.prNumber}/merge`,
      {
        method: "PUT",
        headers: this.buildHeaders(),
        body: JSON.stringify({
          sha: req.sha,
          merge_method: req.mergeMethod,
        }),
      },
      `pull request #${req.prNumber} merge`,
    );
    const merged = Boolean(json.merged);

    let branchDeleted = false;
    if (merged && req.deleteBranch !== false && req.headRef) {
      const encodedRef = encodeURIComponent(req.headRef).replace(/%2F/g, "/");
      const delRes = await this.fetchImpl(
        `${this.apiBaseUrl}/repos/${req.repository}/git/refs/heads/${encodedRef}`,
        {
          method: "DELETE",
          headers: this.buildHeaders(),
          redirect: "error",
          signal: AbortSignal.timeout(15000),
        },
      );
      await delRes.body?.cancel();
      branchDeleted = delRes.ok || delRes.status === 404 || delRes.status === 422;
    }

    return {
      dryRun: false,
      merged,
      sha: json.sha ?? req.sha,
      branchDeleted,
    };
  }
}
