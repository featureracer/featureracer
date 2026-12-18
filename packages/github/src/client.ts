import { type FeatureRacerPolicy, sanitizeForDisplay } from "@featureracer/core";
import { evaluatePublish } from "@featureracer/policy";

export type PostCommentRequest = {
  repository: string;
  issueNumber: number;
  body: string;
};

export type CreateDraftPrRequest = {
  repository: string;
  title: string;
  head: string;
  base: string;
  body: string;
  draft: boolean;
};

export type GitHubTransport = {
  readonly mode: "dry_run" | "live";
  postComment(req: PostCommentRequest): Promise<{ dryRun: boolean; id: number; url: string }>;
  createDraftPullRequest(
    req: CreateDraftPrRequest,
  ): Promise<{ dryRun: boolean; number: number; url: string }>;
};

export class DryRunGitHubTransport implements GitHubTransport {
  readonly mode = "dry_run" as const;
  readonly comments: Array<PostCommentRequest & { id: number }> = [];
  readonly pullRequests: Array<CreateDraftPrRequest & { number: number }> = [];
  private readonly policy: FeatureRacerPolicy;

  constructor(policy: FeatureRacerPolicy) {
    this.policy = policy;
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
    return {
      dryRun: true,
      number,
      url: `https://github.com/${req.repository}/pull/${number}`,
    };
  }
}

export class RestGitHubTransport implements GitHubTransport {
  readonly mode = "live" as const;
  private readonly policy: FeatureRacerPolicy;
  private readonly token: string;
  private readonly apiBaseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: {
    policy: FeatureRacerPolicy;
    token: string;
    apiBaseUrl?: string;
    fetchImpl?: typeof fetch;
  }) {
    this.policy = options.policy;
    this.token = options.token;
    this.apiBaseUrl = (options.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
    this.fetchImpl = options.fetchImpl ?? fetch;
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

  async postComment(
    req: PostCommentRequest,
  ): Promise<{ dryRun: boolean; id: number; url: string }> {
    this.assertLiveAuthorized(req.repository, true);
    const body = sanitizeForDisplay(req.body).slice(0, this.policy.github.maxCommentBytes);
    const response = await this.fetchImpl(
      `${this.apiBaseUrl}/repos/${req.repository}/issues/${req.issueNumber}/comments`,
      {
        method: "POST",
        headers: {
          accept: "application/vnd.github+json",
          authorization: `Bearer ${this.token}`,
          "content-type": "application/json",
          "user-agent": "featureracer-bot/0.1",
          "x-github-api-version": "2022-11-28",
        },
        body: JSON.stringify({ body }),
        signal: AbortSignal.timeout(15000),
      },
    );
    if (!response.ok) {
      const errBody = sanitizeForDisplay(await response.text());
      throw new Error(`GitHub comment post failed (${response.status}): ${errBody.slice(0, 200)}`);
    }
    const json = (await response.json()) as { id: number; html_url: string };
    return { dryRun: false, id: json.id, url: json.html_url };
  }

  async createDraftPullRequest(
    req: CreateDraftPrRequest,
  ): Promise<{ dryRun: boolean; number: number; url: string }> {
    this.assertLiveAuthorized(req.repository, req.draft);
    const body = sanitizeForDisplay(req.body).slice(0, this.policy.github.maxCommentBytes);
    const response = await this.fetchImpl(`${this.apiBaseUrl}/repos/${req.repository}/pulls`, {
      method: "POST",
      headers: {
        accept: "application/vnd.github+json",
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "user-agent": "featureracer-bot/0.1",
        "x-github-api-version": "2022-11-28",
      },
      body: JSON.stringify({
        title: sanitizeForDisplay(req.title).slice(0, 240),
        head: req.head,
        base: req.base,
        body,
        draft: true,
      }),
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) {
      const errBody = sanitizeForDisplay(await response.text());
      throw new Error(`GitHub PR creation failed (${response.status}): ${errBody.slice(0, 200)}`);
    }
    const json = (await response.json()) as { number: number; html_url: string };
    return { dryRun: false, number: json.number, url: json.html_url };
  }
}
