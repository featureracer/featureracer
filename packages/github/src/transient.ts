export const TRANSIENT_HTTP_STATUSES = new Set([408, 429, 500, 502, 503, 504]);

/**
 * Error raised for retryable upstream network or HTTP status failures.
 */
export class TransientRequestError extends Error {
  readonly status?: number;
  readonly operation: string;

  constructor(operation: string, status?: number) {
    super(
      status !== undefined
        ? `${operation} encountered transient HTTP ${status}.`
        : `${operation} encountered a transient transport error.`,
    );
    this.name = "TransientRequestError";
    this.operation = operation;
    this.status = status;
  }
}

/**
 * Operation-scoped HTTP error carrying only status and operation name (never raw payloads).
 */
export class GitHubOperationError extends Error {
  readonly status: number;
  readonly operation: string;

  constructor(status: number, operation: string) {
    super(`GitHub ${operation} failed with status ${status}.`);
    this.name = "GitHubOperationError";
    this.status = status;
    this.operation = operation;
  }
}

export function isTransientStatus(status: number): boolean {
  return TRANSIENT_HTTP_STATUSES.has(status);
}

/**
 * Retries a GitHub operation on TransientRequestError with exponential backoff.
 */
export async function withTransientRetry<T>(
  operation: () => Promise<T>,
  options?: { maxAttempts?: number; baseDelayMs?: number },
): Promise<T> {
  const maxAttempts = Math.max(1, options?.maxAttempts ?? 3);
  const baseDelayMs = Math.max(0, options?.baseDelayMs ?? 400);

  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await operation();
    } catch (err) {
      lastError = err;
      if (!(err instanceof TransientRequestError) || attempt >= maxAttempts) {
        throw err;
      }
      if (baseDelayMs > 0) {
        await new Promise((resolveDelay) => setTimeout(resolveDelay, baseDelayMs * attempt));
      }
    }
  }
  throw lastError;
}
