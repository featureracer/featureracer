/**
 * Normalizes HTTP header names to lowercase and clones valid entries.
 * @param {Record<string, string | number>} headers
 * @returns {Record<string, string>}
 */
export function normalizeHeaders(headers) {
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) {
    throw new TypeError("headers must be a plain object");
  }
  /** @type {Record<string, string>} */
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    const trimmed = key.trim().toLowerCase();
    if (!trimmed) {
      throw new TypeError("header name must be non-empty");
    }
    out[trimmed] = String(value);
  }
  return out;
}
