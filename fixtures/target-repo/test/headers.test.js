import assert from "node:assert/strict";
import test from "node:test";
import { normalizeHeaders } from "../src/index.js";

test("normalizeHeaders lowercases keys and stringifies numeric values", () => {
  assert.deepEqual(normalizeHeaders({ "Content-Type": "application/json", "X-Retry": 3 }), {
    "content-type": "application/json",
    "x-retry": "3",
  });
});

test("normalizeHeaders rejects invalid objects", () => {
  assert.throws(() => normalizeHeaders(null), TypeError);
  assert.throws(() => normalizeHeaders({ "  ": "x" }), TypeError);
});
