import assert from "node:assert/strict";
import { test } from "node:test";
import { checkBudgets, DEFAULT_BUDGETS } from "./perf-budget.mjs";

test("checkBudgets accepts measurements within limits and rejects regressions", () => {
  assert.deepEqual(checkBudgets({ startupMs: 120, infoMs: 800, triageMs: 3200 }), []);
  const bad = checkBudgets({
    startupMs: DEFAULT_BUDGETS.startupMs + 50,
    infoMs: 400,
    triageMs: DEFAULT_BUDGETS.triageMs + 1,
  });
  assert.equal(bad.length, 2);
  assert.match(bad[0], /startupMs/);
  assert.match(bad[1], /triageMs/);
});
