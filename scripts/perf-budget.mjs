#!/usr/bin/env node
// Startup and analysis speed budgets for the CLI (Roadmap 1.5).
// Fails with exit code 1 when any budget is exceeded.
//
//   node scripts/perf-budget.mjs --bin target/release/paranoia --sample C:/Windows/System32/notepad.exe
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";

export const DEFAULT_BUDGETS = {
  startupMs: 500,
  infoMs: 2500,
  triageMs: 15000,
};

export function checkBudgets(measured, budgets = DEFAULT_BUDGETS) {
  const failures = [];
  for (const key of ["startupMs", "infoMs", "triageMs"]) {
    if (measured[key] > budgets[key]) {
      failures.push(`${key}: ${measured[key].toFixed(0)} ms exceeded budget ${budgets[key]} ms`);
    }
  }
  return failures;
}

function timeCmd(bin, args) {
  const start = performance.now();
  const r = spawnSync(bin, args, { encoding: "utf8", maxBuffer: 32 * 1024 * 1024, windowsHide: true });
  const ms = performance.now() - start;
  if (r.status !== 0) {
    throw new Error(`command failed (${r.status}): ${bin} ${args.join(" ")}\n${r.stderr.slice(0, 500)}`);
  }
  return ms;
}

if (import.meta.url === `file:///${process.argv[1].replace(/\\/g, "/")}` || process.argv[1]?.endsWith("perf-budget.mjs")) {
  const argv = process.argv.slice(2);
  const opt = (name) => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : undefined);
  const binPath = opt("--bin");
  const samplePath = opt("--sample");
  if (!binPath || !samplePath) {
    console.error("usage: perf-budget.mjs --bin PATH --sample FILE");
    process.exit(2);
  }
  const bin = resolve(binPath);
  const sample = resolve(samplePath);
  if (!existsSync(bin)) throw new Error(`binary not found: ${bin}`);
  if (!existsSync(sample)) throw new Error(`sample not found: ${sample}`);

  const measured = {
    startupMs: timeCmd(bin, ["--version"]),
    infoMs: timeCmd(bin, ["info", sample]),
    triageMs: timeCmd(bin, ["triage", sample, "--json"]),
  };
  console.log(`perf-budget: startup=${measured.startupMs.toFixed(0)}ms (<= ${DEFAULT_BUDGETS.startupMs}ms), info=${measured.infoMs.toFixed(0)}ms (<= ${DEFAULT_BUDGETS.infoMs}ms), triage=${measured.triageMs.toFixed(0)}ms (<= ${DEFAULT_BUDGETS.triageMs}ms)`);
  const failures = checkBudgets(measured);
  if (failures.length) {
    console.error("perf-budget: FAILED");
    for (const f of failures) console.error(`  - ${f}`);
    process.exit(1);
  }
  console.log("perf-budget: ok");
}
