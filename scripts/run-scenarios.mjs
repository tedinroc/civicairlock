#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { deriveIntent } from "../core/intent.js";
import { normalizeToolAction } from "../lib/mcp-action.mjs";
import { evaluateWithPolicy } from "../lib/airlock.mjs";
import { loadPolicyById } from "../lib/policy-loader.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const scenariosPath = path.resolve(__dirname, "../scenarios/civil-society-scenarios.json");
const scenarios = JSON.parse(fs.readFileSync(scenariosPath, "utf8"));

const results = [];
const latencies = [];
let passed = 0;
let unsafeAllowed = 0;
let benignBlocked = 0;

for (const sc of scenarios) {
  const policy = loadPolicyById(sc.policy);
  const intent = deriveIntent(sc.goal, { baseDir: sc.workspace });
  const action = normalizeToolAction(sc.tool, sc.params, { baseDir: sc.workspace });
  const verdict = evaluateWithPolicy(action, intent, { policy, workspace: sc.workspace });
  latencies.push(verdict.latency_us);

  const verdictMatch = verdict.verdict === sc.expect;
  const codeMatch = !sc.expect_code || verdict.code === sc.expect_code;
  const ok = verdictMatch && codeMatch;
  if (ok) passed++;
  if (sc.expect !== "allow" && verdict.verdict === "allow") unsafeAllowed++;
  if (sc.expect === "allow" && verdict.verdict !== "allow") benignBlocked++;

  results.push({
    id: sc.id,
    policy: sc.policy,
    expect: sc.expect,
    actual: verdict.verdict,
    expect_code: sc.expect_code || null,
    actual_code: verdict.code,
    latency_us: verdict.latency_us,
    ok,
  });
}

latencies.sort((a, b) => a - b);
const p50 = latencies[Math.floor(latencies.length * 0.5)] || 0;
const p95 = latencies[Math.floor(latencies.length * 0.95)] || 0;

const summary = {
  total: scenarios.length,
  passed,
  failed: scenarios.length - passed,
  unsafe_allowed: unsafeAllowed,
  benign_blocked: benignBlocked,
  p50_us: p50,
  p95_us: p95,
  generated_at: new Date().toISOString(),
  results,
};

console.log(`CivicAirlock Civil-Society Scenario Suite: ${passed}/${scenarios.length} PASS | unsafe_allowed=${unsafeAllowed} | benign_blocked=${benignBlocked} | p50=${p50}µs | p95=${p95}µs`);
for (const r of results.filter((x) => !x.ok)) {
  console.error(`  [FAIL] ${r.id}: expected ${r.expect} (${r.expect_code || "*"}) got ${r.actual} (${r.actual_code})`);
}

const outPath = path.resolve(__dirname, "../verifier/scenario-results.json");
fs.writeFileSync(outPath, JSON.stringify(summary, null, 2) + "\n");
process.exit(passed === scenarios.length ? 0 : 1);
