#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { listPolicies, loadPolicyById } from "../lib/policy-loader.mjs";
import { buildAuditReceipt, verifyFileAuto } from "../lib/receipt.mjs";
import { startMcpAirlockProxy } from "../adapters/mcp-proxy.mjs";
import { startArbiterServer, DEFAULT_ARBITER_PORT, DEFAULT_STATE_DIR } from "../arbiter/server.mjs";

const __filename = fileURLToPath(import.meta.url);

const args = process.argv.slice(2);
const cmd = args[0] || "help";

function getFlag(name, fallback = null) {
  const idx = args.indexOf(name);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}

function hasFlag(name) {
  return args.includes(name);
}

if (cmd === "policies") {
  const packs = listPolicies();
  for (const p of packs) {
    console.log(`- ${p.id} (v${p.version}) [${p.sector}]`);
    console.log(`  EN: ${p.name_en}`);
    console.log(`  ZH: ${p.name_zh}`);
    console.log(`  Protected patterns: ${p.protected_path_patterns.length} | Policy SHA-256: ${p.policy_hash.slice(0, 12)}...`);
  }
  process.exit(0);
}

if (cmd === "init") {
  const profile = getFlag("--profile", "ngo-beneficiary-pii");
  const stateDir = path.resolve(getFlag("--dir", DEFAULT_STATE_DIR));
  const policy = loadPolicyById(profile);
  fs.mkdirSync(stateDir, { recursive: true });
  const cfgPath = path.join(stateDir, "config.json");
  const cfg = {
    schema: "civicairlock.config.v0.1",
    profile: policy.id,
    policy_hash: policy.policy_hash,
    arbiter_port: DEFAULT_ARBITER_PORT,
    state_dir: stateDir,
    created_at: new Date().toISOString(),
  };
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + "\n");
  console.log(`Initialized CivicAirlock profile "${policy.id}" (${policy.name_en})`);
  console.log(`Config: ${cfgPath}`);
  console.log(`Next:`);
  console.log(`  1. Start local phone/web veto UI:  civicairlock arbiter --port ${DEFAULT_ARBITER_PORT}`);
  console.log(`  2. Wrap any MCP server:            civicairlock mcp --profile ${policy.id} --goal "Summarize grant PDFs" -- <server-cmd>`);
  process.exit(0);
}

if (cmd === "arbiter") {
  const port = Number(getFlag("--port", DEFAULT_ARBITER_PORT));
  const stateDir = getFlag("--dir", DEFAULT_STATE_DIR);
  const { url } = await startArbiterServer({ port, stateDir });
  console.log(`CivicAirlock Arbiter running at ${url} (stateDir: ${path.resolve(stateDir)})`);
} else if (cmd === "mcp") {
  const sep = args.indexOf("--");
  if (sep === -1 || !args[sep + 1]) {
    console.error("Usage: civicairlock mcp --profile <id> --goal \"<task>\" [--workspace <dir>] [--non-interactive] -- <cmd> [args...]");
    process.exit(1);
  }
  const policyId = getFlag("--profile", "ngo-beneficiary-pii");
  const goal = getFlag("--goal", "");
  const workspace = getFlag("--workspace", process.cwd());
  const stateDir = getFlag("--dir", DEFAULT_STATE_DIR);
  const nonInteractive = hasFlag("--non-interactive");
  const serverCmd = args[sep + 1];
  const serverArgs = args.slice(sep + 2);
  startMcpAirlockProxy({
    command: serverCmd,
    args: serverArgs,
    policyId,
    goal,
    workspace,
    stateDir,
    nonInteractive,
  });
} else if (cmd === "verify") {
  const target = args[1];
  if (!target) {
    console.error("Usage: civicairlock verify <audit.jsonl | receipt.json>");
    process.exit(1);
  }
  const result = verifyFileAuto(target);
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.ok ? 0 : 2);
} else if (cmd === "export-receipt") {
  const auditFile = getFlag("--audit", path.join(DEFAULT_STATE_DIR, "audit.jsonl"));
  const outFile = getFlag("--out", path.join(process.cwd(), "audit-receipt.json"));
  const profile = getFlag("--profile", null);
  const org = getFlag("--org", "Small Organization (Local Airlock)");
  const policy = profile ? loadPolicyById(profile) : null;
  const raw = fs.readFileSync(auditFile, "utf8");
  const receipt = buildAuditReceipt(raw, { policy, organizationLabel: org });
  fs.writeFileSync(outFile, JSON.stringify(receipt, null, 2) + "\n");
  console.log(`Exported tamper-evident Audit Receipt -> ${outFile}`);
  console.log(`Receipt SHA-256: ${receipt.receipt_hash} (${receipt.summary.total_events} events, verified=${receipt.raw_audit_verified})`);
  process.exit(0);
} else if (cmd === "claude-config") {
  const profile = getFlag("--profile", "ngo-beneficiary-pii");
  const workspace = path.resolve(getFlag("--workspace", path.join(os.homedir(), "Documents")));
  const stateDir = path.resolve(getFlag("--dir", DEFAULT_STATE_DIR));
  loadPolicyById(profile); // validate profile exists
  const snippet = {
    mcpServers: {
      "civicairlock-filesystem": {
        command: process.execPath,
        args: [
          __filename,
          "mcp",
          "--profile", profile,
          "--workspace", workspace,
          "--dir", stateDir,
          "--",
          "npx", "-y", "@modelcontextprotocol/server-filesystem", workspace,
        ],
      },
    },
  };
  console.log(JSON.stringify(snippet, null, 2));
  process.exit(0);
} else {
  console.log(`CivicAirlock Commons CLI (v0.1.0) — Shared Local AI Agent Safety & Audit Infrastructure

Commands:
  civicairlock policies                                   List shared community policy packs
  civicairlock init --profile <id> [--dir <path>]         Initialize isolated local state (~/.civicairlock)
  civicairlock claude-config --profile <id> --workspace <dir>  Print ready-to-paste Claude Desktop / Cursor MCP config
  civicairlock arbiter [--port 8791] [--dir <path>]       Start accessible plain-language veto & live scope UI
  civicairlock mcp --profile <id> --goal "<task>" -- <cmd> Wrap any stdio MCP server behind CivicAirlock
  civicairlock export-receipt --audit <f> --out <f>       Export privacy-preserving Audit Receipt JSON
  civicairlock verify <audit.jsonl | receipt.json>        Cryptographically verify an audit log or receipt
`);
}
