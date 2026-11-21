#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { listPolicies } from "../lib/policy-loader.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const policies = listPolicies();
const scenariosPath = path.join(root, "verifier/scenario-results.json");
const receiptPath = path.join(root, "verifier/sample-ngo-receipt.json");
const upstreamPath = path.join(root, "core/UPSTREAM_COMMIT");

const bundle = {
  generated_at: new Date().toISOString(),
  upstream_core: fs.existsSync(upstreamPath) ? fs.readFileSync(upstreamPath, "utf8").trim() : null,
  policies: policies.map((p) => ({
    ...p,
    raw_yaml: fs.readFileSync(path.join(root, "policies", p.source_file), "utf8"),
  })),
  scenarios: fs.existsSync(scenariosPath) ? JSON.parse(fs.readFileSync(scenariosPath, "utf8")) : null,
  sample_receipt: fs.existsSync(receiptPath) ? JSON.parse(fs.readFileSync(receiptPath, "utf8")) : null,
};

const outPath = path.join(root, "verifier/commons-bundle.json");
fs.writeFileSync(outPath, JSON.stringify(bundle, null, 2) + "\n");
console.log(`Built ${outPath} (${policies.length} policies, ${bundle.scenarios?.total || 0} scenarios, sample receipt=${Boolean(bundle.sample_receipt)})`);
