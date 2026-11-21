#!/usr/bin/env node
import { listPolicies } from "../lib/policy-loader.mjs";

const packs = listPolicies();
if (packs.length === 0) {
  console.error("ERROR: No policy packs found.");
  process.exit(1);
}
console.log(`Validated ${packs.length} Shared Policy Commons packs:`);
for (const p of packs) {
  console.log(`  [PASS] ${p.id} (v${p.version}) — ${p.protected_path_patterns.length} protected patterns, ${p.blocked_egress_domains.length} blocked domains, sha256=${p.policy_hash.slice(0, 12)}`);
}
