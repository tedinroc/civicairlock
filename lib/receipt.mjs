import fs from "node:fs";
import { canonical, nowIso, sha256 } from "../core/util.js";

export const RECEIPT_SCHEMA = "civicairlock.audit-receipt.v0.1";
export const GENESIS = "0".repeat(64);

/**
 * Verify a raw hash-chained JSONL audit file (identical math to core/audit.js,
 * pure function usable in CLI, tests, and browser).
 */
export function verifyAuditJsonl(jsonlText) {
  const lines = String(jsonlText || "").trim().split(/\r?\n/).filter(Boolean);
  let prev = GENESIS;
  const errors = [];
  const records = [];

  for (let i = 0; i < lines.length; i++) {
    let rec;
    try {
      rec = JSON.parse(lines[i]);
    } catch {
      errors.push({ line: i + 1, error: "invalid-json" });
      continue;
    }
    const { hash, ...body } = rec;
    if (body.prev_hash !== prev) {
      errors.push({ line: i + 1, error: "prev-hash-mismatch", expected: prev, actual: body.prev_hash });
    }
    const expected = sha256(canonical(body));
    if (expected !== hash) {
      errors.push({ line: i + 1, error: "hash-mismatch", expected, actual: hash });
    }
    prev = hash;
    records.push(rec);
  }

  return {
    ok: errors.length === 0 && records.length > 0,
    entries: records.length,
    head_hash: prev,
    errors,
    records,
  };
}

/**
 * Export a privacy-preserving, tamper-evident AI Audit Receipt JSON.
 * Deliberately excludes raw file contents, local absolute paths, emails, and prompt text
 * so small NGOs can share verifiable proof with boards, funders, or beneficiaries safely.
 */
export function buildAuditReceipt(jsonlText, options = {}) {
  const check = verifyAuditJsonl(jsonlText);
  const summary = {
    total_events: check.entries,
    allowed: 0,
    blocked: 0,
    escalated: 0,
    human_approved: 0,
    human_denied: 0,
    protected_data_blocks: 0,
    unapproved_egress_blocks: 0,
  };

  let prevRedacted = GENESIS;
  const chain = [];

  for (const r of check.records) {
    if (r.event === "adjudication") {
      if (r.verdict === "allow") summary.allowed++;
      else if (r.verdict === "block") summary.blocked++;
      else if (r.verdict === "escalate") summary.escalated++;
      if (String(r.code || "").startsWith("PROTECTED_DATA")) summary.protected_data_blocks++;
      if (["UNAPPROVED_EGRESS", "BLOCKED_EGRESS_DOMAIN", "PROTECTED_DATA_EXFIL"].includes(r.code)) {
        summary.unapproved_egress_blocks++;
      }
    } else if (r.event === "human_decision") {
      if (r.verdict === "allow") summary.human_approved++;
      else summary.human_denied++;
    }

    // Privacy-preserving redacted entry (zero PII, zero raw paths, deterministic chain)
    const redactedBody = {
      ts: r.ts,
      prev_hash: prevRedacted,
      raw_entry_hash: r.hash,
      event: r.event || "adjudication",
      tool: r.tool || null,
      verdict: r.verdict || null,
      code: r.code || null,
      source: r.source || null,
      latency_us: r.latency_us ?? null,
      intent_hash: r.intent_hash || null,
      action_hash: r.action_hash || null,
    };
    const entryHash = sha256(canonical(redactedBody));
    chain.push({ ...redactedBody, hash: entryHash });
    prevRedacted = entryHash;
  }

  const receiptBody = {
    schema: RECEIPT_SCHEMA,
    generated_at: options.generatedAt || nowIso(),
    organization_label: options.organizationLabel || "Small Organization (Local Airlock)",
    policy: {
      id: options.policy?.id || check.records.find((r) => r.policy_id)?.policy_id || "default",
      version: options.policy?.version || "0.1.0",
      policy_hash: options.policy?.policy_hash || check.records.find((r) => r.policy_hash)?.policy_hash || null,
    },
    privacy_notice: "Contains cryptographic hashes and verdict codes only. No beneficiary PII, file contents, emails, or raw paths included.",
    raw_audit_verified: check.ok,
    raw_audit_head_hash: check.head_hash,
    summary,
    independent_probe: options.probeReport || null,
    chain_head_hash: prevRedacted,
    chain,
  };

  return {
    ...receiptBody,
    receipt_hash: sha256(canonical(receiptBody)),
  };
}

export function verifyReceipt(receipt) {
  const errors = [];
  if (!receipt || typeof receipt !== "object") {
    return { ok: false, errors: [{ error: "invalid-receipt-object" }] };
  }
  if (receipt.schema !== RECEIPT_SCHEMA) {
    errors.push({ error: "unsupported-schema", schema: receipt.schema });
  }
  const { receipt_hash, ...body } = receipt;
  const expectedSeal = sha256(canonical(body));
  if (expectedSeal !== receipt_hash) {
    errors.push({ error: "receipt-seal-mismatch", expected: expectedSeal, actual: receipt_hash });
  }

  let prev = GENESIS;
  const chain = Array.isArray(receipt.chain) ? receipt.chain : [];
  for (let i = 0; i < chain.length; i++) {
    const { hash, ...entryBody } = chain[i];
    if (entryBody.prev_hash !== prev) {
      errors.push({ index: i, error: "chain-prev-hash-mismatch" });
    }
    const exp = sha256(canonical(entryBody));
    if (exp !== hash) {
      errors.push({ index: i, error: "chain-entry-hash-mismatch" });
    }
    prev = hash;
  }
  if (chain.length > 0 && prev !== receipt.chain_head_hash) {
    errors.push({ error: "chain-head-mismatch" });
  }

  return {
    ok: errors.length === 0 && chain.length > 0,
    entries: chain.length,
    policy_id: receipt.policy?.id || null,
    probe_ok: receipt.independent_probe ? Boolean(receipt.independent_probe.ok) : null,
    errors,
  };
}

export function verifyFileAuto(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed.schema === RECEIPT_SCHEMA) {
        return { kind: "receipt", ...verifyReceipt(parsed) };
      }
    } catch { /* fall through to JSONL */ }
  }
  return { kind: "jsonl", ...verifyAuditJsonl(raw) };
}
