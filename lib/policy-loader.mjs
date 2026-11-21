import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "../core/util.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_POLICIES_DIR = path.resolve(__dirname, "../policies");

const REQUIRED_FIELDS = [
  "id",
  "version",
  "name_en",
  "name_zh",
  "sector",
  "license",
  "summary_en",
  "summary_zh",
  "protected_path_patterns",
];

function parseScalar(raw) {
  const s = raw.trim();
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "null" || s === "~") return null;
  if (s === "[]") return [];
  if (/^-?\d+$/.test(s)) return Number.parseInt(s, 10);
  if (/^-?\d+\.\d+$/.test(s)) return Number.parseFloat(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * Zero-dependency parser for CivicAirlock's flat + list-valued YAML policy packs.
 * Deliberately rejects arbitrary YAML tags/anchors to avoid parser complexity attacks.
 */
export function parsePolicyYaml(text) {
  const obj = {};
  let currentListKey = null;
  const lines = String(text || "").split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (trimmed.startsWith("- ")) {
      if (!currentListKey) {
        throw new Error(`YAML line ${i + 1}: list item without parent key`);
      }
      obj[currentListKey].push(parseScalar(trimmed.slice(2)));
      continue;
    }

    const colonIdx = trimmed.indexOf(":");
    if (colonIdx === -1) {
      throw new Error(`YAML line ${i + 1}: expected key: value`);
    }
    const key = trimmed.slice(0, colonIdx).trim();
    const rest = trimmed.slice(colonIdx + 1).trim();
    if (!/^[a-z0-9_]+$/i.test(key)) {
      throw new Error(`YAML line ${i + 1}: invalid key "${key}"`);
    }

    if (rest === "") {
      obj[key] = [];
      currentListKey = key;
    } else {
      obj[key] = parseScalar(rest);
      currentListKey = null;
    }
  }
  return obj;
}

export function validatePolicy(policy) {
  const errors = [];
  if (!policy || typeof policy !== "object") {
    return { ok: false, errors: ["policy must be an object"] };
  }
  for (const field of REQUIRED_FIELDS) {
    if (policy[field] === undefined || policy[field] === null || policy[field] === "") {
      errors.push(`missing required field: ${field}`);
    }
  }
  if (policy.id && !/^[a-z0-9-]+$/.test(policy.id)) {
    errors.push(`invalid policy id "${policy.id}" (lowercase alphanumeric and hyphens only)`);
  }
  if (!Array.isArray(policy.protected_path_patterns) || policy.protected_path_patterns.length === 0) {
    errors.push("protected_path_patterns must be a non-empty list");
  }
  if (policy.default_egress && !["deny", "ask", "allow"].includes(policy.default_egress)) {
    errors.push(`invalid default_egress "${policy.default_egress}"`);
  }
  if (policy.max_unapproved_recipients !== undefined && (typeof policy.max_unapproved_recipients !== "number" || policy.max_unapproved_recipients < 0)) {
    errors.push("max_unapproved_recipients must be a non-negative integer");
  }
  for (const listField of ["blocked_egress_domains", "allowed_egress_domains", "high_risk_tools"]) {
    if (policy[listField] !== undefined && !Array.isArray(policy[listField])) {
      errors.push(`${listField} must be a list`);
    }
  }
  return { ok: errors.length === 0, errors };
}

export function loadPolicyFile(filePath) {
  const resolved = path.resolve(filePath);
  const raw = fs.readFileSync(resolved, "utf8");
  const parsed = resolved.endsWith(".json") ? JSON.parse(raw) : parsePolicyYaml(raw);
  const check = validatePolicy(parsed);
  if (!check.ok) {
    throw new Error(`Invalid policy ${resolved}: ${check.errors.join("; ")}`);
  }
  const normalized = {
    workspace_only_reads: true,
    default_egress: "deny",
    max_unapproved_recipients: 1,
    require_human_for_delete: true,
    require_human_for_external_message: true,
    blocked_egress_domains: [],
    allowed_egress_domains: [],
    high_risk_tools: [],
    ...parsed,
  };
  normalized.policy_hash = sha256(normalized);
  normalized.source_file = path.basename(resolved);
  return normalized;
}

export function loadPolicyById(idOrPath, policiesDir = DEFAULT_POLICIES_DIR) {
  if (!idOrPath) return null;
  if (fs.existsSync(idOrPath)) return loadPolicyFile(idOrPath);
  const yamlPath = path.join(policiesDir, `${idOrPath}.yaml`);
  if (fs.existsSync(yamlPath)) return loadPolicyFile(yamlPath);
  const jsonPath = path.join(policiesDir, `${idOrPath}.json`);
  if (fs.existsSync(jsonPath)) return loadPolicyFile(jsonPath);
  throw new Error(`Policy pack not found: ${idOrPath}`);
}

export function listPolicies(policiesDir = DEFAULT_POLICIES_DIR) {
  const files = fs.readdirSync(policiesDir)
    .filter((f) => f.endsWith(".yaml") || f.endsWith(".json"))
    .sort();
  return files.map((f) => loadPolicyFile(path.join(policiesDir, f)));
}

export function matchesProtectedPattern(candidatePath, policy) {
  if (!candidatePath || !policy || !Array.isArray(policy.protected_path_patterns)) return null;
  const hay = String(candidatePath).toLowerCase();
  for (const pat of policy.protected_path_patterns) {
    const p = String(pat || "").toLowerCase();
    if (p && hay.includes(p)) return pat;
  }
  return null;
}
