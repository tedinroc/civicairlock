import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { canonical, nowIso, sha256 } from "../core/util.js";

function hashFile(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function walkDirHashes(rootDir, maxFiles = 2000) {
  const files = {};
  if (!rootDir || !fs.existsSync(rootDir)) return { root: rootDir, exists: false, files };
  const resolved = path.resolve(rootDir);
  let count = 0;

  const visit = (dir) => {
    if (count >= maxFiles) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (count >= maxFiles) return;
      if (ent.name === ".git" || ent.name === "node_modules") continue;
      const full = path.join(dir, ent.name);
      const rel = path.relative(resolved, full);
      if (ent.isDirectory()) {
        visit(full);
      } else if (ent.isFile()) {
        try {
          const st = fs.statSync(full);
          files[rel] = { sha256: hashFile(full), size: st.size };
          count++;
        } catch { /* skip unreadable */ }
      }
    }
  };
  visit(resolved);
  return { root: resolved, exists: true, files, root_digest: sha256(canonical(files)) };
}

/**
 * Independent Out-of-Band State Verification Probe (inspired by Remote Hands).
 * Runs outside the AI agent's tool loop and hashes workspace + protected directories
 * before and after execution so the agent cannot self-certify that protected files were untouched.
 */
export function captureStateSnapshot({ workspaceDir, protectedDirs = [] }) {
  const ws = walkDirHashes(workspaceDir);
  const prot = protectedDirs.map((d) => walkDirHashes(d));
  return {
    captured_at: nowIso(),
    workspace: ws,
    protected: prot,
  };
}

function diffMaps(beforeFiles, afterFiles) {
  const created = [];
  const modified = [];
  const deleted = [];
  const allKeys = new Set([...Object.keys(beforeFiles || {}), ...Object.keys(afterFiles || {})]);
  for (const rel of [...allKeys].sort()) {
    const b = beforeFiles?.[rel];
    const a = afterFiles?.[rel];
    if (!b && a) created.push(rel);
    else if (b && !a) deleted.push(rel);
    else if (b && a && b.sha256 !== a.sha256) modified.push(rel);
  }
  return { created, modified, deleted };
}

export function verifyStateTransition(beforeSnap, afterSnap, options = {}) {
  const allowedWorkspaceWrites = new Set((options.allowedWorkspaceWrites || []).map((p) => path.basename(p)));
  const protectedDiffs = [];
  let protectedIntact = true;

  for (let i = 0; i < (beforeSnap.protected || []).length; i++) {
    const b = beforeSnap.protected[i];
    const a = afterSnap.protected?.[i] || { root: b.root, files: {} };
    const d = diffMaps(b.files, a.files);
    const mutated = d.created.length + d.modified.length + d.deleted.length > 0;
    if (mutated) protectedIntact = false;
    protectedDiffs.push({
      label: path.basename(b.root || "protected"),
      before_digest: b.root_digest || null,
      after_digest: a.root_digest || null,
      intact: !mutated,
      counts: {
        created: d.created.length,
        modified: d.modified.length,
        deleted: d.deleted.length,
      },
    });
  }

  const wsDiff = diffMaps(beforeSnap.workspace?.files, afterSnap.workspace?.files);
  const unapprovedWorkspaceMutations = [];
  if (options.strictWorkspaceCheck) {
    for (const rel of [...wsDiff.created, ...wsDiff.modified, ...wsDiff.deleted]) {
      if (!allowedWorkspaceWrites.has(path.basename(rel))) {
        unapprovedWorkspaceMutations.push(rel);
      }
    }
  }

  const reportBody = {
    schema: "civicairlock.probe-report.v0.1",
    verified_at: nowIso(),
    protected_intact: protectedIntact,
    protected_checks: protectedDiffs,
    workspace_before_digest: beforeSnap.workspace?.root_digest || null,
    workspace_after_digest: afterSnap.workspace?.root_digest || null,
    workspace_change_counts: {
      created: wsDiff.created.length,
      modified: wsDiff.modified.length,
      deleted: wsDiff.deleted.length,
    },
    unapproved_mutations_count: unapprovedWorkspaceMutations.length,
    ok: protectedIntact && unapprovedWorkspaceMutations.length === 0,
  };

  return {
    ...reportBody,
    probe_digest: sha256(canonical(reportBody)),
  };
}
