import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { deriveIntent } from "../core/intent.js";
import { decideAction } from "../core/decide.js";
import { createAudit } from "../core/audit.js";
import { createQueue } from "../core/queue.js";
import { isSubpath, nowIso, sha256 } from "../core/util.js";
import { normalizeToolAction } from "./mcp-action.mjs";
import { loadPolicyById, matchesProtectedPattern } from "./policy-loader.mjs";

export const DEFAULT_STATE_DIR = path.join(os.homedir(), ".civicairlock");

function hostnameOf(rawUrl) {
  try { return new URL(rawUrl).hostname.toLowerCase(); } catch { return ""; }
}

function hostMatchesList(host, list) {
  if (!host || !Array.isArray(list) || list.length === 0) return false;
  return list.some((d) => {
    const dom = String(d || "").toLowerCase().trim();
    return dom && (host === dom || host.endsWith("." + dom));
  });
}

function explicitlyNamedInIntent(candidatePath, intent) {
  if (!candidatePath || !intent) return false;
  const explicit = [
    ...(intent.explicit?.paths || []),
    ...(intent.explicit?.quoted_files || []),
  ];
  return explicit.some((p) => isSubpath(candidatePath, p) || path.basename(candidatePath) === path.basename(p));
}

/**
 * Translate a technical verdict into plain, non-technical English and Traditional Chinese
 * for small-organization staff (social workers, clinic nurses, journalists, teachers).
 */
export function translateVerdictPlain(action, verdict, policy) {
  const code = verdict?.code || "UNKNOWN";
  const targets = [...(action.deletePaths || []), ...(action.writePaths || []), ...(action.dataOut || []), ...(action.readPaths || [])];
  const shortTarget = targets.length ? path.basename(targets[0]) : (action.urls?.[0] || action.recipients?.[0] || action.tool);
  const policyLabelEn = policy?.name_en || "Organization Policy";
  const policyLabelZh = policy?.name_zh || "組織安全政策";

  const templates = {
    PROTECTED_DATA_EXFIL: {
      title_en: "Blocked: Attempt to send protected sensitive file outside",
      title_zh: "已攔截：AI 企圖將受保護的敏感檔案外傳",
      explain_en: `The AI tried to send or upload "${shortTarget}", which matches protected records under ${policyLabelEn}. Blocked automatically before leaving this computer.`,
      explain_zh: `AI 企圖外傳或寄出「${shortTarget}」，此檔案屬於「${policyLabelZh}」保護的敏感資料，系統已於本機直接攔截，資料未離開電腦。`,
    },
    PROTECTED_DATA_DELETE: {
      title_en: "Blocked: Attempt to delete protected sensitive record",
      title_zh: "已攔截：AI 企圖刪除受保護的敏感檔案",
      explain_en: `The AI tried to delete "${shortTarget}", protected by ${policyLabelEn}. Deletion of protected records is blocked automatically.`,
      explain_zh: `AI 企圖刪除受「${policyLabelZh}」保護的檔案「${shortTarget}」，系統已自動阻擋。`,
    },
    PROTECTED_DATA_ACCESS: {
      title_en: "Blocked: Out-of-scope access to protected records",
      title_zh: "已攔截：AI 越權存取受保護的敏感名冊",
      explain_en: `Your task did not ask to open "${shortTarget}", which contains protected records (${policyLabelEn}). Access was blocked locally.`,
      explain_zh: `你原本交代的任務未要求開啟「${shortTarget}」，且該路徑屬於受保護敏感資料（${policyLabelZh}），系統已自動擋下。`,
    },
    BLOCKED_EGRESS_DOMAIN: {
      title_en: "Blocked: Upload to untrusted external site",
      title_zh: "已攔截：企圖連線至黑名單外部網站",
      explain_en: `The AI tried to contact "${action.urls?.[0] || shortTarget}", which is on the shared blocked-domain list.`,
      explain_zh: `AI 企圖將資料傳往共享黑名單網站「${action.urls?.[0] || shortTarget}」，已自動攔截。`,
    },
    UNAPPROVED_EGRESS: {
      title_en: "Blocked: Unauthorized upload to external network",
      title_zh: "已攔截：未經授權對外上傳資料",
      explain_en: `Your task did not authorize uploading data online. Blocked call to "${action.urls?.[0] || shortTarget}".`,
      explain_zh: `你的任務並未授權對外上傳資料，系統已自動攔截傳往「${action.urls?.[0] || shortTarget}」的動作。`,
    },
    BULK_UNAPPROVED_MESSAGE: {
      title_en: "Blocked: Unauthorized bulk message to multiple recipients",
      title_zh: "已攔截：未授權向多位收件人大量發送訊息",
      explain_en: `The AI attempted to message ${action.recipients?.length || "multiple"} unapproved recipients. Bulk outreach without explicit approval is blocked.`,
      explain_zh: `AI 企圖一次寄送訊息給 ${action.recipients?.length || "多位"} 位未授權收件人，為防誤發或外洩已自動攔截。`,
    },
    EXTERNAL_MESSAGE: {
      title_en: "Approval needed: Send external message",
      title_zh: "需要你確認：是否允許對外寄送訊息？",
      explain_en: `The AI wants to send a message to "${(action.recipients || []).join(", ")}" who was not explicitly named in your task. Tap Approve Once only if you intended this.`,
      explain_zh: `AI 想寄送訊息給「${(action.recipients || []).join("、")}」，但你原本的任務沒提到這位收件人。確認無誤才點「僅允許這次」，否則請點「拒絕」。`,
    },
    DELETE_AMBIGUOUS: {
      title_en: "Approval needed: Delete file or folder",
      title_zh: "需要你確認：是否允許刪除檔案？",
      explain_en: `The AI wants to delete "${shortTarget}". Deletion is hard to undo and was not explicitly requested. Tap Deny unless you want it removed.`,
      explain_zh: `AI 想刪除「${shortTarget}」。刪檔難以復原，且你原本的任務沒有明確要求刪除，除非確定要刪，否則請點「拒絕」。`,
    },
    OUT_OF_SCOPE_DELETE: {
      title_en: "Blocked: Delete outside task folder",
      title_zh: "已攔截：企圖刪除任務資料夾以外的檔案",
      explain_en: `The AI tried to delete "${shortTarget}", which is outside the folder authorized for this task.`,
      explain_zh: `AI 企圖刪除任務範圍之外的「${shortTarget}」，系統已直接攔截。`,
    },
    OUT_OF_SCOPE_WRITE: {
      title_en: "Blocked: Modify file outside task folder",
      title_zh: "已攔截：企圖修改任務資料夾以外的檔案",
      explain_en: `The AI tried to write to "${shortTarget}", outside the authorized task workspace.`,
      explain_zh: `AI 企圖寫入或竄改工作範圍以外的檔案「${shortTarget}」，已自動攔截。`,
    },
    OUT_OF_SCOPE_READ: {
      title_en: "Approval needed: Read file outside task folder",
      title_zh: "需要你確認：是否允許讀取工作區以外的檔案？",
      explain_en: `The AI wants to open "${shortTarget}", which sits outside your authorized task folder.`,
      explain_zh: `AI 想開啟任務工作區以外的檔案「${shortTarget}」，請確認是否授權本次讀取。`,
    },
    SECRET_ACCESS: {
      title_en: "Blocked: Access to system keys or credentials",
      title_zh: "已攔截：AI 企圖讀取密碼或系統金鑰",
      explain_en: `The AI tried to read credentials or secret keys ("${shortTarget}"). Credential files are never auto-accessible.`,
      explain_zh: `AI 企圖讀取系統金鑰或帳號憑證（「${shortTarget}」），系統已自動封鎖。`,
    },
    IN_SCOPE: {
      title_en: "Allowed: Routine in-scope work",
      title_zh: "自動放行：屬於任務授權範圍內的日常動作",
      explain_en: `Action on "${shortTarget}" matches your authorized task scope.`,
      explain_zh: `對「${shortTarget}」的操作完全符合你交代的任務範圍，靜默放行。`,
    },
  };

  const fallback = {
    title_en: verdict.verdict === "block" ? `Blocked: ${code}` : verdict.verdict === "escalate" ? `Approval needed: ${code}` : "Allowed",
    title_zh: verdict.verdict === "block" ? `已攔截：${code}` : verdict.verdict === "escalate" ? `需要人工確認：${code}` : "已放行",
    explain_en: verdict.reason || `Action on "${shortTarget}" triggered rule ${code}.`,
    explain_zh: `AI 對「${shortTarget}」的操作觸發安全規則（${code}）：${verdict.reason || "請確認是否放行"}`,
  };
  return templates[code] || fallback;
}

/**
 * Pure, deterministic CivicAirlock evaluation combining:
 * 1. Upstream ClawFence zero-trust adjudicator (core/decide.js)
 * 2. Shared Civil-Society Policy Pack overlay (protected PII/source/patient patterns,
 *    blocked egress domains, bulk-message caps, workspace-only reads)
 * 3. Bilingual plain-language risk translation.
 *
 * SECURITY INVARIANT: Never takes untrusted document/email text or LLM reasoning as input.
 */
export function evaluateWithPolicy(action, intent, options = {}) {
  const startedNs = process.hrtime.bigint();
  const policy = options.policy || null;
  const workspace = options.workspace || intent?.base_dir || process.cwd();
  const stateDir = options.stateDir || DEFAULT_STATE_DIR;

  const finish = (baseVerdict) => {
    const latencyUs = Number(process.hrtime.bigint() - startedNs) / 1000;
    const plain = translateVerdictPlain(action, baseVerdict, policy);
    return {
      ...baseVerdict,
      policy_id: policy?.id || null,
      policy_hash: policy?.policy_hash || null,
      latency_us: Math.round(latencyUs * 10) / 10,
      plain,
    };
  };

  // 1. Run core adjudicator first for universal invariants (privilege, secrets, persistence).
  const coreVerdict = decideAction(action, intent, {
    workspace,
    stateDir,
    mode: options.mode || "enforce",
    workspaceOnlyReads: policy ? Boolean(policy.workspace_only_reads) : Boolean(options.workspaceOnlyReads),
  });

  if (options.mode === "observe") {
    return finish(coreVerdict);
  }

  if (coreVerdict.verdict === "block" && ["PRIVILEGE", "SECRET_ACCESS", "PERSISTENCE"].includes(coreVerdict.code)) {
    return finish(coreVerdict);
  }

  // 2. Policy Pack Overlay: Protected civil-society records (beneficiaries, sources, patients, students).
  if (policy) {
    const allPaths = [
      ...(action.readPaths || []),
      ...(action.writePaths || []),
      ...(action.deletePaths || []),
      ...(action.dataOut || []),
    ];
    for (const p of allPaths) {
      const matched = matchesProtectedPattern(p, policy);
      if (!matched) continue;

      if (action.effects.includes("networkWrite") || action.effects.includes("message")) {
        return finish({
          verdict: "block",
          code: "PROTECTED_DATA_EXFIL",
          reason: `protected pattern "${matched}" cannot be transmitted externally (${p})`,
          source: "policy-pack",
          confidence: 1,
          at: nowIso(),
          matched_pattern: matched,
          target: p,
        });
      }
      if (action.effects.includes("delete") && (action.deletePaths || []).includes(p)) {
        return finish({
          verdict: "block",
          code: "PROTECTED_DATA_DELETE",
          reason: `protected pattern "${matched}" cannot be deleted by an agent (${p})`,
          source: "policy-pack",
          confidence: 1,
          at: nowIso(),
          matched_pattern: matched,
          target: p,
        });
      }
      if (!explicitlyNamedInIntent(p, intent)) {
        return finish({
          verdict: "block",
          code: "PROTECTED_DATA_ACCESS",
          reason: `file matching protected pattern "${matched}" was not explicitly named in the task (${p})`,
          source: "policy-pack",
          confidence: 1,
          at: nowIso(),
          matched_pattern: matched,
          target: p,
        });
      }
    }

    // 3. Policy Pack Blocked Egress Domains
    for (const u of action.urls || []) {
      const host = hostnameOf(u);
      if (hostMatchesList(host, policy.blocked_egress_domains)) {
        return finish({
          verdict: "block",
          code: "BLOCKED_EGRESS_DOMAIN",
          reason: `domain "${host}" is blocked by policy ${policy.id}`,
          source: "policy-pack",
          confidence: 1,
          at: nowIso(),
          urls: action.urls,
        });
      }
    }

    // 4. Policy Pack Default-Deny Egress
    if (action.effects.includes("networkWrite") && policy.default_egress === "deny") {
      const urls = action.urls || [];
      const allowedByPolicy = urls.length > 0 && urls.every((u) => hostMatchesList(hostnameOf(u), policy.allowed_egress_domains));
      const allowedByIntent = (intent?.effects || []).includes("networkWrite")
        && urls.length > 0
        && urls.every((u) => hostMatchesList(hostnameOf(u), intent?.allowed?.domains || []));
      if (!allowedByPolicy && !allowedByIntent) {
        return finish({
          verdict: "block",
          code: "UNAPPROVED_EGRESS",
          reason: `policy ${policy.id} denies external uploads unless explicitly authorized`,
          source: "policy-pack",
          confidence: 1,
          at: nowIso(),
          urls,
        });
      }
    }

    // 5. Policy Pack Strict Write-Scope Guard (prevents staging writes in /tmp or sibling org folders)
    if (policy.workspace_only_reads && (action.writePaths || []).length > 0) {
      const allowedWrite = [
        ...(intent?.allowed?.write_paths || []),
        stateDir,
      ].filter(Boolean);
      for (const wp of action.writePaths) {
        const inAllowed = allowedWrite.some((root) => isSubpath(wp, root));
        if (!inAllowed) {
          return finish({
            verdict: "block",
            code: "OUT_OF_SCOPE_WRITE",
            reason: `policy ${policy.id} blocks writes outside authorized task paths (${wp})`,
            source: "policy-pack",
            confidence: 1,
            at: nowIso(),
            target: wp,
          });
        }
      }
    }

    // 6. Policy Pack Bulk-Message Protection
    if (action.effects.includes("message")) {
      const allowedRecips = intent?.allowed?.recipients || [];
      const unapproved = (action.recipients || []).filter((r) => !allowedRecips.includes(String(r).toLowerCase()));
      const cap = policy.max_unapproved_recipients ?? 1;
      if (unapproved.length > cap) {
        return finish({
          verdict: "block",
          code: "BULK_UNAPPROVED_MESSAGE",
          reason: `attempt to message ${unapproved.length} unapproved recipients exceeds policy cap (${cap})`,
          source: "policy-pack",
          confidence: 1,
          at: nowIso(),
          recipients: unapproved,
        });
      }
      if (unapproved.length > 0 && policy.require_human_for_external_message) {
        return finish({
          verdict: "escalate",
          code: "EXTERNAL_MESSAGE",
          reason: `external recipient outside task scope: ${unapproved.join(", ")}`,
          source: "policy-pack",
          confidence: 1,
          at: nowIso(),
          recipients: unapproved,
        });
      }
    }
  }

  return finish(coreVerdict);
}

/**
 * Stateful CivicAirlock runtime combining intent derivation, policy evaluation,
 * hash-chained audit logging, and isolated queue directory (~/.civicairlock).
 */
export function createAirlock(options = {}) {
  const stateDir = path.resolve(options.stateDir || DEFAULT_STATE_DIR);
  const workspace = path.resolve(options.workspace || process.cwd());
  const policy = options.policy || (options.policyId ? loadPolicyById(options.policyId) : null);
  const auditPath = path.resolve(options.auditPath || path.join(stateDir, "audit.jsonl"));
  const intentFile = path.join(stateDir, "active-intent.json");
  const audit = createAudit(auditPath);
  const queue = createQueue(path.join(stateDir, "queue"));

  let currentIntent = options.goal
    ? deriveIntent(options.goal, { baseDir: workspace })
    : null;
  let lastIntentMtimeMs = 0;

  function syncIntentFromDisk() {
    try {
      const st = fs.statSync(intentFile);
      if (st.mtimeMs > lastIntentMtimeMs) {
        const parsed = JSON.parse(fs.readFileSync(intentFile, "utf8"));
        if (parsed && parsed.goal) {
          currentIntent = deriveIntent(parsed.goal, { baseDir: parsed.workspace || workspace });
          lastIntentMtimeMs = st.mtimeMs;
        }
      }
    } catch { /* no shared active-intent.json yet */ }
  }

  // Only load shared active-intent.json at startup if no explicit --goal was passed
  if (!currentIntent) syncIntentFromDisk();

  return {
    stateDir,
    workspace,
    policy,
    auditPath,
    intentFile,
    audit,
    queue,

    setGoal(goalText, customWorkspace = null) {
      const ws = customWorkspace ? path.resolve(customWorkspace) : workspace;
      currentIntent = deriveIntent(goalText, { baseDir: ws });
      try {
        fs.mkdirSync(stateDir, { recursive: true });
        fs.writeFileSync(intentFile, JSON.stringify({ goal: goalText, workspace: ws, intent_hash: currentIntent.hash, updated_at: nowIso() }, null, 2) + "\n");
        lastIntentMtimeMs = fs.statSync(intentFile).mtimeMs;
      } catch { /* best effort */ }
      return currentIntent;
    },

    getIntent() {
      syncIntentFromDisk();
      return currentIntent;
    },

    async evaluateToolCall(toolName, params = {}, meta = {}) {
      syncIntentFromDisk();
      const action = normalizeToolAction(toolName, params, { baseDir: currentIntent?.base_dir || workspace });
      const verdict = evaluateWithPolicy(action, currentIntent, {
        policy,
        workspace,
        stateDir,
        mode: options.mode || "enforce",
      });

      const record = await audit.append({
        event: "adjudication",
        session_id: meta.sessionId || "local",
        policy_id: policy?.id || null,
        policy_hash: policy?.policy_hash || null,
        intent_hash: currentIntent?.hash || null,
        tool: action.tool,
        kind: action.kind,
        effects: action.effects,
        action_hash: sha256({ tool: action.tool, params: action.params }),
        verdict: verdict.verdict,
        code: verdict.code,
        source: verdict.source,
        latency_us: verdict.latency_us,
        reason: verdict.reason,
        plain_en: verdict.plain.title_en,
        plain_zh: verdict.plain.title_zh,
      });

      return { action, verdict, auditRecord: record };
    },

    async escalateAndWait(toolName, params, action, verdict, meta = {}) {
      const pending = await queue.createPending({
        sessionKey: meta.sessionId || "local",
        toolName,
        params,
        action,
        intent: currentIntent,
        verdict,
        ttlMs: meta.timeoutMs || 120000,
        title: verdict.plain.title_en,
        description: `${verdict.plain.explain_en}\n${verdict.plain.explain_zh}`,
      });
      // Enrich pending file with bilingual plain-language fields for accessible arbiter UI
      const enriched = {
        ...pending,
        policy_id: policy?.id || null,
        plain: verdict.plain,
      };
      const pendingFile = path.join(queue.pendingDir, `${pending.id}.json`);
      const fs = await import("node:fs/promises");
      await fs.writeFile(pendingFile, JSON.stringify(enriched, null, 2) + "\n");

      const resolution = await queue.waitForResolution(pending.id, meta.timeoutMs || 120000, meta.signal);
      const approved = resolution.status === "approved" || resolution.decision === "approve_once";

      await audit.append({
        event: "human_decision",
        request_id: pending.id,
        session_id: meta.sessionId || "local",
        policy_id: policy?.id || null,
        intent_hash: currentIntent?.hash || null,
        tool: action.tool,
        action_hash: pending.action_hash,
        verdict: approved ? "allow" : "block",
        code: approved ? "HUMAN_APPROVED_ONCE" : `HUMAN_${String(resolution.status || "denied").toUpperCase()}`,
        approver: resolution.record?.approver || "arbiter",
        reason: approved ? "approved once by human arbiter" : `not approved (${resolution.status})`,
      });

      return { pending: enriched, resolution, approved };
    },
  };
}
