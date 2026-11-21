#!/usr/bin/env node
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { createQueue } from "../core/queue.js";
import { createAudit } from "../core/audit.js";
import { deriveIntent } from "../core/intent.js";

export const DEFAULT_ARBITER_PORT = 8791;
export const DEFAULT_STATE_DIR = path.join(os.homedir(), ".civicairlock");

const HTML = `<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CivicAirlock — Plain-Language Human Veto / 人類白話否決卡</title>
<style>
  :root {
    --bg: #f8fafc; --card: #ffffff; --text: #0f172a; --muted: #475569;
    --border: #cbd5e1; --accent: #0f4c81; --danger: #b91c1c; --ok: #15803d;
    --warn-bg: #fef3c7; --warn-border: #b45309; --focus: #2563eb;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Noto Sans TC", "Segoe UI", sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
  a:focus-visible, button:focus-visible, summary:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
  header { background: var(--card); border-bottom: 1px solid var(--border); padding: 1rem 1.25rem; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .75rem; }
  h1 { font-size: 1.2rem; margin: 0; }
  .badge { display: inline-block; padding: .2rem .55rem; border-radius: 999px; font-size: .82rem; font-weight: 700; background: #e0f2fe; color: #075985; }
  main { max-width: 760px; margin: 1.25rem auto; padding: 0 1rem 3rem; }
  .lang-btn { min-height: 44px; padding: .5rem .9rem; border: 2px solid var(--accent); border-radius: 8px; background: var(--card); color: var(--accent); font-weight: 700; cursor: pointer; }
  .card { background: var(--card); border: 2px solid var(--warn-border); border-radius: 14px; padding: 1.25rem; margin-bottom: 1rem; box-shadow: 0 2px 8px rgba(15,23,42,.06); }
  .card h2 { margin: 0 0 .5rem; font-size: 1.15rem; color: #7c2d12; }
  .explain { font-size: 1.05rem; margin: .5rem 0 1rem; }
  .meta { font-size: .9rem; color: var(--muted); background: #f1f5f9; padding: .6rem .8rem; border-radius: 8px; margin-bottom: 1rem; }
  .actions { display: grid; grid-template-columns: 1fr 1fr; gap: .75rem; }
  .btn { min-height: 54px; font-size: 1.05rem; font-weight: 700; border-radius: 10px; border: 0; cursor: pointer; padding: .75rem 1rem; }
  .btn-deny { background: var(--danger); color: #ffffff; }
  .btn-allow { background: var(--ok); color: #ffffff; }
  .empty { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 2rem 1.25rem; text-align: center; color: var(--muted); }
  details { margin-top: .9rem; }
  pre { background: #0f172a; color: #e2e8f0; padding: .75rem; border-radius: 8px; overflow-x: auto; font-size: .85rem; }
  .sr-live { min-height: 1.5rem; margin-bottom: .75rem; font-weight: 600; color: var(--accent); }
  .audit-list { margin-top: 2rem; }
  .audit-row { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: .75rem 1rem; margin-bottom: .5rem; display: flex; justify-content: space-between; align-items: center; gap: .75rem; flex-wrap: wrap; }
  .pill { font-size: .8rem; font-weight: 700; padding: .15rem .5rem; border-radius: 6px; }
  .pill-block { background: #fee2e2; color: #991b1b; }
  .pill-allow { background: #dcfce7; color: #166534; }
  .pill-escalate { background: #fef3c7; color: #92400e; }
</style>
</head>
<body>
<header>
  <div>
    <h1 id="page-title">CivicAirlock 人類白話否決卡</h1>
    <span class="badge" id="status-badge">本機離線運行 · 127.0.0.1</span>
  </div>
  <button type="button" class="lang-btn" id="lang-toggle" aria-label="Switch language">English / 繁體中文</button>
</header>
<main>
  <div id="live-region" class="sr-live" role="status" aria-live="polite"></div>
  <section aria-labelledby="goal-heading" style="background:var(--card);border:1px solid var(--border);border-radius:14px;padding:1.1rem;margin-bottom:1.25rem;">
    <h2 id="goal-heading" style="margin:0 0 .45rem;font-size:1.1rem;">目前任務範圍（免重啟 MCP 即時生效）</h2>
    <p id="goal-hint" style="margin:0 0 .6rem;font-size:.9rem;color:var(--muted);">輸入今天要讓 AI 處理的資料夾與目的，例如「整理 ~/Grants 補助 PDF 並輸出 summary.md」，系統會即時更新本地安全氣閘範圍。</p>
    <div style="display:flex;gap:.5rem;flex-wrap:wrap;">
      <label for="goal-input" class="sr-only" style="position:absolute;left:-9999px;">Task Scope</label>
      <input id="goal-input" type="text" style="flex:1;min-width:220px;min-height:44px;padding:.5rem .75rem;border:1px solid var(--border);border-radius:8px;font-size:.95rem;" placeholder="Summarize ~/Grants and save summary.md">
      <button type="button" class="lang-btn" id="goal-save-btn">鎖定範圍</button>
    </div>
    <div id="goal-current" style="margin-top:.55rem;font-size:.86rem;color:var(--muted);"></div>
  </section>
  <section aria-labelledby="pending-heading">
    <h2 id="pending-heading">待確認的高風險動作</h2>
    <div id="pending-container"></div>
  </section>
  <section class="audit-list" aria-labelledby="audit-heading">
    <h2 id="audit-heading">近期稽核紀錄（雜湊鏈驗證）</h2>
    <div id="audit-container"></div>
  </section>
</main>
<script>
let lang = "zh";
const I18N = {
  zh: {
    pageTitle: "CivicAirlock 人類白話否決卡",
    badge: "本機離線運行 · 零雲端上傳",
    pendingHeading: "待確認的高風險動作",
    auditHeading: "近期稽核紀錄（防竄改雜湊鏈）",
    empty: "目前沒有需要你確認的動作。範圍內的日常操作皆安全靜默放行。",
    deny: "拒絕（安全預設）",
    allow: "僅允許這一次",
    tech: "檢視技術細節",
    goalLabel: "原本交代的任務：",
    decidedDeny: "已拒絕該動作並寫入稽核回執。",
    decidedAllow: "已單次授權該動作並寫入稽核回執。",
    auditEmpty: "尚無稽核紀錄。",
    goalHeading: "目前任務範圍（免重啟 MCP 即時生效）",
    goalHint: "輸入今天要讓 AI 處理的資料夾與目的，例如「整理 ~/Grants 補助 PDF 並輸出 summary.md」，系統會即時更新本地安全氣閘範圍。",
    goalSave: "鎖定範圍",
    goalSaved: "已即時鎖定新任務範圍（MCP 代理無須重啟）。",
    goalNone: "尚未設定任務範圍（預設：唯讀允許，所有寫入／刪檔／外寄皆暫停詢問）。",
  },
  en: {
    pageTitle: "CivicAirlock — Plain-Language Human Veto",
    badge: "Local Offline Arbiter · Zero Cloud Telemetry",
    pendingHeading: "Actions Waiting for Your Approval",
    auditHeading: "Recent Tamper-Evident Audit Log",
    empty: "No actions waiting right now. Routine in-scope work is running safely.",
    deny: "Deny (Safe Default)",
    allow: "Approve Once",
    tech: "Show technical details",
    goalLabel: "Original task: ",
    decidedDeny: "Action denied and recorded in the tamper-evident audit log.",
    decidedAllow: "Action approved once and recorded in the audit log.",
    auditEmpty: "No audit records yet.",
    goalHeading: "Active Task Scope (Live Hot-Reload for MCP)",
    goalHint: "Describe today's folder and task (e.g. 'Summarize ~/Grants and save summary.md'). Running MCP proxies pick up the new boundary immediately.",
    goalSave: "Lock Scope",
    goalSaved: "New task scope locked and synced to running MCP proxies.",
    goalNone: "No active scope set (default: read-only allowed; mutating actions escalate).",
  }
};

function t(k) { return I18N[lang][k]; }
function esc(s) { return String(s || "").replace(/[&<>"]/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;" }[c])); }

function renderStatic() {
  document.documentElement.lang = lang === "zh" ? "zh-Hant" : "en";
  document.getElementById("page-title").textContent = t("pageTitle");
  document.getElementById("status-badge").textContent = t("badge");
  document.getElementById("goal-heading").textContent = t("goalHeading");
  document.getElementById("goal-hint").textContent = t("goalHint");
  document.getElementById("goal-save-btn").textContent = t("goalSave");
  document.getElementById("pending-heading").textContent = t("pendingHeading");
  document.getElementById("audit-heading").textContent = t("auditHeading");
}

async function saveGoal() {
  const goal = document.getElementById("goal-input").value.trim();
  if (!goal) return;
  const res = await fetch("/api/goal", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ goal })
  });
  if (res.ok) {
    document.getElementById("live-region").textContent = t("goalSaved");
    await refresh();
  }
}

async function decide(id, decision) {
  const res = await fetch("/api/decide", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id, decision, approver: "local-arbiter-ui" })
  });
  if (res.ok) {
    document.getElementById("live-region").textContent = decision === "approve_once" ? t("decidedAllow") : t("decidedDeny");
    await refresh();
  }
}

async function refresh() {
  const [pRes, aRes, gRes] = await Promise.all([fetch("/api/pending"), fetch("/api/audit"), fetch("/api/goal")]);
  const pending = (await pRes.json()).pending || [];
  const audit = (await aRes.json()).entries || [];
  const goalData = await gRes.json();
  const gBox = document.getElementById("goal-current");
  gBox.textContent = goalData.goal ? (t("goalLabel") + goalData.goal + " [" + (goalData.intent_hash || "").slice(0, 10) + "]") : t("goalNone");

  const pBox = document.getElementById("pending-container");
  if (!pending.length) {
    pBox.innerHTML = '<div class="empty">' + esc(t("empty")) + '</div>';
  } else {
    pBox.innerHTML = pending.map(item => {
      const title = lang === "zh" ? (item.plain?.title_zh || item.title) : (item.plain?.title_en || item.title);
      const explain = lang === "zh" ? (item.plain?.explain_zh || item.description) : (item.plain?.explain_en || item.description);
      return '<article class="card">'
        + '<h2>' + esc(title) + '</h2>'
        + '<p class="explain">' + esc(explain) + '</p>'
        + '<div class="meta"><strong>' + esc(t("goalLabel")) + '</strong>' + esc(item.intent_goal || "-") + '</div>'
        + '<div class="actions">'
        + '<button type="button" class="btn btn-deny" data-id="' + esc(item.id) + '" data-dec="deny">' + esc(t("deny")) + '</button>'
        + '<button type="button" class="btn btn-allow" data-id="' + esc(item.id) + '" data-dec="approve_once">' + esc(t("allow")) + '</button>'
        + '</div>'
        + '<details><summary>' + esc(t("tech")) + '</summary><pre>' + esc(JSON.stringify({ id: item.id, code: item.code, tool: item.tool, display: item.action?.display, policy_id: item.policy_id }, null, 2)) + '</pre></details>'
        + '</article>';
    }).join("");
    pBox.querySelectorAll("button[data-id]").forEach(btn => {
      btn.addEventListener("click", () => decide(btn.dataset.id, btn.dataset.dec));
    });
  }

  const aBox = document.getElementById("audit-container");
  if (!audit.length) {
    aBox.innerHTML = '<div class="empty">' + esc(t("auditEmpty")) + '</div>';
  } else {
    aBox.innerHTML = audit.slice(-15).reverse().map(r => {
      const cls = r.verdict === "allow" ? "pill-allow" : r.verdict === "block" ? "pill-block" : "pill-escalate";
      const label = lang === "zh" ? (r.plain_zh || r.code) : (r.plain_en || r.code);
      return '<div class="audit-row"><div><strong>' + esc(r.tool || r.event) + '</strong> — ' + esc(label) + '</div><span class="pill ' + cls + '">' + esc(String(r.verdict || "").toUpperCase()) + ' · ' + esc(r.code) + '</span></div>';
    }).join("");
  }
}

document.getElementById("lang-toggle").addEventListener("click", () => {
  lang = lang === "zh" ? "en" : "zh";
  renderStatic();
  refresh();
});
document.getElementById("goal-save-btn").addEventListener("click", saveGoal);
document.getElementById("goal-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") saveGoal();
});

renderStatic();
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>`;

export function startArbiterServer(options = {}) {
  const port = options.port !== undefined && options.port !== null ? Number(options.port) : DEFAULT_ARBITER_PORT;
  const host = options.host || "127.0.0.1";
  const stateDir = path.resolve(options.stateDir || DEFAULT_STATE_DIR);
  const queue = createQueue(path.join(stateDir, "queue"));
  const audit = createAudit(path.join(stateDir, "audit.jsonl"));

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${host}:${port}`);

    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(HTML);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "civicairlock-arbiter", port, stateDir }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/pending") {
      const pending = await queue.listPending();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ pending }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/audit") {
      const entries = await audit.read(50);
      const verified = await audit.verify();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: verified.ok, total: verified.entries, entries }));
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/goal") {
      const intentFile = path.join(stateDir, "active-intent.json");
      let data = { goal: null, intent_hash: null };
      try { data = JSON.parse(fs.readFileSync(intentFile, "utf8")); } catch { /* empty */ }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/goal") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      try {
        const body = JSON.parse(raw || "{}");
        const goal = String(body.goal || "").trim();
        if (!goal) throw new Error("goal is required");
        const ws = body.workspace ? path.resolve(body.workspace) : process.cwd();
        const card = deriveIntent(goal, { baseDir: ws });
        const payload = { goal, workspace: ws, intent_hash: card.hash, effects: card.effects, updated_at: new Date().toISOString() };
        fs.mkdirSync(stateDir, { recursive: true });
        fs.writeFileSync(path.join(stateDir, "active-intent.json"), JSON.stringify(payload, null, 2) + "\n");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, ...payload }));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: err.message }));
      }
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/decide") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      try {
        const body = JSON.parse(raw || "{}");
        const decision = body.decision === "approve_once" ? "approve_once" : "deny";
        const out = await queue.resolvePending(body.id, decision, body.approver || "arbiter");
        res.writeHead(out.ok ? 200 : 400, { "Content-Type": "application/json" });
        res.end(JSON.stringify(out));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: err.message }));
      }
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: false, error: "not-found" }));
  });

  return new Promise((resolve) => {
    server.listen(port, host, () => {
      const addr = server.address();
      const boundPort = typeof addr === "object" && addr ? addr.port : port;
      resolve({ server, port: boundPort, host, stateDir, url: `http://${host}:${boundPort}` });
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const getFlag = (name, def) => {
    const idx = args.indexOf(name);
    return idx >= 0 && args[idx + 1] ? args[idx + 1] : def;
  };
  const port = Number(getFlag("--port", DEFAULT_ARBITER_PORT));
  const stateDir = getFlag("--dir", DEFAULT_STATE_DIR);
  startArbiterServer({ port, stateDir }).then(({ url }) => {
    console.log(`CivicAirlock Arbiter listening on ${url} (stateDir: ${path.resolve(stateDir)})`);
  });
}
