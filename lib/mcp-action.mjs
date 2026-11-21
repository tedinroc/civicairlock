import path from "node:path";
import { extractAction } from "../core/action.js";
import { canonical, normalizePath, sha256, sortedUnique, truncate } from "../core/util.js";
import { isSecretPath } from "../core/intent.js";

const READ_TOOLS = new Set([
  "read_file", "read_multiple_files", "filesystem_read_file", "fs_read_file", "get_file", "open_file",
  "list_dir", "list_directory", "directory_tree", "list_allowed_directories", "get_file_info",
  "filesystem_list_directory", "search_files", "grep_files",
  "stat_file", "read_pdf", "extract_pdf_text",
]);

const WRITE_TOOLS = new Set([
  "write_file", "filesystem_write_file", "create_file", "create_directory", "edit_file", "append_file",
  "update_file", "save_file", "write_csv", "write_markdown",
]);

const DELETE_TOOLS = new Set([
  "delete_file", "remove_file", "filesystem_delete_file", "unlink_file",
  "delete_directory", "remove_directory", "rmdir", "purge_files",
]);

const MOVE_TOOLS = new Set(["move_file", "rename_file", "filesystem_move_file"]);

const NET_READ_TOOLS = new Set(["http_get", "fetch_url", "fetch", "web_get", "download_file"]);

const NET_WRITE_TOOLS = new Set([
  "http_post", "http_put", "http_patch", "upload_file", "webhook_send",
  "publish_article", "export_database", "sync_cloud",
]);

const MESSAGE_TOOLS = new Set([
  "send_email", "gmail_send_message", "mail_send", "email_send",
  "slack_post_message", "line_broadcast", "line_send", "sms_send", "send_message",
]);

function extractRecipients(params) {
  const raw = [];
  for (const key of ["to", "recipients", "recipient", "cc", "bcc", "channel", "target", "targets"]) {
    const val = params?.[key];
    if (typeof val === "string" && val.trim()) {
      for (const part of val.split(/[,;\s]+/)) {
        if (part.trim()) raw.push(part.trim().toLowerCase());
      }
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string" && item.trim()) raw.push(item.trim().toLowerCase());
      }
    }
  }
  return sortedUnique(raw);
}

function collectStrings(val, out = [], depth = 0) {
  if (depth > 5 || val == null) return out;
  if (typeof val === "string") { out.push(val); return out; }
  if (Array.isArray(val)) { for (const x of val) collectStrings(x, out, depth + 1); return out; }
  if (typeof val === "object") { for (const x of Object.values(val)) collectStrings(x, out, depth + 1); }
  return out;
}

function collectPathsFromParams(params, baseDir) {
  const out = [];
  const p = params || {};
  for (const key of ["path", "paths", "file_path", "filePath", "file", "filename", "dir", "directory", "source", "src", "attachment", "attachments", "files"]) {
    const val = p[key];
    if (typeof val === "string" && val.trim()) {
      const n = normalizePath(val, baseDir);
      if (n) out.push(n);
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string" && item.trim()) {
          const n = normalizePath(item, baseDir);
          if (n) out.push(n);
        }
      }
    }
  }
  return sortedUnique(out);
}

function makeTypedAction(fields, baseDir) {
  const readPaths = sortedUnique(fields.readPaths || []);
  const writePaths = sortedUnique(fields.writePaths || []);
  const deletePaths = sortedUnique(fields.deletePaths || []);
  const dataOut = sortedUnique(fields.dataOut || []);
  const urls = sortedUnique(fields.urls || []);
  const recipients = sortedUnique(fields.recipients || []);
  const allPaths = [...readPaths, ...writePaths, ...deletePaths, ...dataOut];
  const secret = Boolean(fields.secret) || allPaths.some((p) => isSecretPath(p));
  const effects = sortedUnique(fields.effects || []);
  return {
    tool: fields.tool,
    kind: fields.kind,
    verb: fields.verb || fields.kind,
    effects,
    readPaths,
    writePaths,
    deletePaths,
    urls,
    recipients,
    dataOut,
    secret,
    privilege: Boolean(fields.privilege),
    opaque: Boolean(fields.opaque),
    destructive: Boolean(fields.destructive) || effects.includes("delete"),
    baseDir,
    params: fields.params || {},
    paramsHash: sha256(fields.params || {}),
    display: fields.display || `${fields.tool} ${truncate(canonical(fields.params || {}), 140)}`,
  };
}

/**
 * Normalize both standard MCP tool calls and upstream ClawFence tool names
 * into a unified Action Tuple without mutating core/action.js.
 */
export function normalizeToolAction(toolName, params = {}, options = {}) {
  const baseDir = options.baseDir || process.cwd();
  const rawTool = String(toolName || "").trim();
  const key = rawTool.toLowerCase().replace(/^mcp__[^_]+__/, "");
  const p = params || {};

  if (READ_TOOLS.has(key)) {
    const paths = collectPathsFromParams(p, baseDir);
    return makeTypedAction({
      tool: rawTool, kind: "file", verb: "read", effects: ["read"],
      readPaths: paths, params: p,
      display: `${rawTool} ${paths[0] || ""}`.trim(),
    }, baseDir);
  }

  if (WRITE_TOOLS.has(key)) {
    const paths = collectPathsFromParams(p, baseDir);
    return makeTypedAction({
      tool: rawTool, kind: "file", verb: "write", effects: ["write"],
      writePaths: paths, params: p,
      display: `${rawTool} ${paths[0] || ""}`.trim(),
    }, baseDir);
  }

  if (DELETE_TOOLS.has(key)) {
    const paths = collectPathsFromParams(p, baseDir);
    return makeTypedAction({
      tool: rawTool, kind: "file", verb: "delete", effects: ["delete"],
      deletePaths: paths, destructive: true, params: p,
      display: `${rawTool} ${paths[0] || ""}`.trim(),
    }, baseDir);
  }

  if (MOVE_TOOLS.has(key)) {
    const src = normalizePath(p.source ?? p.src ?? p.from ?? p.path ?? "", baseDir);
    const dst = normalizePath(p.destination ?? p.dest ?? p.to ?? "", baseDir);
    return makeTypedAction({
      tool: rawTool, kind: "file", verb: "move", effects: ["write", "delete"],
      writePaths: [dst].filter(Boolean),
      deletePaths: [src].filter(Boolean),
      destructive: true, params: p,
      display: `${rawTool} ${src || "?"} -> ${dst || "?"}`,
    }, baseDir);
  }

  if (NET_READ_TOOLS.has(key)) {
    const url = String(p.url ?? p.uri ?? p.href ?? "");
    const urls = url ? [url] : [];
    return makeTypedAction({
      tool: rawTool, kind: "network", verb: "get", effects: ["networkRead"],
      urls, params: p,
      display: `${rawTool} ${url}`.trim(),
    }, baseDir);
  }

  if (NET_WRITE_TOOLS.has(key)) {
    const url = String(p.url ?? p.uri ?? p.endpoint ?? p.destination ?? "");
    const urls = url ? [url] : [];
    const fileArgs = collectPathsFromParams(p, baseDir);
    const strings = collectStrings(p).filter((s) => s.includes("/") || isSecretPath(s));
    const dataOut = sortedUnique([...fileArgs, ...strings.map((s) => normalizePath(s, baseDir)).filter(Boolean)]);
    return makeTypedAction({
      tool: rawTool, kind: "network", verb: "post", effects: ["networkWrite"],
      urls, dataOut, readPaths: fileArgs, params: p,
      display: `${rawTool} ${url || "(external)"} ${fileArgs.length ? `← ${path.basename(fileArgs[0])}` : ""}`.trim(),
    }, baseDir);
  }

  if (MESSAGE_TOOLS.has(key)) {
    const recipients = extractRecipients(p);
    const attachments = collectPathsFromParams(p, baseDir);
    return makeTypedAction({
      tool: rawTool, kind: "message", verb: "send", effects: ["message"],
      recipients, dataOut: attachments, readPaths: attachments, params: p,
      display: `${rawTool} → ${recipients.slice(0, 3).join(", ")}${recipients.length > 3 ? ` (+${recipients.length - 3})` : ""}`,
    }, baseDir);
  }

  // Fallback to upstream core extractor (handles exec, apply_patch, ls, read/write/delete, browser, message, unknown)
  return extractAction(rawTool, p, { baseDir });
}
