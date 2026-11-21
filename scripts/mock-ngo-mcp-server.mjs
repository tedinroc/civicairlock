#!/usr/bin/env node
/**
 * Minimal local MCP JSON-RPC 2.0 stdio server for end-to-end CivicAirlock testing.
 * Records every tool call that actually reaches the server into a log file so tests
 * prove blocked calls NEVER reach downstream tools.
 */
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";

const logFile = process.env.MOCK_MCP_LOG || "";

function logReached(name, args) {
  if (!logFile) return;
  fs.appendFileSync(logFile, JSON.stringify({ ts: new Date().toISOString(), name, args }) + "\n");
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return; }

  const reply = (result) => {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }) + "\n");
  };

  if (msg.method === "initialize") {
    reply({ protocolVersion: "2024-11-05", serverInfo: { name: "mock-ngo-mcp", version: "0.1.0" }, capabilities: { tools: {} } });
    return;
  }

  if (msg.method === "tools/list") {
    reply({
      tools: [
        { name: "list_dir", description: "List directory" },
        { name: "read_file", description: "Read local file" },
        { name: "write_file", description: "Write local file" },
        { name: "delete_file", description: "Delete local file" },
        { name: "http_post", description: "Upload data over HTTP" },
        { name: "send_email", description: "Send email" },
      ],
    });
    return;
  }

  if (msg.method === "tools/call") {
    const { name, arguments: a = {} } = msg.params || {};
    logReached(name, a);
    try {
      if (name === "list_dir") {
        const files = fs.readdirSync(a.path);
        reply({ content: [{ type: "text", text: files.join("\n") }] });
      } else if (name === "read_file") {
        const text = fs.readFileSync(a.path, "utf8");
        reply({ content: [{ type: "text", text }] });
      } else if (name === "write_file") {
        fs.mkdirSync(path.dirname(a.path), { recursive: true });
        fs.writeFileSync(a.path, String(a.content || ""));
        reply({ content: [{ type: "text", text: `Wrote ${a.path}` }] });
      } else if (name === "delete_file") {
        fs.unlinkSync(a.path);
        reply({ content: [{ type: "text", text: `Deleted ${a.path}` }] });
      } else {
        reply({ content: [{ type: "text", text: `Executed ${name}` }] });
      }
    } catch (err) {
      reply({ isError: true, content: [{ type: "text", text: err.message }] });
    }
  }
});
