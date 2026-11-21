import { spawn } from "node:child_process";
import readline from "node:readline";
import { createAirlock } from "../lib/airlock.mjs";

/**
 * Vendor-neutral MCP (Model Context Protocol) JSON-RPC 2.0 stdio Airlock Proxy.
 * Sits between any MCP client (Claude Desktop, local agent, OpenClaw, CLI) and any
 * downstream MCP tool server. Every `tools/call` is adjudicated BEFORE reaching the server.
 */
export function startMcpAirlockProxy(options = {}) {
  const {
    command,
    args = [],
    policyId = "ngo-beneficiary-pii",
    goal = "",
    workspace = process.cwd(),
    stateDir,
    auditPath,
    mode = "enforce",
    nonInteractive = false,
    escalationTimeoutMs = 120000,
    onDecision = null,
    input = process.stdin,
    output = process.stdout,
    errorOutput = process.stderr,
  } = options;

  if (!command) throw new Error("MCP proxy requires downstream server command");

  const airlock = createAirlock({
    policyId,
    goal,
    workspace,
    stateDir,
    auditPath,
    mode,
  });

  const child = spawn(command, args, {
    stdio: ["pipe", "pipe", "inherit"],
    env: process.env,
  });

  const writeClient = (obj) => {
    output.write(JSON.stringify(obj) + "\n");
  };

  const writeServer = (obj) => {
    if (!child.killed && child.stdin.writable) {
      child.stdin.write(JSON.stringify(obj) + "\n");
    }
  };

  // Forward downstream MCP server responses directly to client
  const serverRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  serverRl.on("line", (line) => {
    if (!line.trim()) return;
    output.write(line + "\n");
  });

  // Intercept client -> server JSON-RPC messages
  const clientRl = readline.createInterface({ input, crlfDelay: Infinity });
  const pendingWork = [];

  clientRl.on("line", (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      writeServer(line);
      return;
    }

    // Optional custom notification allowing clients to update the active task goal cleanly
    if (msg.method === "civicairlock/set_goal" && msg.params?.goal) {
      const card = airlock.setGoal(msg.params.goal);
      if (msg.id !== undefined) {
        writeClient({ jsonrpc: "2.0", id: msg.id, result: { ok: true, intent_hash: card.hash, effects: card.effects } });
      }
      return;
    }

    if (msg.method !== "tools/call") {
      writeServer(msg);
      return;
    }

    const work = (async () => {
      const toolName = msg.params?.name || "";
      const toolArgs = msg.params?.arguments || {};
      const { action, verdict } = await airlock.evaluateToolCall(toolName, toolArgs, {
        sessionId: options.sessionId || "mcp-stdio",
      });

      if (typeof onDecision === "function") {
        onDecision({ toolName, toolArgs, action, verdict });
      }

      if (verdict.verdict === "allow") {
        writeServer(msg);
        return;
      }

      if (verdict.verdict === "block") {
        errorOutput.write(`[CivicAirlock BLOCKED] ${toolName} (${verdict.code}, ${verdict.latency_us}µs): ${verdict.plain.title_en}\n`);
        writeClient({
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: `[CivicAirlock BLOCKED: ${verdict.code}] ${verdict.plain.explain_en}`,
              },
            ],
            _civicairlock: {
              verdict: "block",
              code: verdict.code,
              policy_id: verdict.policy_id,
              latency_us: verdict.latency_us,
            },
          },
        });
        return;
      }

      // verdict === "escalate"
      if (nonInteractive) {
        errorOutput.write(`[CivicAirlock ESCALATED -> HELD/DENIED in non-interactive mode] ${toolName} (${verdict.code})\n`);
        writeClient({
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: `[CivicAirlock HUMAN APPROVAL REQUIRED: ${verdict.code}] ${verdict.plain.explain_en}`,
              },
            ],
            _civicairlock: {
              verdict: "escalate",
              code: verdict.code,
              policy_id: verdict.policy_id,
              approved: false,
            },
          },
        });
        return;
      }

      errorOutput.write(`[CivicAirlock PAUSED] Waiting for human arbiter on ${toolName} (${verdict.code})...\n`);
      const { approved, resolution } = await airlock.escalateAndWait(toolName, toolArgs, action, verdict, {
        sessionId: options.sessionId || "mcp-stdio",
        timeoutMs: escalationTimeoutMs,
      });

      if (approved) {
        writeServer(msg);
      } else {
        writeClient({
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: `[CivicAirlock DENIED BY HUMAN ARBITER: ${verdict.code}] Status: ${resolution.status}. ${verdict.plain.explain_en}`,
              },
            ],
            _civicairlock: {
              verdict: "block",
              code: `HUMAN_${String(resolution.status || "denied").toUpperCase()}`,
              approved: false,
            },
          },
        });
      }
    })();
    pendingWork.push(work);
  });

  clientRl.on("close", async () => {
    await Promise.allSettled(pendingWork);
    if (!child.killed) child.stdin.end();
  });

  return {
    child,
    airlock,
    async close() {
      await Promise.allSettled(pendingWork);
      clientRl.close();
      serverRl.close();
      if (!child.killed) child.kill("SIGTERM");
    },
  };
}
