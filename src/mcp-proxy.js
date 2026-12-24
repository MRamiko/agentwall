import { spawn } from 'node:child_process';
import { evaluate } from './engine.js';
import { loadPolicy, globToRegex } from './policy.js';
import { redactAll, findSecretValues } from './secrets.js';
import { writeLog } from './log.js';

/**
 * Line-delimited JSON-RPC filter between an MCP client and a stdio MCP server.
 * - tools/call requests are checked by the same engine as Claude Code hooks (tool name mcp__<name>__<tool>)
 * - denied tools are removed from tools/list
 * - secrets inside server responses are redacted before they reach the model
 */
export function createFilter({ name, policy, cwd = process.cwd(), log = writeLog }) {
  const pendingList = new Set();
  const monitor = policy.mode === 'monitor';
  const denyGlobs = (policy.tools?.deny || []).map((g) => globToRegex(g, { path: false }));

  /** Returns { forward: string|null, reply: string|null } for a client → server line. */
  function fromClient(line) {
    let msg;
    try { msg = JSON.parse(line); } catch { return { forward: line, reply: null }; }
    if (msg.method === 'tools/list' && msg.id !== undefined) pendingList.add(msg.id);
    if (msg.method !== 'tools/call') return { forward: line, reply: null };
    const tool = `mcp__${name}__${msg.params?.name}`;
    const res = evaluate({ tool_name: tool, tool_input: msg.params?.arguments || {}, cwd }, policy);
    let decision = res.decision;
    if (decision === 'ask') decision = policy.mcpAsk === 'allow' ? 'allow' : policy.mcpAsk === 'ask' ? 'deny' : policy.mcpAsk;
    if (res.decision !== 'allow') {
      log(cwd, { event: 'mcp', tool, decision: res.decision, enforced: !monitor && decision === 'deny', rules: res.findings.map((f) => f.id), reason: res.reason, input: msg.params?.arguments });
    }
    if (monitor || decision !== 'deny') return { forward: line, reply: null };
    const reply = {
      jsonrpc: '2.0',
      id: msg.id,
      result: { content: [{ type: 'text', text: `🛡️ agentwall blocked this call: ${res.reason}` }], isError: true },
    };
    return { forward: null, reply: JSON.stringify(reply) };
  }

  /** Returns the (possibly rewritten) server → client line. */
  function fromServer(line) {
    let msg;
    try { msg = JSON.parse(line); } catch { return line; }
    let changed = false;
    if (msg.id !== undefined && pendingList.has(msg.id) && Array.isArray(msg.result?.tools)) {
      pendingList.delete(msg.id);
      const before = msg.result.tools.length;
      msg.result.tools = msg.result.tools.filter((t) => !denyGlobs.some((re) => re.test(`mcp__${name}__${t.name}`)));
      changed = changed || msg.result.tools.length !== before;
    }
    if (msg.result !== undefined && !monitor) {
      const text = JSON.stringify(msg.result);
      if (findSecretValues(text).length) {
        msg.result = JSON.parse(redactAll(text));
        changed = true;
        log(cwd, { event: 'mcp', tool: `mcp__${name}`, decision: 'warn', enforced: true, rules: ['secret-in-output'], reason: 'Redacted secrets in an MCP response' });
      }
    }
    return changed ? JSON.stringify(msg) : line;
  }

  return { fromClient, fromServer };
}

function lineSplitter(onLine) {
  let buf = '';
  return (chunk) => {
    buf += chunk.toString('utf8');
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, '');
      buf = buf.slice(i + 1);
      if (line.trim()) onLine(line);
    }
  };
}

export function runMcpProxy({ name, command, args, cwd = process.cwd() }) {
  const { policy } = loadPolicy(cwd);
  const filter = createFilter({ name, policy, cwd });
  const child = spawn(command, args, { stdio: ['pipe', 'pipe', 'inherit'], shell: process.platform === 'win32', env: process.env });
  child.on('error', (e) => { process.stderr.write(`agentwall: cannot start MCP server "${command}": ${e.message}\n`); process.exit(1); });
  process.stdin.on('data', lineSplitter((line) => {
    const { forward, reply } = filter.fromClient(line);
    if (forward) child.stdin.write(forward + '\n');
    if (reply) process.stdout.write(reply + '\n');
  }));
  process.stdin.on('end', () => child.stdin.end());
  child.stdout.on('data', lineSplitter((line) => process.stdout.write(filter.fromServer(line) + '\n')));
  child.on('exit', (code) => process.exit(code ?? 0));
  for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => child.kill(sig));
}
