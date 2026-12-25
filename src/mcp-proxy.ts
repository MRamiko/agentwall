import fs from 'node:fs';
import path from 'node:path';
import { spawn, type ChildProcess, type StdioOptions } from 'node:child_process';
import { evaluate, type ToolInput } from './engine.js';
import { loadPolicy, globToRegex, type AgentwallPolicy, type DecisionAction } from './policy.js';
import { redactAll, findSecretValues } from './secrets.js';
import { writeLog, type AuditLogInput } from './log.js';

export interface CreateFilterOptions {
  name: string;
  policy: AgentwallPolicy;
  cwd?: string;
  log?: (projectDir: string, entry: AuditLogInput) => void;
}

export interface ClientFilterResult {
  forward: string | null;
  reply: string | null;
}

export interface McpFilter {
  fromClient(line: string): ClientFilterResult;
  fromServer(line: string): string;
}

export interface SpawnMcpOptions {
  cwd?: string;
  stdio?: StdioOptions;
  env?: NodeJS.ProcessEnv;
}

export interface RunMcpProxyOptions {
  name: string;
  command: string;
  args: string[];
  cwd?: string;
}

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: {
    name?: string;
    arguments?: ToolInput;
    [key: string]: unknown;
  };
  result?: {
    tools?: Array<{ name: string; [key: string]: unknown }>;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

/**
 * Line-delimited JSON-RPC filter between an MCP client and a stdio MCP server.
 * - tools/call requests are checked by the same engine as Claude Code hooks (tool name mcp__<name>__<tool>)
 * - denied tools are removed from tools/list
 * - secrets inside server responses are redacted before they reach the model
 */
export function createFilter({ name, policy, cwd = process.cwd(), log = writeLog }: CreateFilterOptions): McpFilter {
  const pendingList = new Set<string | number | null>();
  const monitor = policy.mode === 'monitor';
  const denyGlobs = (policy.tools?.deny || []).map((g) => globToRegex(g, { path: false }));

  /** Returns { forward: string|null, reply: string|null } for a client → server line. */
  function fromClient(line: string): ClientFilterResult {
    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(line) as JsonRpcMessage;
    } catch {
      return { forward: line, reply: null };
    }
    if (msg.method === 'tools/list' && msg.id !== undefined) pendingList.add(msg.id);
    if (msg.method !== 'tools/call') return { forward: line, reply: null };
    const tool = `mcp__${name}__${msg.params?.name}`;
    const res = evaluate({ tool_name: tool, tool_input: msg.params?.arguments || {}, cwd }, policy);
    let decision: DecisionAction = res.decision;
    if (decision === 'ask') decision = policy.mcpAsk === 'allow' ? 'allow' : policy.mcpAsk === 'ask' ? 'deny' : policy.mcpAsk;
    if (res.decision !== 'allow') {
      log(cwd, {
        event: 'mcp',
        tool,
        decision: res.decision,
        enforced: !monitor && decision === 'deny',
        rules: res.findings.map((f) => f.id),
        reason: res.reason,
        input: msg.params?.arguments,
      });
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
  function fromServer(line: string): string {
    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(line) as JsonRpcMessage;
    } catch {
      return line;
    }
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
        msg.result = JSON.parse(redactAll(text)) as JsonRpcMessage['result'];
        changed = true;
        log(cwd, {
          event: 'mcp',
          tool: `mcp__${name}`,
          decision: 'warn',
          enforced: true,
          rules: ['secret-in-output'],
          reason: 'Redacted secrets in an MCP response',
        });
      }
    }
    return changed ? JSON.stringify(msg) : line;
  }

  return { fromClient, fromServer };
}

function lineSplitter(onLine: (line: string) => void): (chunk: Buffer | string) => void {
  let buf = '';
  return (chunk: Buffer | string) => {
    buf += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    let i: number;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, '');
      buf = buf.slice(i + 1);
      if (line.trim()) onLine(line);
    }
  };
}

function resolveWinCommand(command: string, cwd: string): string {
  const pathext = (process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean);
  const hasSep = command.includes('\\') || command.includes('/') || /^[a-z]:/i.test(command);
  const dirs = hasSep ? [cwd] : [cwd, ...(process.env.PATH || process.env.Path || '').split(path.delimiter).filter(Boolean)];
  const hasExt = Boolean(path.extname(command));
  const isFile = (p: string): boolean => {
    try { return fs.statSync(p).isFile(); } catch { return false; }
  };
  for (const dir of dirs) {
    const base = path.resolve(dir, command);
    if (hasExt && isFile(base)) return base;
    for (const ext of pathext) {
      if (isFile(base + ext)) return base + ext;
    }
    if (!hasExt && hasSep && isFile(base)) return base;
  }
  return command;
}

function quoteWinCmd(arg: string, escapeMeta = true): string {
  let s = String(arg).replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, '$1$1');
  s = `"${s}"`;
  return escapeMeta ? s.replace(/[()%!^"<>&|]/g, '^$&') : s;
}

export function spawnMcpChild(
  command: string,
  args: string[] = [],
  { cwd = process.cwd(), stdio = ['pipe', 'pipe', 'inherit'], env = process.env }: SpawnMcpOptions = {},
): ChildProcess {
  if (process.platform !== 'win32') return spawn(command, args, { cwd, stdio, env });
  const resolved = resolveWinCommand(command, cwd);
  if (/\.(?:cmd|bat)$/i.test(resolved)) {
    const comspec = process.env.ComSpec || 'cmd.exe';
    const line = [quoteWinCmd(resolved, false), ...args.map((a) => quoteWinCmd(a, true))].join(' ');
    return spawn(comspec, ['/d', '/s', '/c', `"${line}"`], { cwd, stdio, env, windowsVerbatimArguments: true });
  }
  return spawn(resolved, args, { cwd, stdio, env });
}

export function runMcpProxy({ name, command, args, cwd = process.cwd() }: RunMcpProxyOptions): void {
  const { policy } = loadPolicy(cwd);
  const filter = createFilter({ name, policy, cwd });
  const child = spawnMcpChild(command, args, { cwd, stdio: ['pipe', 'pipe', 'inherit'], env: process.env });
  child.on('error', (e) => {
    process.stderr.write(`agentwall: cannot start MCP server "${command}": ${e.message}\n`);
    process.exit(1);
  });
  process.stdin.on('data', lineSplitter((line) => {
    const { forward, reply } = filter.fromClient(line);
    if (forward) child.stdin?.write(forward + '\n');
    if (reply) process.stdout.write(reply + '\n');
  }));
  process.stdin.on('end', () => child.stdin?.end());
  child.stdout?.on('data', lineSplitter((line) => process.stdout.write(filter.fromServer(line) + '\n')));
  child.on('exit', (code) => process.exit(code ?? 0));
  for (const sig of ['SIGINT', 'SIGTERM'] as const) {
    process.on(sig, () => { child.kill(sig); });
  }
}
