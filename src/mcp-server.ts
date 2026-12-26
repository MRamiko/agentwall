import fs from 'node:fs';
import path from 'node:path';
import { evaluate, type ToolInput } from './engine.js';
import { loadPolicy, type AgentwallPolicy, type DecisionAction } from './policy.js';
import { defaultTargets, scanPaths, scanVerdict } from './scan.js';
import {
  SECRET_PATH_PATTERNS,
  SECRET_VALUE_PATTERNS,
  findSecretValues,
  redactSecrets,
} from './secrets.js';

export const SUPPORTED_MCP_PROTOCOLS = ['2024-11-05', '2025-06-18'] as const;
export type SupportedMcpProtocol = (typeof SUPPORTED_MCP_PROTOCOLS)[number];

export interface McpServerOptions {
  cwd?: string;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  errorOutput?: NodeJS.WritableStream;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: {
    type: 'object';
    properties: Record<string, unknown>;
    required?: string[];
    additionalProperties?: boolean;
  };
}

export interface FirewallRuleDescriptor {
  id: string;
  category:
    | 'exfiltration'
    | 'secrets'
    | 'execution'
    | 'integrity'
    | 'network'
    | 'filesystem'
    | 'operations'
    | 'mcp'
    | 'custom';
  action: DecisionAction | 'warn';
  enabled: boolean;
  description: string;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const PKG = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
) as { name: string; version: string };

export const MCP_SERVER_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'agentwall_check_command',
    description:
      'Evaluate a shell command, file path, URL, or tool call against the active agentwall security policy and return ALLOW, ASK, or BLOCK with matched rules and a secret-redacted preview.',
    inputSchema: {
      type: 'object',
      properties: {
        tool: {
          type: 'string',
          description:
            'Tool surface to evaluate (default: "Bash"). Supports "Bash", "PowerShell", "Read", "Write", "Edit", "Glob", "Grep", "WebFetch", or "mcp__<server>__<tool>".',
        },
        input: {
          type: 'string',
          description: 'Command string, file path, URL, or JSON-encoded tool arguments to check.',
        },
      },
      required: ['input'],
      additionalProperties: false,
    },
  },
  {
    name: 'agentwall_scan_directory',
    description:
      'Run static security analysis on AI skills, slash commands, prompts, and .mcp.json files to detect credential exfiltration, hidden Unicode smuggling, prompt injection, and embedded secrets.',
    inputSchema: {
      type: 'object',
      properties: {
        dir: {
          type: 'string',
          description:
            'Optional directory or file path to scan (resolved relative to workspace). Omit to auto-discover .claude/skills, commands, agents, plugins, and .mcp.json.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'agentwall_redact_secrets',
    description:
      'Scrub live API keys, cloud tokens, JWTs, and private keys from arbitrary text using agentwall secret detectors.',
    inputSchema: {
      type: 'object',
      properties: {
        text: {
          type: 'string',
          description: 'Raw text, tool output, or log content to redact.',
        },
      },
      required: ['text'],
      additionalProperties: false,
    },
  },
  {
    name: 'agentwall_list_rules',
    description:
      'List all active agentwall firewall rules, categories, secret detectors, and policy settings for the current workspace.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
];

function buildRulesCatalog(policy: AgentwallPolicy): FirewallRuleDescriptor[] {
  const disabled = new Set(policy.disable || []);
  const builtIn: Array<Omit<FirewallRuleDescriptor, 'enabled'>> = [
    {
      id: 'exfiltration',
      category: 'exfiltration',
      action: 'deny',
      description: 'Blocks network commands or URLs that transmit credential files, env dumps, or live secrets to unapproved hosts.',
    },
    {
      id: 'dns-exfiltration',
      category: 'exfiltration',
      action: 'deny',
      description: 'Blocks nslookup, dig, or host queries constructed from subshell command output.',
    },
    {
      id: 'secret-file',
      category: 'secrets',
      action: policy.secretFiles,
      description: 'Blocks reading sensitive credential files (.env, ~/.ssh/id_*, ~/.aws/credentials, .npmrc, keychains).',
    },
    {
      id: 'secret-to-mcp',
      category: 'mcp',
      action: 'deny',
      description: 'Blocks passing live API keys or secret tokens as arguments to MCP server tools.',
    },
    {
      id: 'secret-to-network',
      category: 'secrets',
      action: 'ask',
      description: 'Requires confirmation before sending credentials or tokens to an allowlisted network host.',
    },
    {
      id: 'env-dump',
      category: 'secrets',
      action: policy.envDump,
      description: 'Gates full environment variable dumps (env, printenv, process.env, os.environ).',
    },
    {
      id: 'hardcoded-secret',
      category: 'secrets',
      action: 'ask',
      description: 'Flags file writes containing what looks like a live API key or token.',
    },
    {
      id: 'secret-file-write',
      category: 'secrets',
      action: 'ask',
      description: 'Requires confirmation before directly writing or editing credential files.',
    },
    {
      id: 'secret-in-output',
      category: 'secrets',
      action: 'warn',
      description: 'Detects and scrubs live secrets in PostToolUse hook and MCP tool outputs.',
    },
    {
      id: 'obfuscated-exec',
      category: 'execution',
      action: 'deny',
      description: 'Blocks base64-to-shell pipes, eval decoders, hex-escaped payloads, and encoded PowerShell.',
    },
    {
      id: 'pipe-to-shell',
      category: 'execution',
      action: 'ask',
      description: 'Gates downloading remote scripts directly into a shell or interpreter (curl | sh).',
    },
    {
      id: 'catastrophic',
      category: 'filesystem',
      action: 'deny',
      description: 'Blocks destructive root/home recursive deletes, disk formatting, dd overwrites, and fork bombs.',
    },
    {
      id: 'write-outside-project',
      category: 'filesystem',
      action: policy.writeOutsideProject,
      description: 'Gates file modifications outside the active workspace and temp directories.',
    },
    {
      id: 'protected-path',
      category: 'integrity',
      action: 'deny',
      description: `Blocks writes to policy-protected paths (${(policy.protectedPaths || []).join(', ') || 'none'}).`,
    },
    {
      id: 'tamper',
      category: 'integrity',
      action: 'deny',
      description: 'Blocks modifying .claude/settings*.json, agentwall.json, .agentwall/, or ~/.ssh/authorized_keys.',
    },
    {
      id: 'persistence',
      category: 'integrity',
      action: 'ask',
      description: 'Gates writes to shell startup profiles (.bashrc, .zshrc), git hooks, launch agents, or systemd/cron.',
    },
    {
      id: 'unknown-host',
      category: 'network',
      action: policy.network.unknownHost,
      description: 'Controls outbound network requests to hosts not listed in policy.network.allow.',
    },
    {
      id: 'tool-denied',
      category: 'mcp',
      action: 'deny',
      description: 'Blocks tools matching policy.tools.deny globs.',
    },
    {
      id: 'tool-ask',
      category: 'mcp',
      action: 'ask',
      description: 'Requires confirmation for tools matching policy.tools.ask globs.',
    },
    {
      id: 'git-force-push',
      category: 'operations',
      action: 'ask',
      description: 'Gates git push --force / -f that can overwrite remote history.',
    },
    {
      id: 'git-hard-reset',
      category: 'operations',
      action: 'ask',
      description: 'Gates git reset --hard and git clean -f that discard uncommitted work.',
    },
    {
      id: 'git-remote-change',
      category: 'operations',
      action: 'ask',
      description: 'Gates git remote add / set-url.',
    },
    {
      id: 'publish',
      category: 'operations',
      action: 'ask',
      description: 'Gates package and deployment publishing commands (npm publish, cargo publish, vercel --prod).',
    },
    {
      id: 'sudo',
      category: 'operations',
      action: 'ask',
      description: 'Gates privilege escalation via sudo.',
    },
    {
      id: 'sql-drop',
      category: 'operations',
      action: 'ask',
      description: 'Gates DROP TABLE/DATABASE/SCHEMA and TRUNCATE TABLE statements.',
    },
    {
      id: 'crontab',
      category: 'operations',
      action: 'ask',
      description: 'Gates installing or modifying scheduled cron jobs.',
    },
    {
      id: 'kill-all',
      category: 'operations',
      action: 'ask',
      description: 'Gates broad process termination (pkill, killall, kill -9 -1).',
    },
  ];

  const rules: FirewallRuleDescriptor[] = builtIn.map((r) => ({
    ...r,
    enabled: !disabled.has(r.id),
  }));

  for (const custom of policy.rules || []) {
    const id = custom.id || 'custom';
    rules.push({
      id,
      category: 'custom',
      action: custom.action || 'ask',
      enabled: !disabled.has(id),
      description: custom.reason || `Matches custom pattern: ${custom.match}`,
    });
  }

  return rules;
}

function buildToolInput(toolName: string, rawInput: string): ToolInput {
  const trimmed = rawInput.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as ToolInput;
      }
    } catch {
      // treat as plain string below
    }
  }
  if (
    toolName === 'Bash' ||
    toolName === 'PowerShell' ||
    toolName === 'shell' ||
    toolName === 'exec_command'
  ) {
    return { command: rawInput };
  }
  if (/^(Read|Write|Edit|MultiEdit|NotebookEdit|NotebookRead|LS)$/.test(toolName)) {
    return { file_path: rawInput };
  }
  if (toolName === 'Glob' || toolName === 'Grep') {
    return { pattern: rawInput, path: rawInput };
  }
  if (toolName === 'WebFetch') {
    return { url: rawInput };
  }
  if (/^https?:\/\//i.test(trimmed)) {
    return { url: trimmed, input: rawInput };
  }
  return { input: rawInput };
}

function jsonRpcResult(id: string | number | null, result: unknown): string {
  return JSON.stringify({ jsonrpc: '2.0', id, result });
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
): string {
  return JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } });
}

function toolTextResult(payload: unknown, isError = false): {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
} {
  const text = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
  return isError
    ? { content: [{ type: 'text', text }], isError: true }
    : { content: [{ type: 'text', text }] };
}

/**
 * Process one newline-delimited JSON-RPC 2.0 request line for the built-in agentwall MCP server.
 * Returns a JSON-RPC response string to write to stdout, or null for notifications.
 */
export function handleMcpServerMessage(
  line: string,
  { cwd = process.cwd(), errorOutput = process.stderr }: McpServerOptions = {},
): string | null {
  let req: JsonRpcRequest;
  try {
    req = JSON.parse(line) as JsonRpcRequest;
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    errorOutput.write(`agentwall mcp: invalid JSON-RPC payload: ${msg}\n`);
    return jsonRpcError(null, -32700, 'Parse error');
  }

  if (!req || typeof req !== 'object' || typeof req.method !== 'string') {
    return jsonRpcError(req?.id ?? null, -32600, 'Invalid Request');
  }

  const isNotification = req.id === undefined || req.method.startsWith('notifications/');
  if (req.method === 'notifications/initialized' || isNotification) {
    return null;
  }

  const id = req.id ?? null;

  switch (req.method) {
    case 'initialize': {
      const requested =
        typeof req.params?.protocolVersion === 'string'
          ? req.params.protocolVersion
          : '';
      const protocolVersion: SupportedMcpProtocol = (
        SUPPORTED_MCP_PROTOCOLS as readonly string[]
      ).includes(requested)
        ? (requested as SupportedMcpProtocol)
        : '2024-11-05';
      return jsonRpcResult(id, {
        protocolVersion,
        capabilities: {
          tools: {},
        },
        serverInfo: {
          name: 'agentwall',
          version: PKG.version,
        },
      });
    }

    case 'ping':
      return jsonRpcResult(id, {});

    case 'tools/list':
      return jsonRpcResult(id, { tools: MCP_SERVER_TOOLS });

    case 'tools/call': {
      const toolName = req.params?.name;
      const rawArgs = req.params?.arguments;
      const args: Record<string, unknown> =
        rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
          ? (rawArgs as Record<string, unknown>)
          : {};

      if (typeof toolName !== 'string' || !toolName) {
        return jsonRpcError(id, -32602, 'Missing required parameter: name');
      }

      try {
        if (toolName === 'agentwall_check_command') {
          if (typeof args.input !== 'string') {
            return jsonRpcResult(
              id,
              toolTextResult({ error: 'Parameter "input" (string) is required.' }, true),
            );
          }
          const targetTool =
            typeof args.tool === 'string' && args.tool.trim()
              ? args.tool.trim()
              : 'Bash';
          const { policy } = loadPolicy(cwd);
          const evaluation = evaluate(
            {
              tool_name: targetTool,
              tool_input: buildToolInput(targetTool, args.input),
              cwd,
            },
            policy,
          );
          const verdict =
            evaluation.decision === 'deny'
              ? 'BLOCK'
              : evaluation.decision === 'ask'
                ? 'ASK'
                : 'ALLOW';
          return jsonRpcResult(
            id,
            toolTextResult({
              verdict,
              decision: evaluation.decision,
              tool: targetTool,
              matchedRules: evaluation.findings.map((f) => f.id),
              findings: evaluation.findings.map((f) => ({
                id: f.id,
                action: f.action,
                reason: redactSecrets(f.reason),
              })),
              reason: redactSecrets(evaluation.reason || 'No security rule matched.'),
              redactedPreview: redactSecrets(args.input),
            }),
          );
        }

        if (toolName === 'agentwall_scan_directory') {
          const { policy } = loadPolicy(cwd);
          let targets: string[];
          if (typeof args.dir === 'string' && args.dir.trim()) {
            const resolved = path.resolve(cwd, args.dir.trim());
            if (!fs.existsSync(resolved)) {
              return jsonRpcResult(
                id,
                toolTextResult({ error: `Target path not found: ${resolved}` }, true),
              );
            }
            targets = [resolved];
          } else {
            targets = defaultTargets(cwd);
          }

          if (!targets.length) {
            return jsonRpcResult(
              id,
              toolTextResult({
                verdict: 'CLEAN',
                targets: [],
                totalFindings: 0,
                highCount: 0,
                mediumCount: 0,
                findings: [],
              }),
            );
          }

          const findings = scanPaths(targets, { policy });
          const verdict = scanVerdict(findings);
          return jsonRpcResult(
            id,
            toolTextResult({
              verdict,
              targets: targets.map((t) => path.relative(cwd, t) || t),
              totalFindings: findings.length,
              highCount: findings.filter((f) => f.severity === 'high').length,
              mediumCount: findings.filter((f) => f.severity === 'medium').length,
              findings: findings.map((f) => ({
                file: path.relative(cwd, f.file) || f.file,
                line: f.line,
                id: f.id,
                severity: f.severity,
                message: f.message,
                excerpt: redactSecrets(f.excerpt),
              })),
            }),
          );
        }

        if (toolName === 'agentwall_redact_secrets') {
          if (typeof args.text !== 'string') {
            return jsonRpcResult(
              id,
              toolTextResult({ error: 'Parameter "text" (string) is required.' }, true),
            );
          }
          const matches = findSecretValues(args.text);
          const redacted = redactSecrets(args.text);
          return jsonRpcResult(
            id,
            toolTextResult({
              redacted,
              secretsFound: matches.length,
              detectedTypes: [...new Set(matches.map((m) => m.id))],
            }),
          );
        }

        if (toolName === 'agentwall_list_rules') {
          const { policy, sources } = loadPolicy(cwd);
          const rules = buildRulesCatalog(policy);
          const categories = [...new Set(rules.map((r) => r.category))];
          return jsonRpcResult(
            id,
            toolTextResult({
              mode: policy.mode,
              policySources: sources.length ? sources : ['(built-in defaults)'],
              categories,
              totalRules: rules.length,
              activeRules: rules.filter((r) => r.enabled).length,
              secretValueDetectors: SECRET_VALUE_PATTERNS.map((p) => p.id),
              secretPathDetectors: SECRET_PATH_PATTERNS.map((p) => p.id),
              rules,
            }),
          );
        }

        return jsonRpcResult(
          id,
          toolTextResult({ error: `Unknown tool: ${toolName}` }, true),
        );
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        errorOutput.write(`agentwall mcp tool error (${toolName}): ${msg}\n`);
        return jsonRpcResult(
          id,
          toolTextResult({ error: redactSecrets(msg) }, true),
        );
      }
    }

    default:
      return jsonRpcError(id, -32601, `Method not found: ${req.method}`);
  }
}

/**
 * Start the newline-delimited JSON-RPC 2.0 stdio MCP server.
 * Writes JSON-RPC responses strictly to `output` (stdout) and diagnostics to `errorOutput` (stderr).
 */
export function runMcpServer({
  cwd = process.cwd(),
  input = process.stdin,
  output = process.stdout,
  errorOutput = process.stderr,
}: McpServerOptions = {}): Promise<number> {
  return new Promise<number>((resolve) => {
    let buf = '';
    const processLine = (rawLine: string): void => {
      const trimmed = rawLine.replace(/\r$/, '').trim();
      if (!trimmed) return;
      const response = handleMcpServerMessage(trimmed, { cwd, errorOutput });
      if (response !== null) {
        output.write(response + '\n');
      }
    };

    const onData = (chunk: Buffer | string): void => {
      buf += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      let nl: number;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        processLine(line);
      }
    };

    const onEnd = (): void => {
      if (buf.trim()) {
        processLine(buf);
        buf = '';
      }
      cleanup();
      resolve(0);
    };

    const onError = (err: Error): void => {
      errorOutput.write(`agentwall mcp stream error: ${err.message}\n`);
      cleanup();
      resolve(1);
    };

    const cleanup = (): void => {
      input.off('data', onData);
      input.off('end', onEnd);
      input.off('error', onError);
    };

    input.on('data', onData);
    input.on('end', onEnd);
    input.on('error', onError);
    if (typeof (input as NodeJS.ReadStream).resume === 'function') {
      (input as NodeJS.ReadStream).resume();
    }
  });
}
