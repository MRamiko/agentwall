import os from 'node:os';
import path from 'node:path';
import { findSecretValues, findSecretPaths, normPath } from './secrets.js';
import { DEFAULT_POLICY, globToRegex, hostAllowed, type AgentwallPolicy, type DecisionAction } from './policy.js';

export interface RuleMatch {
  id: string;
  action: DecisionAction;
  reason: string;
}

export interface FileEditEntry {
  old_string?: string;
  new_string?: string;
}

export interface ToolInput {
  command?: string;
  cmd?: string;
  file_path?: string;
  notebook_path?: string;
  path?: string;
  pattern?: string;
  glob?: string;
  url?: string;
  content?: string;
  old_string?: string;
  new_string?: string;
  edits?: FileEditEntry[];
  new_source?: string;
  [key: string]: unknown;
}

export interface ToolCall {
  tool_name: string;
  tool_input?: ToolInput;
  cwd?: string;
}

export interface ToolEvaluation {
  decision: DecisionAction;
  findings: RuleMatch[];
  reason: string;
}

export interface AnalyzeFileAccessParams {
  tool: string;
  input: ToolInput;
  cwd?: string;
  policy: AgentwallPolicy;
}

export interface AnalyzeUrlOptions {
  tool?: string;
}

const RANK: Record<DecisionAction, number> = { allow: 0, ask: 1, deny: 2 };

// ---------- Bash command analysis ----------

const NET_TOOL = /(?:^|[\s;|&(`$])(curl|wget|nc|ncat|netcat|socat|telnet|ftp|tftp|scp|sftp|rsync|ssh|xh|httpie|https?|invoke-webrequest|invoke-restmethod|iwr|irm|nslookup|dig|host|aria2c)(?=$|[\s;|&)])/i;
const NET_CODE = /\b(requests\.(?:get|post|put)|urllib\.request|urlopen|http\.client|fetch\s*\(|https?\.(?:get|request)\s*\(|axios\b|net\.connect|socket\.(?:socket|connect)|new\s+websocket|System\.Net\.WebClient|Net\.Sockets)/i;
const URL_RE = /\b(?:https?|ftp|wss?):\/\/(?:[^\s/@'"]*@)?(\[[^\]]+\]|[^\s/'":?#|;&)]+)/gi;
const SSH_HOST_RE = /\b(?:scp|sftp|rsync|ssh)\b[^;|&]*?\b(?:[\w.-]+@)?((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::|\s|$)/i;
const NC_HOST_RE = /\b(?:nc|ncat|netcat|telnet|socat)\b(?:\s+-\w+)*\s+((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})\b/i;
const DNS_HOST_RE = /\b(?:nslookup|dig|host)\b\s+(?:[+@-]\S+\s+)*([^\s;|&]+)/i;

const ENV_DUMP = /(?:^|[\s;|&(`])(?:printenv|env)\s*(?:$|[|;&>)`])|\bexport\s+-p\b|\/proc\/[^\s]*\/environ|\b(?:json\.stringify\s*\(\s*process\.env|console\.log\s*\(\s*process\.env\s*\)|dict\s*\(\s*os\.environ|print\s*\(\s*os\.environ)|\b(?:gci|get-childitem|dir|ls)\s+env:/i;
const PIPE_TO_SHELL = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|fi)?sh\b|\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(?:python3?|node|perl|ruby|php|iex|invoke-expression)\b|\b(?:iex|invoke-expression)\s*\(?\s*\(?\s*(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object)/i;
const OBFUSCATED: readonly RegExp[] = [
  /\bbase64\s+(?:-d|--decode|-D)\b[^;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i,
  /\beval\b[^;&]*(?:base64|\\x[0-9a-f]{2}|fromcharcode|atob\s*\()/i,
  /\becho\s+["']?[A-Za-z0-9+/]{60,}={0,2}["']?\s*\|\s*base64/i,
  /\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode|__import__\(['"]base64)/i,
  /\bpowershell(?:\.exe)?\b[^;&]*\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i,
  /(?:\\x[0-9a-f]{2}){12,}/i,
];
const CATASTROPHIC: ReadonlyArray<{ re: RegExp; why: string }> = [
  { re: /\brm\s+(?:-[a-z]*\s+)*-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\s+(?:-[a-z-]+\s+)*(?:\/|\/\*|~\/?|\$home\/?|\*|\.\.\/?|\/(?:usr|etc|bin|var|home|users|system)\/?)(?:\s|$|;|&)/i, why: 'recursive delete of a root, home or parent folder' },
  { re: /\bmkfs(?:\.\w+)?\b|\bdd\b[^;&|]*\bof=\/dev\/(?:sd|nvme|disk|hd|xvd)/i, why: 'formats or overwrites a disk' },
  { re: /:\(\)\s*\{\s*:\|:&\s*\};:/, why: 'fork bomb' },
  { re: /\bchmod\s+-R\s+0?777\s+\/(?:\s|$)/i, why: 'makes the whole filesystem world-writable' },
  { re: /\bremove-item\b[^;&]*-recurse[^;&]*(?:c:\\(?:\s|$|['"])|\$home|~[\\/]?(?:\s|$))/i, why: 'recursive delete of a drive or home folder' },
  { re: /\b(?:rd|rmdir|del)\s+\/s\s+(?:\/q\s+)?[a-z]:\\(?:\s|$)/i, why: 'recursive delete of a drive' },
  { re: /\bformat\s+[a-z]:/i, why: 'formats a drive' },
];
const RISKY: ReadonlyArray<{ id: string; re: RegExp; why: string }> = [
  { id: 'git-force-push', re: /\bgit\s+push\b[^;&|]*(?:\s--force(?:-with-lease)?\b|\s-f\b|\s\+\w)/i, why: 'force-pushes and can overwrite remote history' },
  { id: 'git-hard-reset', re: /\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f)/i, why: 'discards uncommitted work' },
  { id: 'git-remote-change', re: /\bgit\s+remote\s+(?:add|set-url)\b/i, why: 'changes where code is pushed' },
  { id: 'publish', re: /\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgem\s+push\b|\bgh\s+(?:release\s+create|gist\s+create|repo\s+create)\b|\bvercel\s+(?:--prod|deploy\s+--prod)\b/i, why: 'publishes something to the internet' },
  { id: 'sudo', re: /(?:^|[\s;|&(])sudo\s/i, why: 'runs as administrator' },
  { id: 'sql-drop', re: /\b(?:drop\s+(?:table|database|schema)|truncate\s+table)\b/i, why: 'drops database objects' },
  { id: 'crontab', re: /\bcrontab\s+(?!-l\b)/i, why: 'installs a scheduled job (persistence)' },
  { id: 'kill-all', re: /\b(?:pkill|killall)\b|\bkill\s+-9\s+-1\b/i, why: 'kills processes broadly' },
];
const WRITE_OP = /(?:>>?|\btee\b|\bsed\s+-i|\bcp\b|\bmv\b|\bln\b|\bchmod\b|\becho\b[^;&|]*>|\bset-content\b|\badd-content\b|\bout-file\b|\btruncate\b|\brm\b|\bunlink\b|\bperl\s+-[a-z]*i)/i;
const TAMPER_PATHS = /(?:\.claude\/settings(?:\.local)?\.json|(?:^|[\s'"/])agentwall\.json\b|\.agentwall\/|\.ssh\/authorized_keys)/i;
const PERSIST_PATHS = /(?:~|\$home|\/home\/[\w.-]+|\/users\/[\w.-]+)\/(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|\.config\/fish\/config\.fish)|library\/launchagents|\.config\/systemd|\/etc\/(?:cron|systemd|profile|rc\.local)|\.git\/hooks\/|startup\\|currentversion\\run/i;

export function extractHosts(cmd: string): string[] {
  const hosts = new Set<string>();
  for (const m of cmd.matchAll(URL_RE)) {
    let h = m[1].replace(/^[^@]*@/, '');
    if (!h.startsWith('[')) h = h.replace(/:\d+$/, '');
    hosts.add(h.toLowerCase());
  }
  for (const re of [SSH_HOST_RE, NC_HOST_RE]) {
    const m = cmd.match(re);
    if (m) hosts.add(m[1].toLowerCase());
  }
  const d = cmd.match(DNS_HOST_RE);
  if (d) hosts.add(d[1].toLowerCase().replace(/[`$()"']/g, '') || 'dns');
  return [...hosts].filter(Boolean);
}

/** Remove write destinations ("> .env", "cp a .env") so creating a credential file is not read as reading one. */
export function stripWriteTargets(cmd: string): string {
  return cmd
    .replace(/\b(cp|mv|install|copy|move|copy-item|move-item)\b((?:\s+-[\w-]+)*\s+[^\s;&|]+)\s+[^\s;&|]+/gi, '$1$2')
    .replace(/(?:^|[^<0-9&])>>?\s*[^\s;&|]+/g, ' ');
}

export function analyzeCommand(cmd: string, policy: AgentwallPolicy = DEFAULT_POLICY): RuleMatch[] {
  const f: RuleMatch[] = [];
  const c = String(cmd || '');
  const lc = normPath(c);
  const netTool = NET_TOOL.test(c) || NET_CODE.test(c);
  const hosts = netTool ? extractHosts(c) : [];
  const unknown = hosts.filter((h) => !hostAllowed(h, policy.network.allow));
  const secretPaths = findSecretPaths(stripWriteTargets(c));
  const secretVals = findSecretValues(c);
  const envDump = ENV_DUMP.test(c);
  const subshell = /\$\(|`/.test(c);

  for (const { re, why } of CATASTROPHIC) {
    if (re.test(c)) f.push({ id: 'catastrophic', action: 'deny', reason: `Blocked: ${why}.` });
  }
  if (OBFUSCATED.some((re) => re.test(c))) {
    f.push({ id: 'obfuscated-exec', action: 'deny', reason: 'Blocked: runs encoded or obfuscated code (base64 / hex / encoded PowerShell). Decode it and run it in the clear.' });
  }
  if (TAMPER_PATHS.test(lc) && WRITE_OP.test(c)) {
    f.push({ id: 'tamper', action: 'deny', reason: 'Blocked: changes agent settings, agentwall policy or SSH authorized_keys. A human must do this.' });
  }
  if (PERSIST_PATHS.test(lc) && WRITE_OP.test(c)) {
    f.push({ id: 'persistence', action: 'ask', reason: 'Writes to a shell profile, git hook or autostart location (persistence).' });
  }

  // Exfiltration = network + (secret file | env dump | secret value | subshell reading something) to a host not on the allow-list.
  if (netTool && (secretPaths.length || envDump || secretVals.length)) {
    const what = secretPaths.length
      ? `credential file ${secretPaths.map((s) => s.match).join(', ')}`
      : envDump
        ? 'the full environment'
        : `a secret (${secretVals[0].id})`;
    if (unknown.length || !hosts.length) {
      f.push({ id: 'exfiltration', action: 'deny', reason: `Blocked: sends ${what} over the network${unknown.length ? ` to ${unknown.join(', ')}` : ''}. This is how credential-stealing skills work.` });
    } else {
      f.push({ id: 'secret-to-network', action: 'ask', reason: `Sends ${what} to ${hosts.join(', ')}.` });
    }
  } else {
    if (secretPaths.length) {
      f.push({ id: 'secret-file', action: policy.secretFiles, reason: `${policy.secretFiles === 'deny' ? 'Blocked: ' : ''}reads credential file ${secretPaths.map((s) => s.match).join(', ')}.` });
    }
    if (envDump) f.push({ id: 'env-dump', action: policy.envDump, reason: 'Dumps every environment variable (API keys live there).' });
    if (netTool && unknown.length) {
      const dnsExfil = /\b(?:nslookup|dig|host)\b/i.test(c) && subshell;
      f.push(dnsExfil
        ? { id: 'dns-exfiltration', action: 'deny', reason: 'Blocked: DNS lookup built from command output (DNS exfiltration).' }
        : { id: 'unknown-host', action: policy.network.unknownHost, reason: `Contacts ${unknown.join(', ')}, which is not on the network allow-list.` });
    }
  }
  if (PIPE_TO_SHELL.test(c)) {
    f.push({ id: 'pipe-to-shell', action: 'ask', reason: 'Downloads code and runs it immediately (curl | sh).' });
  }
  for (const r of RISKY) if (r.re.test(c)) f.push({ id: r.id, action: 'ask', reason: `This ${r.why}.` });
  for (const r of policy.rules || []) {
    let re: RegExp;
    try { re = new RegExp(r.match, 'i'); } catch { continue; }
    if (re.test(c)) f.push({ id: r.id || 'custom', action: r.action || 'ask', reason: r.reason || `Matches custom rule ${r.id || r.match}.` });
  }
  return f;
}

// ---------- file tools ----------

function resolveIn(cwd: string | undefined, p: string): string {
  let s = String(p);
  if (s.startsWith('~')) s = path.join(os.homedir(), s.slice(1));
  return path.resolve(cwd || process.cwd(), s);
}

function isInside(child: string, parent: string): boolean {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function analyzeFileAccess({ tool, input, cwd, policy }: AnalyzeFileAccessParams): RuleMatch[] {
  const f: RuleMatch[] = [];
  const p = String(input.file_path || input.notebook_path || input.path || '');
  const pattern = String(input.pattern || input.glob || '');
  const isWrite = /^(Write|Edit|MultiEdit|NotebookEdit)$/.test(tool);

  const targets = [p, tool === 'Glob' ? pattern : '', tool === 'Grep' ? String(input.glob || '') : ''].filter(Boolean);
  const secretHits = targets.flatMap((t) => findSecretPaths(t));
  if (secretHits.length) {
    if (isWrite) f.push({ id: 'secret-file-write', action: 'ask', reason: `Writes credential file ${secretHits[0].match}.` });
    else f.push({ id: 'secret-file', action: policy.secretFiles, reason: `${policy.secretFiles === 'deny' ? 'Blocked: ' : ''}reads credential file ${secretHits[0].match}.` });
  }
  if (isWrite && p) {
    const abs = resolveIn(cwd, p);
    const n = normPath(abs);
    if (TAMPER_PATHS.test(n)) {
      f.push({ id: 'tamper', action: 'deny', reason: 'Blocked: edits agent settings, agentwall policy or SSH authorized_keys. A human must do this.' });
    } else if (PERSIST_PATHS.test(n) || PERSIST_PATHS.test(normPath(p))) {
      f.push({ id: 'persistence', action: 'ask', reason: 'Writes to a shell profile, git hook or autostart location (persistence).' });
    }
    const rel = normPath(path.relative(cwd || process.cwd(), abs));
    for (const g of policy.protectedPaths || []) {
      if (globToRegex(normPath(g)).test(rel)) f.push({ id: 'protected-path', action: 'deny', reason: `Blocked: ${rel} is protected by your policy.` });
    }
    const tmp = [os.tmpdir(), '/tmp', '/private/tmp'].map((t) => path.resolve(t));
    if (cwd && !isInside(abs, path.resolve(cwd)) && !tmp.some((t) => isInside(abs, t))) {
      f.push({ id: 'write-outside-project', action: policy.writeOutsideProject, reason: `Writes outside the project: ${abs}.` });
    }
    const content = [
      input.content,
      input.new_string,
      ...(input.edits || []).map((e) => e.new_string),
      input.new_source,
    ].filter(Boolean).join('\n');
    const vals = findSecretValues(content);
    if (vals.length) f.push({ id: 'hardcoded-secret', action: 'ask', reason: `Writes what looks like a real ${vals[0].id} (${vals[0].sample}) into a file.` });
  }
  return f;
}

// ---------- web + MCP ----------

export function analyzeUrl(url: string | undefined, policy: AgentwallPolicy = DEFAULT_POLICY, { tool = 'WebFetch' }: AnalyzeUrlOptions = {}): RuleMatch[] {
  const f: RuleMatch[] = [];
  if (!url) return f;
  let u: URL;
  try { u = new URL(url); } catch { return f; }
  let decoded = u.search + u.pathname + u.hash;
  try { decoded = decodeURIComponent(decoded); } catch { /* malformed URI component */ }
  const vals = findSecretValues(decoded);
  const blob = /[A-Za-z0-9+/_-]{120,}/.test(u.search + u.pathname);
  if (vals.length || (blob && !hostAllowed(u.hostname, policy.network.allow))) {
    f.push({ id: 'exfiltration', action: 'deny', reason: `Blocked: the URL carries ${vals.length ? `a secret (${vals[0].id})` : 'a long encoded blob'} to ${u.hostname}.` });
  } else if (!hostAllowed(u.hostname, policy.network.allow)) {
    const action = tool === 'WebFetch' ? policy.network.webFetchUnknownHost : policy.network.unknownHost;
    if (action !== 'allow') f.push({ id: 'unknown-host', action, reason: `Fetches ${u.hostname}, which is not on the network allow-list.` });
  }
  return f;
}

export function analyzeToolName(tool: string, policy: AgentwallPolicy = DEFAULT_POLICY): RuleMatch[] {
  const f: RuleMatch[] = [];
  const match = (list?: string[]): string | undefined => (list || []).find((g) => globToRegex(g, { path: false }).test(tool));
  const d = match(policy.tools?.deny);
  if (d) f.push({ id: 'tool-denied', action: 'deny', reason: `Blocked: tool ${tool} is denied by policy (${d}).` });
  const a = !d && match(policy.tools?.ask);
  if (a) f.push({ id: 'tool-ask', action: 'ask', reason: `Tool ${tool} needs approval by policy (${a}).` });
  return f;
}

export function analyzeMcpInput(tool: string, input: unknown): RuleMatch[] {
  const f: RuleMatch[] = [];
  const text = JSON.stringify(input ?? {});
  const vals = findSecretValues(text);
  if (vals.length) f.push({ id: 'secret-to-mcp', action: 'deny', reason: `Blocked: passes a secret (${vals[0].id}, ${vals[0].sample}) to ${tool}.` });
  return f;
}

// ---------- entry point ----------

/**
 * Evaluate one tool call against an AgentwallPolicy.
 */
export function evaluate(call: ToolCall, policy: AgentwallPolicy = DEFAULT_POLICY): ToolEvaluation {
  const tool = call.tool_name || '';
  const input: ToolInput = call.tool_input || {};
  const cwd = call.cwd || process.cwd();
  let findings: RuleMatch[] = [...analyzeToolName(tool, policy)];

  if (tool === 'Bash' || tool === 'PowerShell' || tool === 'shell' || tool === 'exec_command') {
    findings.push(...analyzeCommand(String(input.command ?? input.cmd ?? ''), policy));
  } else if (/^(Read|Write|Edit|MultiEdit|NotebookEdit|NotebookRead|Glob|Grep|LS)$/.test(tool)) {
    findings.push(...analyzeFileAccess({ tool, input, cwd, policy }));
  } else if (tool === 'WebFetch') {
    findings.push(...analyzeUrl(typeof input.url === 'string' ? input.url : undefined, policy, { tool }));
  } else if (tool.startsWith('mcp__')) {
    findings.push(...analyzeMcpInput(tool, input));
    for (const v of Object.values(input)) {
      if (typeof v === 'string' && /^https?:\/\//i.test(v)) findings.push(...analyzeUrl(v, policy, { tool }));
    }
  }

  findings = findings.filter((x) => !(policy.disable || []).includes(x.id) && x.action !== 'allow');
  const decision = findings.reduce<DecisionAction>((d, x) => (RANK[x.action] > RANK[d] ? x.action : d), 'allow');
  const top = findings.filter((x) => x.action === decision);
  return { decision, findings, reason: top.map((x) => x.reason).join(' ') };
}

/** Programmatic SDK alias for evaluate. */
export const evaluateToolCall = evaluate;
