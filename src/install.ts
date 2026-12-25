import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type HookScope = 'project' | 'local' | 'global';

export interface AgentwallCommandOptions {
  argv1?: string;
  execPath?: string;
}

export interface InstallHooksOptions {
  scope?: HookScope;
  projectDir?: string;
  command?: string;
}

export interface UninstallHooksOptions {
  scope?: HookScope;
  projectDir?: string;
}

export interface WrapMcpOptions {
  projectDir?: string;
  command?: string;
}

export interface WrapMcpResult {
  file: string | null;
  wrapped: string[];
}

export interface UnwrapMcpOptions {
  projectDir?: string;
}

export interface UnwrapMcpResult {
  file: string | null;
  restored: string[];
}

interface HookDef {
  type?: string;
  command?: string;
  timeout?: number;
  [key: string]: unknown;
}

interface HookMatcherGroup {
  matcher?: string;
  hooks?: HookDef[];
  [key: string]: unknown;
}

interface ClaudeSettings {
  hooks?: {
    PreToolUse?: HookMatcherGroup[];
    PostToolUse?: HookMatcherGroup[];
    [key: string]: HookMatcherGroup[] | undefined;
  };
  [key: string]: unknown;
}

interface McpServerDef {
  type?: string;
  command?: string;
  args?: string[];
  [key: string]: unknown;
}

interface McpConfig {
  mcpServers?: Record<string, McpServerDef>;
  [key: string]: unknown;
}

interface McpBackupEntry {
  command: string;
  args: string[];
}

const PKG = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { name: string; version: string };
const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'agentwall.js');
const MARK = 'agentwall';

/** The command written into settings. Stable paths are used directly; npx caches are not. */
export function agentwallCommand({ argv1 = process.argv[1] || '', execPath = process.execPath }: AgentwallCommandOptions = {}): string {
  if (/[\\/]_npx[\\/]/.test(argv1) || /[\\/]npm-cache[\\/]/.test(argv1)) return `npx -y ${PKG.name}@${PKG.version}`;
  return `"${execPath}" "${BIN}"`;
}

export function settingsPath(scope: HookScope, projectDir: string): string {
  if (scope === 'global') return path.join(os.homedir(), '.claude', 'settings.json');
  if (scope === 'local') return path.join(projectDir, '.claude', 'settings.local.json');
  return path.join(projectDir, '.claude', 'settings.json');
}

function readJson<T>(file: string, fallback: T): T {
  if (!fs.existsSync(file)) return fallback;
  const text = fs.readFileSync(file, 'utf8');
  if (!text.trim()) return fallback;
  try {
    return JSON.parse(text) as T;
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new Error(`${file} is not valid JSON (${msg}). Fix it first; nothing was changed.`);
  }
}

function isOurs(h: HookDef | null | undefined): boolean {
  return typeof h?.command === 'string' && h.command.includes(MARK) && /\bhook\b/.test(h.command);
}

function stripOurs(settings: ClaudeSettings): ClaudeSettings {
  for (const ev of ['PreToolUse', 'PostToolUse'] as const) {
    const groups = settings.hooks?.[ev];
    if (!Array.isArray(groups) || !settings.hooks) continue;
    settings.hooks[ev] = groups
      .map((g) => ({ ...g, hooks: (g.hooks || []).filter((h) => !isOurs(h)) }))
      .filter((g) => g.hooks.length);
    if (!settings.hooks[ev]?.length) delete settings.hooks[ev];
  }
  if (settings.hooks && !Object.keys(settings.hooks).length) delete settings.hooks;
  return settings;
}

/** Add PreToolUse + PostToolUse hooks for every tool. Idempotent; other hooks are kept. */
export function installHooks({ scope = 'project', projectDir = process.cwd(), command = agentwallCommand() }: InstallHooksOptions = {}): string {
  const file = settingsPath(scope, projectDir);
  const settings = stripOurs(readJson<ClaudeSettings>(file, {}));
  settings.hooks = settings.hooks || {};
  for (const ev of ['PreToolUse', 'PostToolUse'] as const) {
    const list = settings.hooks[ev] || [];
    list.unshift({ matcher: '*', hooks: [{ type: 'command', command: `${command} hook`, timeout: 15 }] });
    settings.hooks[ev] = list;
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (fs.existsSync(file)) fs.copyFileSync(file, `${file}.agentwall-backup`);
  fs.writeFileSync(file, JSON.stringify(settings, null, 2) + '\n');
  return file;
}

export function uninstallHooks({ scope = 'project', projectDir = process.cwd() }: UninstallHooksOptions = {}): string | null {
  const file = settingsPath(scope, projectDir);
  if (!fs.existsSync(file)) return null;
  const settings = stripOurs(readJson<ClaudeSettings>(file, {}));
  fs.writeFileSync(file, JSON.stringify(settings, null, 2) + '\n');
  return file;
}

/**
 * Route every stdio MCP server in .mcp.json through "agentwall mcp". The original
 * definitions are saved to .agentwall/mcp-backup.json so unwrapMcp restores them exactly.
 */
export function wrapMcp({ projectDir = process.cwd(), command = agentwallCommand() }: WrapMcpOptions = {}): WrapMcpResult {
  const file = path.join(projectDir, '.mcp.json');
  if (!fs.existsSync(file)) return { file: null, wrapped: [] };
  const cfg = readJson<McpConfig>(file, {});
  const servers = cfg.mcpServers || {};
  const backupFile = path.join(projectDir, '.agentwall', 'mcp-backup.json');
  const backup = readJson<Record<string, McpBackupEntry>>(backupFile, {});
  const wrapped: string[] = [];
  const [cmd, ...pre] = splitCommand(command);
  for (const [name, s] of Object.entries(servers)) {
    if (!s.command || (s.type && s.type !== 'stdio')) continue; // http/sse servers are not proxied
    if ((s.args || []).includes('mcp') && String(s.command + ' ' + (s.args || []).join(' ')).includes(MARK)) continue;
    backup[name] = { command: s.command, args: s.args || [] };
    servers[name] = { ...s, command: cmd, args: [...pre, 'mcp', '--name', name, '--', s.command, ...(s.args || [])] };
    wrapped.push(name);
  }
  fs.mkdirSync(path.dirname(backupFile), { recursive: true });
  fs.writeFileSync(backupFile, JSON.stringify(backup, null, 2) + '\n');
  fs.writeFileSync(file, JSON.stringify(cfg, null, 2) + '\n');
  return { file, wrapped };
}

export function unwrapMcp({ projectDir = process.cwd() }: UnwrapMcpOptions = {}): UnwrapMcpResult {
  const file = path.join(projectDir, '.mcp.json');
  const backupFile = path.join(projectDir, '.agentwall', 'mcp-backup.json');
  if (!fs.existsSync(file) || !fs.existsSync(backupFile)) return { file: null, restored: [] };
  const cfg = readJson<McpConfig>(file, {});
  const backup = readJson<Record<string, McpBackupEntry>>(backupFile, {});
  const restored: string[] = [];
  for (const [name, orig] of Object.entries(backup)) {
    if (!cfg.mcpServers?.[name]) continue;
    cfg.mcpServers[name] = { ...cfg.mcpServers[name], command: orig.command, args: orig.args };
    restored.push(name);
  }
  fs.writeFileSync(file, JSON.stringify(cfg, null, 2) + '\n');
  fs.rmSync(backupFile);
  return { file, restored };
}

/** Split a command string that may contain double-quoted parts. */
export function splitCommand(s: string): string[] {
  const out: string[] = [];
  for (const m of s.matchAll(/"([^"]*)"|(\S+)/g)) out.push(m[1] ?? m[2]);
  return out;
}
