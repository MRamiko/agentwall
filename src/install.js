import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PKG = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'agentwall.js');
const MARK = 'agentwall';

/** The command written into settings. Stable paths are used directly; npx caches are not. */
export function agentwallCommand({ argv1 = process.argv[1] || '', execPath = process.execPath } = {}) {
  if (/[\\/]_npx[\\/]/.test(argv1) || /[\\/]npm-cache[\\/]/.test(argv1)) return `npx -y ${PKG.name}@${PKG.version}`;
  return `"${execPath}" "${BIN}"`;
}

export function settingsPath(scope, projectDir) {
  if (scope === 'global') return path.join(os.homedir(), '.claude', 'settings.json');
  if (scope === 'local') return path.join(projectDir, '.claude', 'settings.local.json');
  return path.join(projectDir, '.claude', 'settings.json');
}

function readJson(file, fallback) {
  if (!fs.existsSync(file)) return fallback;
  const text = fs.readFileSync(file, 'utf8');
  if (!text.trim()) return fallback;
  try { return JSON.parse(text); } catch (e) { throw new Error(`${file} is not valid JSON (${e.message}). Fix it first; nothing was changed.`); }
}

function isOurs(h) {
  return typeof h?.command === 'string' && h.command.includes(MARK) && /\bhook\b/.test(h.command);
}

function stripOurs(settings) {
  for (const ev of ['PreToolUse', 'PostToolUse']) {
    const groups = settings.hooks?.[ev];
    if (!Array.isArray(groups)) continue;
    settings.hooks[ev] = groups
      .map((g) => ({ ...g, hooks: (g.hooks || []).filter((h) => !isOurs(h)) }))
      .filter((g) => g.hooks.length);
    if (!settings.hooks[ev].length) delete settings.hooks[ev];
  }
  if (settings.hooks && !Object.keys(settings.hooks).length) delete settings.hooks;
  return settings;
}

/** Add PreToolUse + PostToolUse hooks for every tool. Idempotent; other hooks are kept. */
export function installHooks({ scope = 'project', projectDir = process.cwd(), command = agentwallCommand() } = {}) {
  const file = settingsPath(scope, projectDir);
  const settings = stripOurs(readJson(file, {}));
  settings.hooks = settings.hooks || {};
  for (const ev of ['PreToolUse', 'PostToolUse']) {
    settings.hooks[ev] = settings.hooks[ev] || [];
    settings.hooks[ev].unshift({ matcher: '*', hooks: [{ type: 'command', command: `${command} hook`, timeout: 15 }] });
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (fs.existsSync(file)) fs.copyFileSync(file, `${file}.agentwall-backup`);
  fs.writeFileSync(file, JSON.stringify(settings, null, 2) + '\n');
  return file;
}

export function uninstallHooks({ scope = 'project', projectDir = process.cwd() } = {}) {
  const file = settingsPath(scope, projectDir);
  if (!fs.existsSync(file)) return null;
  const settings = stripOurs(readJson(file, {}));
  fs.writeFileSync(file, JSON.stringify(settings, null, 2) + '\n');
  return file;
}

/**
 * Route every stdio MCP server in .mcp.json through "agentwall mcp". The original
 * definitions are saved to .agentwall/mcp-backup.json so unwrapMcp restores them exactly.
 */
export function wrapMcp({ projectDir = process.cwd(), command = agentwallCommand() } = {}) {
  const file = path.join(projectDir, '.mcp.json');
  if (!fs.existsSync(file)) return { file: null, wrapped: [] };
  const cfg = readJson(file, {});
  const servers = cfg.mcpServers || {};
  const backupFile = path.join(projectDir, '.agentwall', 'mcp-backup.json');
  const backup = readJson(backupFile, {});
  const wrapped = [];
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

export function unwrapMcp({ projectDir = process.cwd() } = {}) {
  const file = path.join(projectDir, '.mcp.json');
  const backupFile = path.join(projectDir, '.agentwall', 'mcp-backup.json');
  if (!fs.existsSync(file) || !fs.existsSync(backupFile)) return { file: null, restored: [] };
  const cfg = readJson(file, {});
  const backup = readJson(backupFile, {});
  const restored = [];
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
export function splitCommand(s) {
  const out = [];
  for (const m of s.matchAll(/"([^"]*)"|(\S+)/g)) out.push(m[1] ?? m[2]);
  return out;
}
