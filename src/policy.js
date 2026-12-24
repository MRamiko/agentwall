import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const POLICY_FILE = 'agentwall.json';

export const DEFAULT_POLICY = {
  /** enforce: block / ask as decided. monitor: only log what would have happened. */
  mode: 'enforce',
  /** What a hook crash means. "open" lets the tool call through, "closed" blocks it. */
  onError: 'open',
  network: {
    /** Hosts the agent may contact freely. "*.example.com" matches sub-domains. */
    allow: [
      'localhost', '127.0.0.1', '::1', '0.0.0.0',
      'github.com', '*.github.com', '*.githubusercontent.com', 'ghcr.io',
      'registry.npmjs.org', '*.npmjs.org', '*.npmjs.com', 'registry.yarnpkg.com', 'jsr.io',
      'pypi.org', 'files.pythonhosted.org', 'crates.io', '*.crates.io', 'proxy.golang.org', 'sum.golang.org',
      'rubygems.org', 'repo.maven.apache.org', 'docker.io', '*.docker.io', 'deb.debian.org', 'archive.ubuntu.com',
    ],
    /** Decision for any other host: "allow" | "ask" | "deny". */
    unknownHost: 'ask',
    /** Decision for the WebFetch tool to unknown hosts (reading docs is common). */
    webFetchUnknownHost: 'allow',
  },
  /** Reading credential files (.env, ~/.ssh, ~/.aws ...). */
  secretFiles: 'deny',
  /** Dumping the whole environment (env, printenv, process.env ...). */
  envDump: 'ask',
  /** Writing files outside the project folder and the temp folder. */
  writeOutsideProject: 'ask',
  /** Extra paths (globs) the agent must never write to. */
  protectedPaths: ['.git/config', '.git/hooks/**'],
  /** Tool-name globs, e.g. "mcp__github__delete_*" or "WebSearch". */
  tools: { deny: [], ask: [] },
  /** Decision when the MCP proxy hits an "ask" (it has no UI to ask in). */
  mcpAsk: 'deny',
  /** Your own regex rules on Bash commands: { "id", "match", "action": "deny"|"ask", "reason" }. */
  rules: [],
  /** Rule ids to switch off, e.g. ["git-force-push"]. */
  disable: [],
};

function merge(base, over) {
  if (!over || typeof over !== 'object') return base;
  const out = { ...base };
  for (const [k, v] of Object.entries(over)) {
    if (k.startsWith('$')) continue;
    if (Array.isArray(v) && Array.isArray(base[k]) && k === 'allow') out[k] = [...new Set([...base[k], ...v])];
    else if (v && typeof v === 'object' && !Array.isArray(v) && base[k] && typeof base[k] === 'object' && !Array.isArray(base[k])) out[k] = merge(base[k], v);
    else out[k] = v;
  }
  return out;
}

/**
 * Policy = defaults ← ~/.agentwall/agentwall.json ← <project>/agentwall.json.
 * network.allow lists are combined; everything else is overridden.
 */
export function loadPolicy(projectDir = process.cwd(), { home = os.homedir() } = {}) {
  let policy = DEFAULT_POLICY;
  const sources = [];
  for (const file of [path.join(home, '.agentwall', POLICY_FILE), path.join(projectDir, POLICY_FILE)]) {
    if (!fs.existsSync(file)) continue;
    try {
      policy = merge(policy, JSON.parse(fs.readFileSync(file, 'utf8')));
      sources.push(file);
    } catch (e) {
      throw new Error(`agentwall: cannot parse ${file}: ${e.message}`);
    }
  }
  return { policy, sources };
}

/** Glob with "*" (any chars except "/" for paths, any chars for names) and "**". */
export function globToRegex(glob, { path: isPath = true } = {}) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') { re += '.*'; i++; if (glob[i + 1] === '/') i++; }
      else re += isPath ? '[^/]*' : '.*';
    } else if (c === '?') re += '.';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`, 'i');
}

export function hostAllowed(host, allow) {
  const h = String(host || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  return allow.some((pat) => {
    const p = pat.toLowerCase();
    if (p.startsWith('*.')) return h === p.slice(2) || h.endsWith(p.slice(1));
    return h === p;
  });
}
