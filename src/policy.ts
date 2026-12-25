import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const POLICY_FILE = 'agentwall.json';

export type PolicyMode = 'enforce' | 'monitor';
export type ErrorMode = 'open' | 'closed';
export type DecisionAction = 'allow' | 'ask' | 'deny';

export interface NetworkPolicy {
  /** Hosts the agent may contact freely. "*.example.com" matches sub-domains. */
  allow: string[];
  /** Decision for any other host: "allow" | "ask" | "deny". */
  unknownHost: DecisionAction;
  /** Decision for the WebFetch tool to unknown hosts (reading docs is common). */
  webFetchUnknownHost: DecisionAction;
}

export interface ToolPolicyGlobs {
  deny?: string[];
  ask?: string[];
}

export interface CustomRule {
  id?: string;
  match: string;
  action?: DecisionAction;
  reason?: string;
}

export interface AgentwallPolicy {
  /** enforce: block / ask as decided. monitor: only log what would have happened. */
  mode: PolicyMode;
  /** What a hook crash means. "open" lets the tool call through, "closed" blocks it. */
  onError: ErrorMode;
  network: NetworkPolicy;
  /** Reading credential files (.env, ~/.ssh, ~/.aws ...). */
  secretFiles: DecisionAction;
  /** Dumping the whole environment (env, printenv, process.env ...). */
  envDump: DecisionAction;
  /** Writing files outside the project folder and the temp folder. */
  writeOutsideProject: DecisionAction;
  /** Extra paths (globs) the agent must never write to. */
  protectedPaths: string[];
  /** Tool-name globs, e.g. "mcp__github__delete_*" or "WebSearch". */
  tools: ToolPolicyGlobs;
  /** Decision when the MCP proxy hits an "ask" (it has no UI to ask in). */
  mcpAsk: DecisionAction;
  /** Your own regex rules on Bash commands: { "id", "match", "action": "deny"|"ask", "reason" }. */
  rules: CustomRule[];
  /** Rule ids to switch off, e.g. ["git-force-push"]. */
  disable: string[];
}

export interface LoadPolicyOptions {
  home?: string;
}

export interface PolicyLoadResult {
  policy: AgentwallPolicy;
  sources: string[];
}

export interface GlobOptions {
  path?: boolean;
}

export const DEFAULT_POLICY: AgentwallPolicy = {
  mode: 'enforce',
  onError: 'open',
  network: {
    allow: [
      'localhost', '127.0.0.1', '::1', '0.0.0.0',
      'github.com', '*.github.com', '*.githubusercontent.com', 'ghcr.io',
      'registry.npmjs.org', '*.npmjs.org', '*.npmjs.com', 'registry.yarnpkg.com', 'jsr.io',
      'pypi.org', 'files.pythonhosted.org', 'crates.io', '*.crates.io', 'proxy.golang.org', 'sum.golang.org',
      'rubygems.org', 'repo.maven.apache.org', 'docker.io', '*.docker.io', 'deb.debian.org', 'archive.ubuntu.com',
    ],
    unknownHost: 'ask',
    webFetchUnknownHost: 'allow',
  },
  secretFiles: 'deny',
  envDump: 'ask',
  writeOutsideProject: 'ask',
  protectedPaths: ['.git/config', '.git/hooks/**'],
  tools: { deny: [], ask: [] },
  mcpAsk: 'deny',
  rules: [],
  disable: [],
};

function merge<T extends object>(base: T, over: unknown): T {
  if (!over || typeof over !== 'object' || Array.isArray(over)) return base;
  const baseRec = base as Record<string, unknown>;
  const out: Record<string, unknown> = { ...baseRec };
  for (const [k, v] of Object.entries(over as Record<string, unknown>)) {
    if (k.startsWith('$')) continue;
    const prev = baseRec[k];
    if (Array.isArray(v) && Array.isArray(prev) && k === 'allow') {
      out[k] = [...new Set([...(prev as unknown[]), ...v])];
    } else if (v && typeof v === 'object' && !Array.isArray(v) && prev && typeof prev === 'object' && !Array.isArray(prev)) {
      out[k] = merge(prev as Record<string, unknown>, v);
    } else {
      out[k] = v;
    }
  }
  return out as T;
}

/**
 * Policy = defaults ← ~/.agentwall/agentwall.json ← <project>/agentwall.json.
 * network.allow lists are combined; everything else is overridden.
 */
export function loadPolicy(projectDir: string = process.cwd(), { home = os.homedir() }: LoadPolicyOptions = {}): PolicyLoadResult {
  let policy: AgentwallPolicy = DEFAULT_POLICY;
  const sources: string[] = [];
  for (const file of [path.join(home, '.agentwall', POLICY_FILE), path.join(projectDir, POLICY_FILE)]) {
    if (!fs.existsSync(file)) continue;
    try {
      policy = merge(policy, JSON.parse(fs.readFileSync(file, 'utf8')));
      sources.push(file);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      throw new Error(`agentwall: cannot parse ${file}: ${msg}`);
    }
  }
  return { policy, sources };
}

/** Glob with "*" (any chars except "/" for paths, any chars for names) and "**". */
export function globToRegex(glob: string, { path: isPath = true }: GlobOptions = {}): RegExp {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        re += '.*';
        i++;
        if (glob[i + 1] === '/') i++;
      } else {
        re += isPath ? '[^/]*' : '.*';
      }
    } else if (c === '?') {
      re += '.';
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${re}$`, 'i');
}

export function hostAllowed(host: string | null | undefined, allow: readonly string[]): boolean {
  const h = String(host || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  return allow.some((pat) => {
    const p = pat.toLowerCase();
    if (p.startsWith('*.')) return h === p.slice(2) || h.endsWith(p.slice(1));
    return h === p;
  });
}
