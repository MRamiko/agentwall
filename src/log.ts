import fs from 'node:fs';
import path from 'node:path';
import type { DecisionAction } from './policy.js';
import { redactAll } from './secrets.js';

export type AuditDecision = DecisionAction | 'warn';
export type AuditEventType = 'PreToolUse' | 'PostToolUse' | 'mcp' | (string & {});

export interface AuditLogInput {
  event: AuditEventType;
  tool?: string;
  decision: AuditDecision;
  enforced: boolean;
  rules: string[];
  reason: string;
  input?: unknown;
  session?: string;
}

export interface AuditLogEntry extends AuditLogInput {
  ts: string;
}

export interface ColorPalette {
  red: string;
  yellow: string;
  green: string;
  dim: string;
  bold: string;
  reset: string;
}

export function logDir(projectDir: string): string {
  return path.join(projectDir, '.agentwall');
}

export function logFile(projectDir: string): string {
  return path.join(logDir(projectDir), 'log.jsonl');
}

/** Append one audit entry. Secrets in the logged input are redacted. Never throws. */
export function writeLog(projectDir: string, entry: AuditLogInput): void {
  try {
    const dir = logDir(projectDir);
    fs.mkdirSync(dir, { recursive: true });
    const gi = path.join(dir, '.gitignore');
    if (!fs.existsSync(gi)) fs.writeFileSync(gi, '*\n');
    let input: unknown;
    if (entry.input !== undefined) {
      const s = redactAll(JSON.stringify(entry.input));
      input = s.length <= 4000 ? JSON.parse(s) : `${s.slice(0, 4000)}…`;
    }
    fs.appendFileSync(logFile(projectDir), JSON.stringify({ ts: new Date().toISOString(), ...entry, input }) + '\n');
  } catch {
    try {
      fs.appendFileSync(logFile(projectDir), JSON.stringify({ ts: new Date().toISOString(), ...entry, input: '[unloggable]' }) + '\n');
    } catch { /* logging must never break the agent */ }
  }
}

export function readLog(projectDir: string): AuditLogEntry[] {
  const f = logFile(projectDir);
  if (!fs.existsSync(f)) return [];
  return fs.readFileSync(f, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l): AuditLogEntry | null => {
      try { return JSON.parse(l) as AuditLogEntry; } catch { return null; }
    })
    .filter((x): x is AuditLogEntry => x !== null);
}

const C: ColorPalette = { red: '\x1b[31m', yellow: '\x1b[33m', green: '\x1b[32m', dim: '\x1b[2m', bold: '\x1b[1m', reset: '\x1b[0m' };
const NO_C: ColorPalette = { red: '', yellow: '', green: '', dim: '', bold: '', reset: '' };

export function color(on: boolean): ColorPalette {
  return on ? C : NO_C;
}

export function formatEntry(e: AuditLogEntry, c: ColorPalette = color(false)): string {
  const tag = e.decision === 'deny' ? `${c.red}${c.bold}BLOCK${c.reset}` : e.decision === 'ask' ? `${c.yellow}${c.bold}ASK  ${c.reset}` : `${c.yellow}WARN ${c.reset}`;
  const inp = (e.input && typeof e.input === 'object') ? (e.input as Record<string, unknown>) : undefined;
  const what = inp?.command ?? inp?.file_path ?? inp?.url ?? (e.input ? JSON.stringify(e.input).slice(0, 120) : '');
  return `${c.dim}${(e.ts || '').replace('T', ' ').slice(0, 19)}${c.reset} ${tag}${e.enforced === false ? `${c.dim}(monitor)${c.reset}` : ''} ${e.tool ?? ''}  ${String(what).slice(0, 140)}\n${' '.repeat(20)}${c.dim}${(e.rules || []).join(', ')} — ${e.reason}${c.reset}`;
}
