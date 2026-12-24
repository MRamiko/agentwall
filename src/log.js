import fs from 'node:fs';
import path from 'node:path';
import { redactAll } from './secrets.js';

export function logDir(projectDir) {
  return path.join(projectDir, '.agentwall');
}

export function logFile(projectDir) {
  return path.join(logDir(projectDir), 'log.jsonl');
}

/** Append one audit entry. Secrets in the logged input are redacted. Never throws. */
export function writeLog(projectDir, entry) {
  try {
    const dir = logDir(projectDir);
    fs.mkdirSync(dir, { recursive: true });
    const gi = path.join(dir, '.gitignore');
    if (!fs.existsSync(gi)) fs.writeFileSync(gi, '*\n');
    let input;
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

export function readLog(projectDir) {
  const f = logFile(projectDir);
  if (!fs.existsSync(f)) return [];
  return fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}

const C = { red: '\x1b[31m', yellow: '\x1b[33m', green: '\x1b[32m', dim: '\x1b[2m', bold: '\x1b[1m', reset: '\x1b[0m' };
export function color(on) {
  return on ? C : Object.fromEntries(Object.keys(C).map((k) => [k, '']));
}

export function formatEntry(e, c = color(false)) {
  const tag = e.decision === 'deny' ? `${c.red}${c.bold}BLOCK${c.reset}` : e.decision === 'ask' ? `${c.yellow}${c.bold}ASK  ${c.reset}` : `${c.yellow}WARN ${c.reset}`;
  const what = e.input?.command ?? e.input?.file_path ?? e.input?.url ?? (e.input ? JSON.stringify(e.input).slice(0, 120) : '');
  return `${c.dim}${(e.ts || '').replace('T', ' ').slice(0, 19)}${c.reset} ${tag}${e.enforced === false ? `${c.dim}(monitor)${c.reset}` : ''} ${e.tool}  ${String(what).slice(0, 140)}\n${' '.repeat(20)}${c.dim}${(e.rules || []).join(', ')} — ${e.reason}${c.reset}`;
}
