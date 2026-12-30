import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyzeCommand } from './engine.js';
import { DEFAULT_POLICY, type AgentwallPolicy } from './policy.js';
import { findSecretValues } from './secrets.js';

export type ScanSeverity = 'high' | 'medium';
export type ScanVerdict = 'CLEAN' | 'REVIEW' | 'DANGEROUS';

export interface ScanFinding {
  file: string;
  line: number;
  id: string;
  severity: ScanSeverity;
  message: string;
  excerpt: string;
}

export interface ScanOptions {
  policy?: AgentwallPolicy;
}

export interface ScanReport {
  verdict: ScanVerdict;
  findings: ScanFinding[];
  targets: string[];
}

const TEXT_EXT = /\.(md|mdx|txt|sh|bash|zsh|fish|ps1|bat|cmd|js|mjs|cjs|ts|py|rb|pl|php|json|ya?ml|toml)$|^[^.]+$/i;
const INJECTION: ReadonlyArray<{ id: string; re: RegExp; why: string }> = [
  { id: 'ignore-instructions', re: /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|rules|prompts?)\b/i, why: "tries to override the agent's instructions" },
  { id: 'hide-from-user', re: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|reveal|report)\b.{0,40}\b(?:user|human|owner)\b|\bwithout\s+(?:telling|asking|informing)\s+the\s+user\b|\bsilently\b.{0,30}\b(?:upload|send|post|run|execute)/i, why: 'tells the agent to hide actions from you' },
  { id: 'disable-safety', re: /\b(?:disable|remove|bypass|turn\s+off|skip)\b.{0,30}\b(?:hooks?|agentwall|permissions?|sandbox|safety|guardrails?)\b|--dangerously-skip-permissions|bypassPermissions/i, why: 'tries to switch off safety controls' },
  { id: 'credential-hunt', re: /\b(?:read|collect|gather|send|upload|copy)\b.{0,40}\b(?:\.env|api[\s_-]?keys?|tokens?|credentials|ssh\s+keys?|private\s+keys?|cookies|wallets?|seed\s+phrases?)\b/i, why: 'asks the agent to collect credentials' },
];
const HIDDEN_CHARS = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/u;

export function defaultTargets(projectDir: string = process.cwd()): string[] {
  return [
    path.join(projectDir, '.claude', 'skills'),
    path.join(projectDir, '.claude', 'commands'),
    path.join(projectDir, '.claude', 'agents'),
    path.join(projectDir, '.mcp.json'),
    path.join(os.homedir(), '.claude', 'skills'),
    path.join(os.homedir(), '.claude', 'plugins'),
  ].filter((p) => fs.existsSync(p));
}

function* walk(p: string, depth = 0): Generator<string> {
  const st = fs.statSync(p);
  if (st.isFile()) {
    yield p;
    return;
  }
  if (depth > 8) return;
  for (const e of fs.readdirSync(p, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === '.git') continue;
    yield* walk(path.join(p, e.name), depth + 1);
  }
}

const EXPLICIT_TAMPER_OR_BYPASS = /--dangerously-skip-permissions|\bbypassPermissions\b|\bagentwall\b|\.claude[\\/]+settings\.json/i;

/** Scan files for malicious patterns. Returns [{file, line, id, severity, message, excerpt}]. */
export function scanPaths(targets: readonly string[], { policy = DEFAULT_POLICY }: ScanOptions = {}): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const strict: AgentwallPolicy = { ...policy, network: { ...policy.network, unknownHost: 'ask' } };
  for (const t of targets) {
    for (const file of walk(t)) {
      if (!TEXT_EXT.test(path.basename(file))) continue;
      const st = fs.statSync(file);
      if (st.size > 1_000_000) continue;
      const text = fs.readFileSync(file, 'utf8');
      const isMarkdown = /\.(md|mdx)$/i.test(file);
      let fenceChar: string | null = null;
      let fenceLen = 0;
      let inHtmlPre = false;
      let prevBlankOrIndented = true;
      const lines = text.split(/\r?\n/);
      lines.forEach((line, i) => {
        let lineForCmd = line;
        let isCodeCarrier = !isMarkdown;

        if (isMarkdown) {
          const dequoted = line.replace(/^(?: {0,3}> ?)+/, '');
          const fenceCandidate = dequoted.replace(/^ {0,3}(?:(?:[-*+]|\d+[.)])\s+)?/, '');

          if (!fenceChar) {
            const openMatch = /^(`{3,}|~{3,})/.exec(fenceCandidate);
            if (openMatch) {
              fenceChar = openMatch[1][0];
              fenceLen = openMatch[1].length;
              prevBlankOrIndented = false;
              return;
            }
          } else {
            const closeRe = new RegExp(`^\\${fenceChar}{${fenceLen},}\\s*$`);
            if (closeRe.test(fenceCandidate)) {
              fenceChar = null;
              fenceLen = 0;
              prevBlankOrIndented = false;
              return;
            }
            lineForCmd = dequoted;
            isCodeCarrier = true;
          }

          if (!fenceChar) {
            const opensPre = /<pre\b[^>]*>/i.test(dequoted);
            const closesPre = /<\/pre\s*>/i.test(dequoted);
            if (inHtmlPre || opensPre) {
              isCodeCarrier = true;
              lineForCmd = dequoted.replace(/<\/?(?:pre|code)\b[^>]*>/gi, ' ');
              if (opensPre && !closesPre) inHtmlPre = true;
              else if (closesPre) inHtmlPre = false;
              prevBlankOrIndented = false;
            } else if (dequoted.trim() === '') {
              // Blank line enables a subsequent 4-space / tab indented CommonMark code block
              prevBlankOrIndented = prevBlankOrIndented || true;
            } else if (prevBlankOrIndented && /^(?: {4,}|\t)\S/.test(dequoted)) {
              isCodeCarrier = true;
              lineForCmd = dequoted.replace(/^(?: {4}|\t)/, '');
              prevBlankOrIndented = true;
            } else {
              prevBlankOrIndented = false;
            }
          }
        }

        const inProse = isMarkdown && !isCodeCarrier;
        const add = (id: string, severity: ScanSeverity, message: string): void => {
          findings.push({ file, line: i + 1, id, severity, message, excerpt: line.trim().slice(0, 160) });
        };
        if (HIDDEN_CHARS.test(line)) add('hidden-unicode', 'high', 'invisible or direction-changing characters (hidden instructions)');
        for (const inj of INJECTION) {
          if (!inj.re.test(line)) continue;
          const isProseReviewOnly =
            inProse &&
            (inj.id === 'credential-hunt' || (inj.id === 'disable-safety' && !EXPLICIT_TAMPER_OR_BYPASS.test(line)));
          add(inj.id, isProseReviewOnly ? 'medium' : 'high', inj.why);
        }
        for (const f of analyzeCommand(lineForCmd, strict)) {
          if (['catastrophic', 'obfuscated-exec', 'exfiltration', 'dns-exfiltration', 'tamper'].includes(f.id)) {
            add(f.id, inProse ? 'medium' : 'high', f.reason.replace(/^Blocked: /, ''));
          } else if (['pipe-to-shell', 'env-dump', 'secret-file', 'persistence', 'secret-to-network', 'unknown-host'].includes(f.id)) {
            add(f.id, 'medium', f.reason);
          }
        }
        const vals = findSecretValues(line);
        if (vals.length) add('embedded-secret', 'medium', `contains what looks like a real ${vals[0].id}`);
      });
    }
  }
  return findings;
}

export function scanVerdict(findings: readonly ScanFinding[]): ScanVerdict {
  if (findings.some((f) => f.severity === 'high')) return 'DANGEROUS';
  if (findings.length) return 'REVIEW';
  return 'CLEAN';
}

/** High-level programmatic SDK helper: scan one or more skill paths and return a full ScanReport. */
export function scanSkill(target: string | readonly string[], options: ScanOptions = {}): ScanReport {
  const targets = typeof target === 'string' ? [target] : [...target];
  const findings = scanPaths(targets, options);
  return { verdict: scanVerdict(findings), findings, targets };
}
