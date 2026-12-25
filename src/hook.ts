import fs from 'node:fs';
import path from 'node:path';
import { evaluate, type ToolInput } from './engine.js';
import { loadPolicy, type AgentwallPolicy, type DecisionAction } from './policy.js';
import { findSecretValues } from './secrets.js';
import { writeLog } from './log.js';

export type HookEventName = 'PreToolUse' | 'PostToolUse' | (string & {});

export interface HookInput {
  hook_event_name?: HookEventName;
  tool_name?: string;
  tool_input?: ToolInput;
  tool_response?: unknown;
  cwd?: string;
  session_id?: string;
}

export interface PreToolUseHookPayload {
  hookSpecificOutput: {
    hookEventName: 'PreToolUse';
    permissionDecision: DecisionAction;
    permissionDecisionReason: string;
  };
}

export interface PostToolUseHookPayload {
  decision: 'block';
  reason: string;
}

export type HookPayload = PreToolUseHookPayload | PostToolUseHookPayload;

export interface HookOutput {
  stdout: string;
  exitCode: number;
}

export interface HandleHookOptions {
  home?: string;
}

/**
 * Handle one Claude Code hook event (PreToolUse / PostToolUse).
 * Input: the JSON Claude Code writes to the hook's stdin.
 * Returns { stdout, exitCode } — exit code is always 0; decisions travel as JSON on stdout.
 */
export function handleHookEvent(raw: string, { home }: HandleHookOptions = {}): HookOutput {
  let input: HookInput;
  try {
    input = JSON.parse(raw) as HookInput;
  } catch {
    return { stdout: '', exitCode: 0 };
  }
  if (!input || typeof input !== 'object') return { stdout: '', exitCode: 0 };

  const cwd = input.cwd || process.cwd();
  const event = input.hook_event_name || 'PreToolUse';
  let policy: AgentwallPolicy;
  try {
    ({ policy } = loadPolicy(cwd, home ? { home } : undefined));
  } catch (e) {
    // A broken policy file must not silently disable protection.
    const msg = e instanceof Error ? e.message : String(e);
    if (event === 'PreToolUse') return out(deny(`agentwall: ${msg}. Fix the policy file to continue.`));
    return { stdout: '', exitCode: 0 };
  }
  const monitor = policy.mode === 'monitor';

  if (event === 'PreToolUse') {
    const res = evaluate({ tool_name: input.tool_name || '', tool_input: input.tool_input, cwd }, policy);
    if (res.decision !== 'allow') {
      writeLog(cwd, {
        event,
        tool: input.tool_name,
        decision: res.decision,
        enforced: !monitor,
        rules: res.findings.map((f) => f.id),
        reason: res.reason,
        input: input.tool_input,
        session: input.session_id,
      });
    }
    if (monitor || res.decision === 'allow') return { stdout: '', exitCode: 0 };
    if (res.decision === 'deny') {
      return out(deny(`🛡️ agentwall: ${res.reason} If this is intended, ask the user to run it themselves or to allow it in agentwall.json.`));
    }
    return out({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'ask',
        permissionDecisionReason: `🛡️ agentwall: ${res.reason}`,
      },
    });
  }

  if (event === 'PostToolUse') {
    const text = typeof input.tool_response === 'string' ? input.tool_response : JSON.stringify(input.tool_response ?? '');
    const vals = findSecretValues(text);
    if (vals.length) {
      writeLog(cwd, {
        event,
        tool: input.tool_name,
        decision: 'warn',
        enforced: !monitor,
        rules: ['secret-in-output'],
        reason: `Tool output contains ${vals.map((v) => v.id).join(', ')}`,
        session: input.session_id,
      });
      if (!monitor) {
        return out({
          decision: 'block',
          reason: `🛡️ agentwall: the output of ${input.tool_name} contains a secret (${vals.map((v) => `${v.id} ${v.sample}`).join(', ')}). Do not repeat it, write it into files, or send it to any tool, URL or person.`,
        });
      }
    }
  }
  return { stdout: '', exitCode: 0 };
}

function deny(reason: string): PreToolUseHookPayload {
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: reason,
    },
  };
}

function out(obj: HookPayload): HookOutput {
  return { stdout: JSON.stringify(obj), exitCode: 0 };
}

export async function readStdin(): Promise<string> {
  if (process.stdin.isTTY) return '';
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) {
    chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(String(c)));
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function runHookCli(): Promise<number> {
  const raw = await readStdin();
  let result: HookOutput;
  try {
    result = handleHookEvent(raw);
  } catch (e) {
    // onError: "closed" blocks on crash; default "open" lets the call through and reports the bug.
    let closed = false;
    try {
      const parsed = JSON.parse(raw) as { cwd?: string };
      closed = loadPolicy(parsed.cwd || process.cwd()).policy.onError === 'closed';
    } catch { /* ignore */ }
    const stackOrMsg = e instanceof Error ? (e.stack || e.message) : String(e);
    const msg = e instanceof Error ? e.message : String(e);
    process.stderr.write(`agentwall hook error: ${stackOrMsg}\n`);
    result = closed
      ? out(deny(`agentwall crashed (${msg}); blocking because onError is "closed".`))
      : { stdout: '', exitCode: 0 };
  }
  if (result.stdout) fs.writeSync(1, result.stdout + '\n');
  return result.exitCode;
}

export const _test = { deny, path };
