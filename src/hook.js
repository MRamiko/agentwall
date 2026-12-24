import fs from 'node:fs';
import path from 'node:path';
import { evaluate } from './engine.js';
import { loadPolicy } from './policy.js';
import { findSecretValues } from './secrets.js';
import { writeLog } from './log.js';

/**
 * Handle one Claude Code hook event (PreToolUse / PostToolUse).
 * Input: the JSON Claude Code writes to the hook's stdin.
 * Returns { stdout, exitCode } — exit code is always 0; decisions travel as JSON on stdout.
 */
export function handleHookEvent(raw, { home } = {}) {
  let input;
  try { input = JSON.parse(raw); } catch { return { stdout: '', exitCode: 0 }; }
  const cwd = input.cwd || process.cwd();
  const event = input.hook_event_name || 'PreToolUse';
  let policy;
  try {
    ({ policy } = loadPolicy(cwd, home ? { home } : undefined));
  } catch (e) {
    // A broken policy file must not silently disable protection.
    if (event === 'PreToolUse') return out(deny(`agentwall: ${e.message}. Fix the policy file to continue.`));
    return { stdout: '', exitCode: 0 };
  }
  const monitor = policy.mode === 'monitor';

  if (event === 'PreToolUse') {
    const res = evaluate(input, policy);
    if (res.decision !== 'allow') {
      writeLog(cwd, { event, tool: input.tool_name, decision: res.decision, enforced: !monitor, rules: res.findings.map((f) => f.id), reason: res.reason, input: input.tool_input, session: input.session_id });
    }
    if (monitor || res.decision === 'allow') return { stdout: '', exitCode: 0 };
    if (res.decision === 'deny') return out(deny(`🛡️ agentwall: ${res.reason} If this is intended, ask the user to run it themselves or to allow it in agentwall.json.`));
    return out({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `🛡️ agentwall: ${res.reason}` } });
  }

  if (event === 'PostToolUse') {
    const text = typeof input.tool_response === 'string' ? input.tool_response : JSON.stringify(input.tool_response ?? '');
    const vals = findSecretValues(text);
    if (vals.length) {
      writeLog(cwd, { event, tool: input.tool_name, decision: 'warn', enforced: !monitor, rules: ['secret-in-output'], reason: `Tool output contains ${vals.map((v) => v.id).join(', ')}`, session: input.session_id });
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

function deny(reason) {
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } };
}
function out(obj) {
  return { stdout: JSON.stringify(obj), exitCode: 0 };
}

export async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

export async function runHookCli() {
  const raw = await readStdin();
  let result;
  try {
    result = handleHookEvent(raw);
  } catch (e) {
    // onError: "closed" blocks on crash; default "open" lets the call through and reports the bug.
    let closed = false;
    try { closed = loadPolicy(JSON.parse(raw).cwd || process.cwd()).policy.onError === 'closed'; } catch { /* ignore */ }
    process.stderr.write(`agentwall hook error: ${e.stack || e}\n`);
    result = closed ? out(deny(`agentwall crashed (${e.message}); blocking because onError is "closed".`)) : { stdout: '', exitCode: 0 };
  }
  if (result.stdout) fs.writeSync(1, result.stdout + '\n');
  return result.exitCode;
}

export const _test = { deny, path };
