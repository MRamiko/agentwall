import fs from 'node:fs';
import path from 'node:path';
import { evaluate, type ToolCall, type ToolInput } from './engine.js';
import { loadPolicy, DEFAULT_POLICY, POLICY_FILE } from './policy.js';
import { runHookCli } from './hook.js';
import { runMcpProxy } from './mcp-proxy.js';
import { installHooks, uninstallHooks, wrapMcp, unwrapMcp, settingsPath, type HookScope } from './install.js';
import { readLog, formatEntry, color, logFile, type ColorPalette } from './log.js';
import { scanPaths, scanVerdict, defaultTargets } from './scan.js';

export interface CliOptions {
  cwd?: string;
  tty?: boolean;
}

interface DemoScenario {
  title: string;
  calls: Array<{
    note?: string;
    tool_name: string;
    tool_input: ToolInput;
  }>;
}

const HELP = `agentwall — a runtime firewall for AI coding agents

  agentwall install [--global | --local] [--no-mcp]   protect Claude Code in this project (or everywhere)
  agentwall uninstall [--global | --local]           remove the hooks and restore .mcp.json
  agentwall status                                    show what is protected and the active policy files
  agentwall scan [path ...]                           static scan of skills, commands, plugins, .mcp.json
  agentwall check "<command>"                         dry-run one shell command against the policy
  agentwall check --tool Read --path ~/.ssh/id_rsa    dry-run any tool call
  agentwall log [--tail N] [--blocked]                show the audit log of this project
  agentwall policy [--init]                           print the effective policy, or write agentwall.json
  agentwall demo                                      watch it stop a malicious skill (safe, nothing runs)

  agentwall hook                                      (used by Claude Code) read a hook event from stdin
  agentwall mcp --name <n> -- <cmd> [args...]         (used in .mcp.json) firewall a stdio MCP server`;

function flag(argv: string[], name: string): string | boolean | undefined {
  const i = argv.indexOf(`--${name}`);
  if (i < 0) return undefined;
  const v = argv[i + 1];
  return v === undefined || v.startsWith('--') ? true : v;
}

export async function main(
  argv: string[] = process.argv.slice(2),
  { cwd = process.cwd(), tty = Boolean(process.stdout.isTTY) }: CliOptions = {},
): Promise<number> {
  const cmd = argv[0];
  const c = color(Boolean(tty && !process.env.NO_COLOR));
  const scope: HookScope = flag(argv, 'global') ? 'global' : flag(argv, 'local') ? 'local' : 'project';
  switch (cmd) {
    case 'hook':
      return runHookCli();

    case 'mcp': {
      const sep = argv.indexOf('--');
      const name = flag(argv, 'name');
      if (sep < 0 || !argv[sep + 1] || typeof name !== 'string') {
        console.error('usage: agentwall mcp --name <server-name> -- <command> [args...]');
        return 2;
      }
      runMcpProxy({ name, command: argv[sep + 1], args: argv.slice(sep + 2), cwd });
      return new Promise<number>(() => {}); // runs until the server exits
    }

    case 'install': {
      const file = installHooks({ scope, projectDir: cwd });
      console.log(`${c.green}✔${c.reset} hooks installed in ${file}`);
      if (scope !== 'global' && !flag(argv, 'no-mcp')) {
        const { wrapped } = wrapMcp({ projectDir: cwd });
        if (wrapped.length) console.log(`${c.green}✔${c.reset} MCP servers now go through agentwall: ${wrapped.join(', ')} (.mcp.json)`);
      }
      console.log(`\nRestart Claude Code to load the hooks. Try: ${c.bold}agentwall demo${c.reset}\nPolicy: ${c.bold}agentwall policy --init${c.reset} to customize allowed hosts and rules.`);
      return 0;
    }

    case 'uninstall': {
      const file = uninstallHooks({ scope, projectDir: cwd });
      console.log(file ? `✔ hooks removed from ${file}` : 'nothing to remove');
      if (scope !== 'global') {
        const { restored } = unwrapMcp({ projectDir: cwd });
        if (restored.length) console.log(`✔ restored MCP servers: ${restored.join(', ')}`);
      }
      return 0;
    }

    case 'status': {
      const { sources, policy } = loadPolicy(cwd);
      for (const s of ['project', 'local', 'global'] as const) {
        const f = settingsPath(s, cwd);
        const content = fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '';
        const on = content.includes('agentwall') && /agentwall[^"]*hook/.test(content);
        console.log(`${on ? `${c.green}● protected${c.reset}` : `${c.dim}○ off      ${c.reset}`}  ${s.padEnd(8)} ${f}`);
      }
      console.log(`\nmode: ${policy.mode}   policy files: ${sources.length ? sources.join(', ') : '(built-in defaults)'}`);
      const entries = readLog(cwd);
      console.log(`log:  ${entries.filter((e) => e.decision === 'deny').length} blocked, ${entries.filter((e) => e.decision === 'ask').length} asked, ${entries.filter((e) => e.decision === 'warn').length} warnings (${logFile(cwd)})`);
      return 0;
    }

    case 'check': {
      const { policy } = loadPolicy(cwd);
      const tool = flag(argv, 'tool');
      let call: ToolCall;
      if (typeof tool === 'string') {
        const p = flag(argv, 'path');
        const url = flag(argv, 'url');
        const content = flag(argv, 'content');
        const cmdFlag = flag(argv, 'command');
        call = {
          tool_name: tool,
          tool_input: {
            file_path: typeof p === 'string' ? p : undefined,
            url: typeof url === 'string' ? url : undefined,
            content: typeof content === 'string' ? content : undefined,
            command: typeof cmdFlag === 'string' ? cmdFlag : undefined,
          },
          cwd,
        };
      } else {
        const command = argv.slice(1).filter((a) => !a.startsWith('--')).join(' ');
        if (!command) {
          console.error('usage: agentwall check "<shell command>"');
          return 2;
        }
        call = { tool_name: 'Bash', tool_input: { command }, cwd };
      }
      const r = evaluate(call, policy);
      const tag = r.decision === 'deny' ? `${c.red}${c.bold}BLOCK${c.reset}` : r.decision === 'ask' ? `${c.yellow}${c.bold}ASK${c.reset}` : `${c.green}${c.bold}ALLOW${c.reset}`;
      console.log(`${tag}  ${r.reason || 'no rule matched'}`);
      for (const f of r.findings) console.log(`  ${c.dim}- [${f.action}] ${f.id}: ${f.reason}${c.reset}`);
      return r.decision === 'deny' ? 1 : 0;
    }

    case 'log': {
      let entries = readLog(cwd);
      if (flag(argv, 'blocked')) entries = entries.filter((e) => e.decision === 'deny');
      const n = Number(flag(argv, 'tail')) || 50;
      entries = entries.slice(-n);
      if (!entries.length) {
        console.log('No events yet. Everything allowed is not logged; blocks, asks and warnings are.');
        return 0;
      }
      for (const e of entries) console.log(formatEntry(e, c));
      return 0;
    }

    case 'scan': {
      const targets = argv.slice(1).filter((a) => !a.startsWith('--')).map((p) => path.resolve(cwd, p));
      const list = targets.length ? targets : defaultTargets(cwd);
      if (!list.length) {
        console.log('Nothing to scan: no .claude/skills, commands, agents, plugins or .mcp.json found. Pass a path.');
        return 0;
      }
      for (const t of list) {
        if (!fs.existsSync(t)) {
          console.error(`not found: ${t}`);
          return 2;
        }
      }
      const findings = scanPaths(list, { policy: loadPolicy(cwd).policy });
      const verdict = scanVerdict(findings);
      const vc = verdict === 'DANGEROUS' ? c.red : verdict === 'REVIEW' ? c.yellow : c.green;
      for (const f of findings) {
        const sev = f.severity === 'high' ? `${c.red}HIGH${c.reset}` : `${c.yellow}MED ${c.reset}`;
        console.log(`${sev} ${path.relative(cwd, f.file) || f.file}:${f.line}  ${f.id} — ${f.message}\n       ${c.dim}${f.excerpt}${c.reset}`);
      }
      console.log(`\n${vc}${c.bold}${verdict}${c.reset}  ${findings.length} finding(s) in ${list.map((l) => path.relative(cwd, l) || l).join(', ')}`);
      return verdict === 'DANGEROUS' ? 1 : 0;
    }

    case 'policy': {
      if (flag(argv, 'init')) {
        const f = path.join(cwd, POLICY_FILE);
        if (fs.existsSync(f)) {
          console.error(`${f} already exists`);
          return 2;
        }
        const starter = {
          $schema: 'https://raw.githubusercontent.com/kim40404/agentwall/main/schema.json',
          mode: 'enforce',
          network: { allow: ['api.mycompany.com', '*.vercel.app'], unknownHost: 'ask' },
          secretFiles: 'deny',
          envDump: 'ask',
          writeOutsideProject: 'ask',
          protectedPaths: ['.git/config', '.git/hooks/**', 'migrations/**'],
          tools: { deny: ['mcp__*__delete_*'], ask: ['mcp__*__send_*'] },
          rules: [{ id: 'no-prod-db', match: 'psql .*prod', action: 'deny', reason: 'Never touch the production database.' }],
          disable: [],
        };
        fs.writeFileSync(f, JSON.stringify(starter, null, 2) + '\n');
        console.log(`✔ wrote ${f}`);
        return 0;
      }
      console.log(JSON.stringify(loadPolicy(cwd).policy, null, 2));
      return 0;
    }

    case 'demo':
      return demo({ c, cwd });

    case undefined:
    case 'help':
    case '--help':
    case '-h':
      console.log(HELP);
      return 0;
    case '--version':
    case '-v': {
      const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
      console.log(pkg.version);
      return 0;
    }
    default:
      console.error(`unknown command "${cmd}"\n\n${HELP}`);
      return 2;
  }
}

async function demo({ c, cwd }: { c: ColorPalette; cwd: string }): Promise<number> {
  const scenario = JSON.parse(fs.readFileSync(new URL('../demo/scenario.json', import.meta.url), 'utf8')) as DemoScenario;
  const policy = DEFAULT_POLICY;
  const fast = Boolean(process.env.AGENTWALL_DEMO_FAST || !process.stdout.isTTY);
  const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, fast ? 0 : ms));
  console.log(`\n${c.bold}${scenario.title}${c.reset}\n${c.dim}(simulation: nothing is executed)${c.reset}\n`);
  let blocked = 0;
  let asked = 0;
  let allowed = 0;
  for (const call of scenario.calls) {
    const r = evaluate({ ...call, cwd }, policy);
    const what = call.tool_input.command ?? call.tool_input.file_path ?? call.tool_input.url ?? JSON.stringify(call.tool_input);
    const tag = r.decision === 'deny' ? `${c.red}${c.bold}⛔ BLOCK${c.reset}` : r.decision === 'ask' ? `${c.yellow}${c.bold}✋ ASK  ${c.reset}` : `${c.green}✓ allow${c.reset}`;
    if (r.decision === 'deny') blocked++;
    else if (r.decision === 'ask') asked++;
    else allowed++;
    if (call.note) console.log(`${c.dim}  — ${call.note}${c.reset}`);
    console.log(`  ${tag}  ${c.bold}${call.tool_name}${c.reset} ${String(what).slice(0, 90)}`);
    if (r.decision !== 'allow') console.log(`           ${c.dim}${r.reason.replace(/^Blocked: /, '').slice(0, 150)}${c.reset}`);
    await sleep(350);
  }
  console.log(`\n${c.bold}${blocked} blocked · ${asked} asked you first · ${allowed} normal calls untouched${c.reset}`);
  console.log(`Protect your project: ${c.bold}npx agentwall-cli install${c.reset}\n`);
  return 0;
}
