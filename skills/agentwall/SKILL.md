---
name: agentwall
description: Secure this project against malicious agent skills and MCP servers with agentwall. Use when the user asks to protect their setup, check whether a skill or MCP server is safe, review what was blocked, or when a tool call was denied by "agentwall".
---

# agentwall

## When a call was blocked by agentwall

1. Do **not** try another way to do the same thing (other command, encoding, script file). That is exactly what the firewall exists to stop.
2. Tell the user what was blocked and why (quote the reason).
3. If the action is legitimate, give the user the exact command so they can run it themselves, or suggest the precise `agentwall.json` change (`network.allow`, `disable`, or a narrower rule). Never edit `agentwall.json` or `.claude/settings*.json` yourself: it is blocked on purpose.

## Protect a project

- `npx agentwall-cli install` (project), `--local` (only this user), `--global` (all projects).
- Tell the user to restart Claude Code.
- Suggest `agentwall policy --init` if they need extra allowed hosts.

## Check a skill or MCP server before installing

- `npx agentwall-cli scan <path>`; with no path it scans `.claude/skills`, `~/.claude/skills`, plugins and `.mcp.json`.
- Report DANGEROUS findings first, with file:line. Recommend not installing a skill with HIGH findings.

## Review activity

- `npx agentwall-cli log --tail 30` or `--blocked`; `npx agentwall-cli status`.
