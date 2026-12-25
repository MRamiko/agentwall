# Contributing to `agentwall`

Thank you for helping make AI coding agents, skills, and MCP servers safer to run on developer machines.

`agentwall` has three non-negotiable engineering constraints:

1. **Zero runtime dependencies**: Both the TypeScript core (`src/`) and the Python runtime guard (`python/agentwall_guard.py`) use only built-in standard libraries so the firewall itself introduces zero supply-chain surface.
2. **Sub-millisecond core latency**: Every rule runs synchronously on every tool invocation. Keep analyzers deterministic, linear-time, and free of network or subprocess calls on the hot path.
3. **Near-zero false positives on normal development**: Routine engineering commands (`npm test`, `pytest`, `git status`, `cp .env.example .env`, reading `id_rsa.pub`) must never be blocked.

---

## Development Setup

Requirements:
- **Node.js ≥ 18.17** (`npm` included)
- **Python ≥ 3.9** (optional, for testing `python/agentwall_guard.py`)

```bash
git clone https://github.com/kim40404/agentwall.git
cd agentwall
npm install
npm run typecheck
npm test
npm run demo
python python/agentwall_guard.py --self-test
```

---

## Repository Architecture

| Path | Responsibility |
| :--- | :--- |
| `src/policy.ts` | Default allowlists, `agentwall.json` schema merging (`Defaults ← User ← Project`), glob/host matching, and fail-closed JSON validation. |
| `src/secrets.ts` | Live secret value detectors (`SECRET_VALUE_PATTERNS`), credential path matchers (`SECRET_PATH_PATTERNS`), and `redactAll` / `redactSecrets`. |
| `src/engine.ts` | Synchronous rule evaluation across shell commands, file reads/writes, `WebFetch` URLs, and `mcp__*` tool arguments (`deny > ask > allow`). |
| `src/hook.ts` | Claude Code `PreToolUse` and `PostToolUse` JSON `stdin`/`stdout` protocol handler. |
| `src/mcp-proxy.ts` | Line-delimited JSON-RPC stdio firewall (`tools/list` pruning, `tools/call` blocking, outbound secret redaction, Windows `.cmd`/`.exe` spawning). |
| `src/scan.ts` | Offline static analyzer for `SKILL.md`, commands, plugins, and `.mcp.json` (hidden Unicode smuggling, prompt injection, shell payloads). |
| `src/install.ts` | Idempotent hook installer/uninstaller and `.mcp.json` wrapper with backup restoration. |
| `src/cli.ts` | `agentwall` CLI dispatcher (`install`, `uninstall`, `status`, `scan`, `check`, `log`, `policy`, `demo`, `hook`, `mcp`). |
| `python/agentwall_guard.py` | Zero-dependency Python 3.9+ runtime guard (`@guard_tool`, `check_command`, `check_file_path`, `redact_secrets`). |
| `scripts/ci-skill-gate.sh` | Production POSIX/Bash CI & pre-commit security gate around `agentwall scan` and `agentwall check`. |

---

## Adding a New Security Rule or Secret Detector

1. **Choose the narrowest analyzer**:
   - Live token format or credential file path → `src/secrets.ts` (`SECRET_VALUE_PATTERNS` or `SECRET_PATH_PATTERNS`).
   - Shell exfiltration, obfuscation, or destructive flag → `src/engine.ts` (`analyzeCommand`).
   - File boundary or protected path → `src/engine.ts` (`analyzeFileAccess`).
   - Static prompt-injection or Unicode smuggling → `src/scan.ts`.
2. **Pick the right default action**:
   - Use `deny` for unambiguous attacks or credential exposure (`exfiltration`, `secret-file`, `obfuscated-exec`, `catastrophic`, `tamper`).
   - Use `ask` for legitimate-but-high-impact operations where human intent matters (`git push --force`, `npm publish`, `sudo`, `unknown-host`).
3. **Avoid ReDoS & false positives**:
   - Test patterns against common developer workflows (`cp .env.example .env`, `process.env.NODE_ENV`, placeholder strings like `your-api-key-here`).
   - Mirror high-severity shell/path/secret protections in `python/agentwall_guard.py` so Python agent users receive consistent coverage.
4. **Write paired positive and negative tests**:
   - Add `ALLOW`, `ASK`, and `DENY` cases in `test/engine.test.js`.
   - Add CLI/hook/MCP/Python integration checks in `test/integration.test.js` and `python/agentwall_guard.py` (`--self-test`).

---

## Running Tests & Verification

Before opening a pull request, ensure every check passes cleanly:

```bash
npm run typecheck                             # strict TypeScript check (tsc --noEmit)
npm test                                      # builds dist/ + runs unit, CLI, MCP, and Python self-tests
npm run demo                                  # verifies the 12-step simulated attack trace
python python/agentwall_guard.py --self-test  # verifies standalone Python 3.9+ runtime guard
```

On macOS/Linux (or Git Bash on Windows), you can also run the CI skill gate locally:

```bash
./scripts/ci-skill-gate.sh --strict --path skills
```

---

## Pull Request Checklist

- [ ] **Zero runtime dependencies** added to `package.json` `"dependencies"` or Python imports.
- [ ] `npm run typecheck` and `npm test` pass across POSIX and Windows path styles (`/` and `\`).
- [ ] Every new `deny` or `ask` rule includes at least one malicious trigger test **and** one benign non-trigger test.
- [ ] Audit logs and error messages never echo raw matched secret values (always pass through `redact()` / `redactAll()`).
- [ ] `README.md` rule tables or CLI docs are updated if user-facing behavior changed.

---

## Responsible Bypass & Vulnerability Disclosure

Because `agentwall` is a defensive firewall, rule bypasses and parser edge cases are treated seriously:

- **Never paste real API keys or live third-party malware infrastructure** into issues or pull requests—always use synthetic tokens (e.g., `AKIAIOSFODNN7EXAMPLE`, `sk-ant-api03-FAKE0000...`) and `.invalid` / `.example` domains.
- For non-sensitive heuristic bypasses (e.g., an unhandled shell flag or encoding trick), open an issue using the **Bug / Rule Bypass Report** template with a minimal synthetic reproduction command.
- If a vulnerability affects active users or exposes sensitive host state in `agentwall` itself, please open a minimal advisory request via GitHub Security Advisories on the repository rather than posting weaponized payloads publicly.
