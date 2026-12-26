# Security Policy

`agentwall` is a deterministic runtime security firewall for AI coding agents and MCP servers. We treat rule bypasses, secret-redaction gaps, JSON-RPC framing bugs, and privilege-boundary flaws with top priority.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | ✅ |
| `< 0.1.0` | ❌ |

## Reporting a Vulnerability

**Please do NOT report active security vulnerabilities or weaponized firewall bypasses in public GitHub issues.**

Report security vulnerabilities privately via **GitHub Security Advisories**:

👉 **[https://github.com/kim40404/agentwall/security/advisories/new](https://github.com/kim40404/agentwall/security/advisories/new)**

### What to Include

- Affected component (`src/engine.ts`, `src/mcp-proxy.ts`, `src/mcp-server.ts`, `src/hook.ts`, `src/scan.ts`, `python/agentwall_guard.py`, or `action.yml`).
- Exact `agentwall-cli` version, Node.js / Python version, and operating system.
- Minimal reproduction command or synthetic payload demonstrating the issue.
- **Important:** Always use synthetic placeholder credentials (for example `AKIAIOSFODNN7EXAMPLE` or `sk-ant-api03-FAKE0000...`) and non-routable domains (`.example`, `.invalid`). Never include real credentials.

### Response & Disclosure SLA

- **Acknowledgment SLA:** Within **48 hours** of submission.
- **Triage & Severity Assessment:** Within **5 business days**.
- **Patch & Coordinated Advisory:** Critical bypasses are patched in a point release as quickly as verified, with credit to the reporter in the published GitHub Security Advisory (unless anonymity is requested).
