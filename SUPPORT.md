# Support

Thanks for using agentwall. This guide explains where to ask for help and what to include so a problem can be reproduced.

## Before opening an issue

- Read the README and the documentation in the docs folder.
- Check open and closed issues for a matching report.
- Confirm the behaviour with the latest release or the current main branch.

## Reporting a problem

Open a GitHub issue and include:

- The agentwall version or commit.
- Your operating system, Node version, and the coding agent you used.
- The skill, MCP server, or command that agentwall allowed or blocked.
- Your policy configuration, with secrets removed.
- The expected result, the actual result, and the relevant output.

Never share API keys, tokens, private keys, or other secrets in an issue. Replace them with placeholders that keep the shape of the command or configuration.

## Security reports

Do not open a public issue for a suspected bypass or other security problem. Follow the reporting route in SECURITY.md instead.

## Feature requests

Open an issue that describes the risk you want agentwall to detect, an example command or configuration, and whether it should be blocked, warned about, or logged.
