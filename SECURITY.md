# Security Policy

## Reporting a vulnerability

Report privately, not in a public issue:

- Email: demidovolegg@gmail.com
- Telegram: [@theolegdemidovv](https://t.me/theolegdemidovv)

Include the version or commit, steps to reproduce and the impact. Use fake secrets in examples, never real ones.

Fixes go into the latest release.

## How the tool behaves

- Scanning runs locally and makes no network requests (see [TELEMETRY.md](TELEMETRY.md)).
- Secret values are masked before they reach terminal, JSON or MCP output.
- It does not execute scanned code. `--git-history` and the `.env` tracking check run your local `git` without a shell.
- It does not modify your files.

Masking relies on known patterns, so review a report before sharing it: file names and table names are shown.

A secret the scanner finds should be treated as leaked and rotated.
