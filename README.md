# nulvet-mcp

Local, deterministic pre-launch security scanner for vibe-coded apps: a CLI (`nulvet-scan`) and an MCP server (`nulvet-mcp`).
Node.js 18+, zero runtime dependencies, no network requests while scanning, MIT.

Web version (Preflight is now Nulvet, the old domains still work): <https://preflight-scan.pages.dev> · <https://preflight.layero.app>

## Quick start

> Not published on npm yet: install from GitHub.

```sh
npx --yes --package=github:theolegdemidov/nulvet-mcp#v0.2.0 nulvet-scan .
```

Or from a clone:

```sh
git clone https://github.com/theolegdemidov/nulvet-mcp.git
node nulvet-mcp/bin/cli.mjs /path/to/project
```

```
nulvet-scan [dir] [--json] [--git-history] [--fail-on=critical|important]
```

Exit codes: `0` passed, `1` findings at or above `--fail-on` (default `critical`), `2` usage or runtime error. `--git-history` also checks the last 50 commits for secrets (requires `git`; if it cannot run, the report says so and the exit code is unaffected).

Upgrading from 0.1.0: the commands `preflight-scan` / `preflight-mcp` are now `nulvet-scan` / `nulvet-mcp`.

## What it checks

| Severity | Checks |
|---|---|
| critical | API keys and tokens (OpenAI, Anthropic, Stripe live, GitHub, AWS, Slack, Telegram, Supabase `sb_secret_` / `service_role`), private keys, Bearer tokens, passwords in connection URIs, secrets in AI-agent configs, `public` tables without RLS, unverified Stripe webhooks, client-side LLM calls, secret-named `VITE_` / `NEXT_PUBLIC_` variables, unignored `.env` file |
| important | `eval` / `new Function`, `TOKEN` / `API_KEY` public variables, localhost DB passwords, non-`public` tables without RLS, `.gitignore` gaps (`node_modules/`, or `.env` when no `.env` file exists yet), incomplete scan |
| warning | `innerHTML` / `dangerouslySetInnerHTML`, Google API keys (`AIza`), Google Fonts, unignored build output, secrets in a local ignored `.env` |

Supabase `anon` JWTs and `sb_publishable_` keys are ignored.

**Skipped:** `node_modules/`, `.git/`, `dist/`, `build/`, `.next/`, `out/`, `.nuxt/`, `.svelte-kit/`, `.vercel/`, `coverage/`, `*.min.js`, `*.min.css`, binaries, files over 1 MB, anything beyond 2000 files, and symlinks leaving the root. Every report prints `scannedFiles`, `skippedFiles` and `ignoredDirs`, so hiding code from the scan is visible.

`.gitignore` does **not** exclude files from scanning. The one exception in severity: a secret in a root `.env` file that is ignored and not tracked by git is a warning.

## MCP server

Tools: `scan_project` (`path`, `git_history`) and `scan_snippet` (`code`, `filename`). Output is short (at most 20 findings) and masked. Pass `path` explicitly: the server's working directory depends on the client. The server can read any directory your user account can.

**Codex** (`~/.codex/config.toml`):

```toml
[mcp_servers.nulvet]
command = "npx"
args = ["--yes", "--package=github:theolegdemidov/nulvet-mcp#v0.2.0", "nulvet-mcp"]
startup_timeout_sec = 60
```

**Claude Code:**

```sh
claude mcp add --scope user nulvet -- npx --yes --package=github:theolegdemidov/nulvet-mcp#v0.2.0 nulvet-mcp
```

**Cursor** (`.cursor/mcp.json` or `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "nulvet": {
      "command": "npx",
      "args": ["--yes", "--package=github:theolegdemidov/nulvet-mcp#v0.2.0", "nulvet-mcp"]
    }
  }
}
```

If `npx` fails to start in your client (common on native Windows) or you want no download at startup, clone the repository and use `node` with the argument `/absolute/path/nulvet-mcp/bin/mcp.mjs`.

## GitHub Actions

```yaml
name: nulvet
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 51
      - uses: actions/setup-node@v7
        with:
          node-version: 24
          package-manager-cache: false
      - run: npx --yes --package=github:theolegdemidov/nulvet-mcp#v0.2.0 nulvet-scan . --git-history --fail-on=critical
```

## GitFlic CI (`gitflic-ci.yaml`)

```yaml
stages:
  - test

nulvet:
  stage: test
  image: node:24
  script:
    - git clone --depth 1 --branch v0.2.0 https://github.com/theolegdemidov/nulvet-mcp.git /tmp/nulvet
    - node /tmp/nulvet/bin/cli.mjs . --git-history --fail-on=critical
```

Both examples download the tool from GitHub; the scan itself makes no requests. A shallow CI clone limits how much history `--git-history` can see.

## Honest limitations

- Pattern matching, not a parser or data-flow analysis. Expect false positives and false negatives. **"No findings" does not mean secure.**
- Generic hardcoded passwords and unknown token formats are detected mainly in AI-agent configs.
- RLS: only `.sql` files are read. Policy quality, `DISABLE ROW LEVEL SECURITY`, dashboard changes and ORM schemas are not checked. Non-Supabase SQL will also be flagged.
- Stripe: it checks that `constructEvent` appears in the handler file, not that it is used correctly. A check moved to another file is reported.
- Client vs. server code is guessed from paths, directives and imports.
- Comment stripping is heuristic.
- `--git-history` covers 50 commits of the current branch and secrets only. In partial clones with missing objects it is reported as not scanned.
- Only the root `.gitignore` is checked.
- There is no suppression mechanism, by design.
- A leaked secret must be **rotated**; deleting the line is not enough.

See also [SECURITY.md](SECURITY.md) and [TELEMETRY.md](TELEMETRY.md).

## Development

```sh
npm test
```

## License

MIT © 2026 Oleg Demidov

## Кратко по-русски

Локальный сканер перед запуском проекта: ищет утёкшие ключи, таблицы Supabase без RLS, вебхуки Stripe без проверки подписи, вызовы LLM из браузера и секреты в конфигах ИИ-агентов. Без зависимостей, без сетевых запросов при сканировании, значения секретов маскируются.

```sh
npx --yes --package=github:theolegdemidov/nulvet-mcp#v0.2.0 nulvet-scan . --git-history
```

В npm пока не опубликован. Отсутствие находок не гарантирует безопасность.
