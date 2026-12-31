# preflight-mcp

Fast, local, deterministic pre-launch security scanner for vibe-coded apps. One engine, two front ends: a CLI (`preflight-scan`) and an MCP server (`preflight-mcp`). Node.js 18+, zero runtime dependencies, no network calls, MIT.

Web version: <https://preflight-scan.pages.dev> · <https://preflight.layero.app>

## Quick start

> **Warning:** the npm names `preflight-scan` and `preflight-mcp` currently belong to **other authors' packages**. Do not run `npx preflight-scan` or `npx preflight-mcp` expecting this project. Install from your clone or your Git repository.

Replace `theolegdemidov` with your GitHub account after pushing the repository.

```sh
git clone https://github.com/theolegdemidov/preflight-mcp.git
node preflight-mcp/bin/cli.mjs /path/to/project

# or without cloning (pin a tag or commit)
npx --yes --package=github:theolegdemidov/preflight-mcp#v0.1.0 preflight-scan .
```

```
preflight-scan [dir] [--json] [--git-history] [--fail-on=critical|important]
```

Exit codes: `0` passed, `1` findings at or above `--fail-on` (default `critical`), `2` usage or runtime error. `--git-history` also checks the last 50 commits (requires `git`; if it cannot run, the report says so and the exit code is unaffected).

## What it checks

| Severity | Checks |
|---|---|
| critical | API keys and tokens (OpenAI, Anthropic, Stripe live, GitHub, AWS, Slack, Telegram, Supabase `sb_secret_` / `service_role`), private keys, Bearer tokens, passwords in connection URIs, secrets in AI-agent configs, `public` tables without RLS, unverified Stripe webhooks, client-side LLM calls, secret-named `VITE_` / `NEXT_PUBLIC_` variables, unignored `.env` |
| important | `eval` / `new Function`, `TOKEN` / `API_KEY` public variables, localhost DB passwords, non-`public` tables without RLS, `.gitignore` gaps, incomplete scan |
| warning | `innerHTML` / `dangerouslySetInnerHTML`, Google API keys (`AIza`), Google Fonts, unignored build output, secrets in a local ignored `.env` |

Supabase `anon` JWTs and `sb_publishable_` keys are ignored.

**Skipped:** `node_modules/`, `.git/`, `dist/`, `build/`, `.next/`, `out/`, `.nuxt/`, `.svelte-kit/`, `.vercel/`, `coverage/`, `*.min.js`, `*.min.css`, binaries, files over 1 MB, anything beyond 2000 files, and symlinks leaving the root. Every report prints `scannedFiles`, `skippedFiles` and `ignoredDirs`, so hiding code from the scan is visible.

`.gitignore` does **not** exclude files from scanning. The one exception in severity: a secret in a root `.env` file that is ignored and not tracked by git is a warning.

## MCP server

Tools: `scan_project` (`path`, `git_history`) and `scan_snippet` (`code`, `filename`). Output is short (at most 20 findings) and masked. Pass `path` explicitly: the server's working directory depends on the client. The server can read any directory your user account can.

Use an absolute path to your clone.

**Codex** (`~/.codex/config.toml`):

```toml
[mcp_servers.preflight]
command = "node"
args = ["/absolute/path/preflight-mcp/bin/mcp.mjs"]
```

**Claude Code:**

```sh
claude mcp add --scope user preflight -- node /absolute/path/preflight-mcp/bin/mcp.mjs
```

**Cursor** (`.cursor/mcp.json` or `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "preflight": {
      "command": "node",
      "args": ["/absolute/path/preflight-mcp/bin/mcp.mjs"]
    }
  }
}
```

## GitHub Actions

```yaml
name: preflight
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 51
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx --yes --package=github:theolegdemidov/preflight-mcp#v0.1.0 preflight-scan . --git-history --fail-on=critical
```

## GitFlic CI (`gitflic-ci.yaml`)

```yaml
stages:
  - test

preflight:
  stage: test
  image: node:20
  script:
    - git clone --depth 1 --branch v0.1.0 https://github.com/theolegdemidov/preflight-mcp.git /tmp/preflight
    - node /tmp/preflight/bin/cli.mjs . --git-history --fail-on=critical
```

The CI examples need network access to fetch the tool; the scan itself makes no requests. A shallow CI clone limits how much history `--git-history` can see.

## Honest limitations

- Pattern matching, not a parser or data-flow analysis. Expect false positives and false negatives. **"No findings" does not mean secure.**
- Generic hardcoded passwords and unknown token formats are detected mainly in AI-agent configs.
- RLS: only `.sql` files are read. Policy quality, `DISABLE ROW LEVEL SECURITY`, dashboard changes and ORM schemas are not checked. Non-Supabase SQL will also be flagged.
- Stripe: it checks that `constructEvent` appears in the handler file, not that it is used correctly. A check moved to another file is reported.
- Client vs. server code is guessed from paths, directives and imports.
- Comment stripping is heuristic.
- `--git-history` covers 50 commits of the current branch and secrets only.
- Only the root `.gitignore` is checked.
- There is no suppression mechanism, by design.
- A leaked secret must be **rotated**; deleting the line is not enough.

## Development

```sh
npm test
```

## Кратко по-русски

Локальный сканер перед запуском проекта: ищет утёкшие ключи, таблицы Supabase без RLS, вебхуки Stripe без проверки подписи, вызовы LLM из браузера и секреты в конфигах ИИ-агентов. Без зависимостей и сетевых запросов, значения секретов всегда маскируются.

```sh
node bin/cli.mjs /путь/к/проекту --git-history
```

Внимание: пакеты `preflight-scan` и `preflight-mcp` в npm принадлежат другим авторам, ставьте из своего репозитория. Отсутствие находок не гарантирует безопасность.

## License

MIT © 2026 Oleg Demidov
