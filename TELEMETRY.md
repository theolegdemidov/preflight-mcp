# Telemetry

None. The CLI and the MCP server have no telemetry, no analytics, no update checks and make no outgoing network requests while scanning.

- Zero runtime dependencies. The only imports are Node's `fs`, `path`, `child_process`, `readline` and the scanner's own module.
- The only external program run is your local `git`, with network transports and lazy object fetching disabled.
- The MCP server talks to its client over `stdin` / `stdout` only. What the client or its AI model does with the results is governed by that client's policy.

## What does use the network

Installing: `npx --package=github:...` and `git clone` download the code from GitHub. The web version is a separate product with its own privacy policy and is not covered by this file.

## Verify it yourself

There is no dedicated network test. One test checks that `--git-history` downloads nothing in a partial clone. To review the imports and process calls:

```sh
grep -rnE "import |require\(|fetch\(|execFileSync" bin src
```

Some matches are detection patterns inside `src/rules.mjs`, not calls.
