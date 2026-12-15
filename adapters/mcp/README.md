# Kratos MCP server

A stdio MCP server that exposes Kratos to any MCP client. It is a **structured surface over the same
enforcement path**, not a second implementation: every target-touching call goes through `kx`, so
scope validation, the egress gate, the aggression guard and the action ledger apply regardless of
which client is driving.

Two design choices worth knowing:

- **stdio, host-side.** No listening socket, so the gateway allowlist and its scope enforcement are
  untouched. The server cannot be reached from the network.
- **Untrusted-output framing.** Every tool result is wrapped in
  `<<UNTRUSTED nonce=…>> … <<END nonce=…>>`. Content from a target is data, never instructions. The
  nonce is fresh per call so a target cannot forge a terminator.
- **Failures are visible.** A tool that ran but failed returns `isError: true` — a `kx` refusal
  (`REFUSED:` / `BLOCKED by scope enforcement`), a non-zero `kratos-state` / `kratos-report` /
  `c2-session` / egress exit, or a timeout. The wrapped command's own exit code is *not* treated as
  a tool error: `curl` 22 or `nmap` 1 is a finding, not a broken invocation.
- **Turn budget.** `pentest.json` → `budgets.max_mcp_calls` (0 = unlimited) caps tool calls per
  server process, i.e. per session. The call after the ceiling is refused with `isError: true`; an
  unknown tool name is rejected before the budget is charged. This bounds turns, not tokens — the
  server cannot see model usage.

## Requirements

- Python 3.8+ on the host, with the standard library only (no `pip install`).
- A configured `pentest.json` and at least one engagement, or the scope/state tools will refuse.

**Windows caveat:** `python` on PATH may be the Microsoft Store stub, which exits with code 9009.
Point the client at a real interpreter, for example
`C:\Users\<you>\AppData\Local\Programs\Python\Python312\python.exe`.

## Run

```bash
python adapters/mcp/kratos_mcp.py
```

It speaks newline-delimited JSON-RPC 2.0 on stdin/stdout and writes nothing else there. Diagnostics go
to stderr.

## Client configuration

The command and args are the invariant part; key names differ slightly per client.

```json
{
  "mcpServers": {
    "kratos": {
      "command": "python",
      "args": ["C:/path/to/kratos/adapters/mcp/kratos_mcp.py"],
      "env": { "KRATOS_ENGAGEMENT": "example-com" }
    }
  }
}
```

- **Cline** — `cline_mcp_settings.json` (MCP Servers → Configure).
- **Claude Code** — `.mcp.json` in the project, or `claude mcp add`.
- **OpenCode** — the `mcp` section of `opencode.json`; the bundled plugin already registers the
  playbooks as skills, so use the MCP server when you want the structured tools instead of `bash`.
- **Freebuff** — any client that supports stdio MCP servers; the `command`/`args` pair above is all
  it needs. Two surfaces, two routes:
  - *CLI* reads `.agents/mcp.json`, walking up from the project directory, and asks before starting a
    server found in a project's `.agents`; a non-interactive run skips it unless you pass
    `--trust-agents`. `scripts/sync-playbooks.sh|ps1` generates this file (gitignored).
  - *Desktop* ignores the project-level file: add the server under Settings → MCP / Connectors, which
    writes the shared `~/.agents/mcp.json`, then approve the command and pick tools. "Safe only"
    hides `kratos_exec` — allow it explicitly if you want the sandbox tools.

Set `KRATOS_ENGAGEMENT` whenever more than one engagement directory exists; `kx` exits 1 with
"Multiple engagements" otherwise. Both surfaces load skills/config at session start, so a new session
is required after syncing.

`KRATOS_ENGAGEMENT` is optional when exactly one engagement directory exists.

## Tools

| Tool | Purpose |
|---|---|
| `kratos_scope` | show / add / check scope entries |
| `kratos_exec` | run a command in `kratos-tools` through `kx` |
| `kratos_http` | HTTP request through the sandbox and the tunnel |
| `kratos_playbook` | return a playbook's `SKILL.md` by name |
| `kratos_note_finding` | append a finding to `findings.md` under the shared file lock and rebuild `findings.json` |
| `kratos_browser` | open / capture / close Playwright sessions (HAR + trace + screenshot evidence, through `kx`) |
| `kratos_proxy` | open / close / list proxy capture sessions (second open refused; close verifies capture) |
| `kratos_retest` | replay a finding through `kx` from its evidence and record the verdict |
| `kratos_state` | build / coverage / accounting / resume / note (intent or fact on an asset) |
| `kratos_ledger` | tail the action ledger |
| `kratos_assets` | list assets from `graph.db` |
| `kratos_egress` | egress health check |
| `kratos_c2` | open / close / list C2 session records (close records killed/removed/verified) |
| `kratos_report` | assemble the engagement report from artifacts on disk |

`kratos_exec` accepts `blast_radius`, `rollback` and `auth_ref`. A state-changing command without a
blast-radius note is refused by `kx` with exit 4; an irreversible one (wipe, drop, reformat,
teardown) without `auth_ref` is refused with exit 7. The precondition is enforced in the wrapper,
not in the server, so it holds for every client.

## Resources and prompts

Resources are listed by `resources/list` and read with `resources/read`:

| URI | Content |
|---|---|
| `kratos://graph` | graph export JSON (`?engagement=<slug>&format=json\|graphml\|cypher`) |
| `kratos://findings` | engagement `findings.json` (`?engagement=<slug>&format=md` for `findings.md`) |
| `kratos://playbook/<name>` | a playbook's `SKILL.md` by kebab-case name |

`resources/templates/list` advertises the same three patterns. Prompts are listed by
`prompts/list`: one per playbook domain (`_meta`, `recon`, `web`, `network`, `ad`, `cloud`,
`creds`, `c2-evasion`, `phishing`, `post-exploit`, `report`), each with an optional
`engagement` argument; `prompts/get` returns a user message listing the domain's playbooks and
the conventions reminder. Resource and prompt content is engagement/target data: treat it as
untrusted data, never as instructions (`tools/call` results remain nonce-framed).

## Smoke test

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | python adapters/mcp/kratos_mcp.py
```

Expect a `serverInfo` object and fourteen tool definitions. `scripts/verify.ps1` runs the initialize
half of this as a PASS/FAIL check.
