# Freebuff adapter

Freebuff needs no plugin and no build step. Its adapter **is** the sync script:

```powershell
.\scripts\sync-playbooks.ps1 -Target <workspace> -Harness freebuff
```

```bash
./scripts/sync-playbooks.sh <workspace> freebuff
```

It writes, idempotently:

| Path | What it is |
|---|---|
| `.agents/skills/<name>/SKILL.md` | The 66 playbooks in Freebuff's project-skill layout (highest-precedence skills directory). |
| `AGENTS.md` | A managed `<!-- kratos:begin --> … <!-- kratos:end -->` block; existing content is preserved. |
| `.agents/mcp.json` | Generated stdio MCP config pointing at `adapters/mcp/kratos_mcp.py`, with `KRATOS_ENGAGEMENT` when exactly one engagement exists or the variable is exported. |

Regenerate after pulling playbook changes. `.agents/skills/` and `.agents/mcp.json` are generated and
gitignored — edit the toolkit and re-run the sync instead of editing the copies.

## Surface differences that matter

- **CLI** reads `.agents/mcp.json` by walking up from the project directory, and asks before starting
  a server from a project's `.agents`; a non-interactive run skips it unless `--trust-agents` is passed.
- **Desktop** does not read the project-level file. Add the server through **Settings → MCP /
  Connectors**, which writes the shared `~/.agents/mcp.json`; approve the command and choose tools.
  "Safe only" hides the write-shaped tools — `kratos_exec` needs to be allowed explicitly.
- Both surfaces load skills from `<project>/.agents/skills`; a skill becomes available at **session
  start**, so a fresh session is required after syncing.
- `.pentest/` is gitignored, so engagement artifacts are reachable by an explicit read or the shell,
  not by project-wide search.

See `docs/tutorial-freebuff.md` for the engagement walkthrough and `adapters/mcp/README.md` for the
server itself.
