# Harness Notes (OpenCode · Cline · Freebuff)

Cross-harness reference: where Kratos installs, what each harness reads, and the
caveats that matter in practice.

## Layout matrix

| Harness | Skills source | Rules | Invocation | Enforcement |
|---|---|---|---|---|
| **OpenCode** | plugin registers `playbooks/**/SKILL.md` at load (no copy) | agent markdown + `AGENTS.md` | `/pentest-scan`, `/pentest-recon`, `/pentest-report`; natural language | tools call `kx`; scope + egress hard-enforced by the gateway allowlist |
| **Cline** | `<workspace>/.cline/skills/<name>/SKILL.md` (also `.clinerules/skills`) | `<workspace>/.clinerules/*.md` (always on) | `/` menu + description auto-match | prompt-level rules + `kx` calls; network allowlist as backstop |
| **Freebuff** | `<workspace>/.agents/skills/<name>/SKILL.md` | `<workspace>/AGENTS.md` | natural language, skills auto-load | prompt-level rules + `kx` calls; network allowlist as backstop |

## Shared source of truth

`playbooks/<domain>/<name>/SKILL.md` — one library, synced (Cline/Freebuff) or
registered at load (OpenCode). Never edit the synced copies; edit the source and
re-run `scripts/sync-playbooks.ps1|sh`.

## Install commands

```powershell
.\kratos.ps1                        # sandbox + plugin (OpenCode)
.\scripts\sync-playbooks.ps1 -Target <workspace>   # Cline + Freebuff
```

## Caveats

- **Cline Skills is experimental** — enable Settings → Features → Enable Skills.
  Some VS Code versions have a slash-menu quirk; auto-matching by description
  still works.
- **Freebuff** loads skills per workspace (`.agents/skills`), not globally in
  our validated layout. Its ad-funded model allows prompt analysis — owner
  decision recorded: allowed for engagements, revisit against NDAs.
- **Cline on Windows** runs terminal commands through PowerShell. Playbooks are
  written as PowerShell-safe one-liners that hand complexity to the container;
  `kx.ps1` additionally base64-transports the command, so quoting cannot break.
- **Global vs project**: OpenCode plugin installs globally by default
  (`~/.config/opencode`); Cline/Freebuff adapters are per-workspace by design.
- **Enforcement**: only the network layer is a hard boundary. In Cline/Freebuff
  the rules ask the agent to use `kx`; the gateway allowlist still blocks
  out-of-scope destinations and the kill-switch blocks direct egress.
