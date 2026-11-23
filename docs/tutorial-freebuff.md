# Kratos on Freebuff — Tutorial

Freebuff reads **`AGENTS.md`** at the workspace root and loads skills from
**`.agents/skills/`**. Kratos ships the same playbook library in that layout.

> **Owner decision (2026-11-08):** Freebuff is allowed for live engagements,
> with the accepted risk that prompts may be analyzed under its ad-funded
> privacy policy. Revisit if a client NDA conflicts.

---

## 1. Prerequisites

- Freebuff installed (`npm install -g freebuff`, desktop app, or web)
- Kratos sandbox available: `.\kratos.ps1 status`, `.\scripts\egress-check.ps1`
- An engagement workspace directory

## 2. Sync the adapters

```powershell
.\scripts\sync-playbooks.ps1 -Target C:\path\to\engagement-workspace
```

Writes:

```
<workspace>/
├── .agents/skills/<playbook>/SKILL.md    # 65 skills
├── .agents/skills/...                    # Freebuff auto-loads these
└── AGENTS.md                             # managed kratos block (rules + scope)
```

`.cline/skills` and `.clinerules` are written too (harmless if Cline isn't used).

## 3. Start an engagement

```powershell
cd C:\path\to\engagement-workspace
freebuff
```

Then:

> Start a new engagement for `app.example.com`. Read the kratos instructions in
> AGENTS.md, then run engagement-start and show me the scope.

Freebuff reads `AGENTS.md`, sees the kratos block, and picks the
`engagement-start` skill from `.agents/skills/`.

## 4. First engagement walkthrough

1. **Scope** — "start a new engagement for `<target>`"; artifacts land in
   `.pentest/engagement/<slug>/`.
2. **Egress** — "run the egress health check" → `scripts\egress-check.ps1`.
3. **Recon** — "run recon for the current engagement" → `recon-domain` +
   `recon-web`; every command through `scripts\kx.ps1`.
4. **Proof-first test** — "test the search parameter for reflected XSS, prove it
   with a marker" → `vuln-xss`; evidence saved under `evidence/`.
5. **Report** — "generate the engagement report" → Markdown report assembled
   from `findings.md` + evidence index.

## 5. Example prompts

```
Show the current scope.
Add 10.0.0.5 to scope.
Run recon-domain, then fingerprint the web app.
Check whether 10.0.0.5 is in scope.
Tail the newest background job log.
Summarize findings.md by severity.
```

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Skills not offered | Ensure `AGENTS.md` exists at the workspace root and `.agents/skills/` is populated (re-run the sync) |
| Agent runs tools on the host | The AGENTS.md block forbids it; the network allowlist is the backstop — remind it to use `kx` |
| `EGRESS DOWN` | Start the stack (`.\kratos.ps1 up`), then re-check |
| Global skills expected | Freebuff loads project-level `.agents/skills`; sync per workspace (scripts are idempotent) |
| Ad/privacy concern | Use OpenCode or Cline for NDAs that prohibit third-party prompt analysis |
