# Kratos on Cline — Tutorial

Cline (VS Code extension) reads **Rules**, **Skills**, and **Workflows**. Kratos
ships its playbook library as Cline skills and a compact always-on rule file.

> **Cline Skills is experimental.** Enable it first: **Settings → Features →
> Enable Skills**. Without it, only the rules apply.

---

## 1. Prerequisites

- Cline extension installed (validated against `saoudrizwan.claude-dev` 4.1.26)
- The Kratos sandbox available for execution: Docker images built, stack healthy
  (`.\kratos.ps1 status`, `.\scripts\egress-check.ps1`)
- An engagement workspace directory (any folder; the client project works fine)

## 2. Sync the adapters into the workspace

```powershell
.\scripts\sync-playbooks.ps1 -Target C:\path\to\engagement-workspace
```

This writes:

```
<workspace>/
├── .cline/skills/<playbook>/SKILL.md     # 65 skills (Cline reads .cline/skills)
├── .agents/skills/<playbook>/SKILL.md    # same library for Freebuff
├── .clinerules/pentest.md                # always-on rules (scope, kx, proof-first)
└── AGENTS.md                             # managed kratos block
```

Re-run after playbook updates; it is idempotent (`-Force` overwrites the rules
file if you edited it locally).

## 3. Verify skills load

1. Open the workspace in VS Code.
2. Cline panel → scale icon → **Skills** tab: 65 entries should be listed.
3. Type `/` in chat: skills appear in the command menu (known quirk in some
   extension versions — if the menu misses them, describe the phase instead,
   e.g. "run recon-domain against the target in scope", and Cline auto-matches).

## 4. First engagement walkthrough

### Step 1 — Scope

> Start a new engagement for `app.example.com`, intensity balanced.

Cline reads `.clinerules/pentest.md` (always on) and the `engagement-start`
skill, creating `.pentest/engagement/<slug>/` (scope, metadata, findings).

### Step 2 — Egress check

> Run the egress health check.

The rule file points Cline at `scripts\egress-check.ps1`. Expected:
`EGRESS HEALTHY`. If not, stop — the sandbox blocks execution anyway.

### Step 3 — Recon

> Run recon for the current engagement.

Cline follows `recon-domain` → `recon-web`. Every command goes through
`scripts\kx.ps1` (Cline's terminal runs PowerShell on Windows), which enforces
scope + egress and executes inside `kratos-tools`.

### Step 4 — Testing (proof-first)

> Test the login parameters for SQL injection, prove it with a marker.

`vuln-sqli` runs manual probes then `sqlmap --banner/--dbs` (names first; `--dump`
only if the finding requires it and the target is in scope).
Cline saves request/response + tool log under `.pentest/engagement/<slug>/evidence/`
and appends to `findings.md`.

### Step 5 — Report

> Generate the engagement report.

Uses `report-generation`; the plugin's `pentest_report` tool is OpenCode-only,
so on Cline the agent assembles the Markdown report directly from
`findings.md` + `evidence/`.

## 5. Example prompts

```
Show the current engagement scope.
Run recon-domain for the target.
Check whether 10.0.0.5 is in scope.
Fingerprint the web app and classify the WAF.
Test the search parameter for reflected XSS, marker payload only.
Summarize findings.md by severity.
```

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Skills tab empty | Enable **Settings → Features → Enable Skills**, reload the window |
| `/` menu doesn't list skills | Known VS Code quirk in some versions; describe the phase instead (auto-matching still works) |
| Commands fail with "kx not found" | The rules file references the toolkit path; re-run `sync-playbooks.ps1 -Target <workspace> -Force` |
| `EGRESS DOWN` | Start the stack: `.\kratos.ps1 up`; check `.\scripts\egress-check.ps1` |
| Cline writes outside scope | The rule file forbids it; the network allowlist blocks it anyway |
| Context overload | Keep `.clinerules/pentest.md` short (it is); deep detail lives in skills |
