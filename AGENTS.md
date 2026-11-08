# Kratos — Agent Operating Instructions

You are operating with **Kratos**, a penetration-testing playbook library and tool
sandbox. This file is the entry point for Freebuff and any generic coding agent.

## Current capability (M1)

- `playbooks/` is a **knowledge layer**: read the relevant playbook before acting on any pentest phase.
- Tool execution requires the `kratos-tools` Docker container (**M2, not yet built**).
  Until it exists: **plan and document, never execute target-touching commands.**

## How to operate

1. **Every engagement starts with `playbooks/_meta/engagement-start/SKILL.md`** —
   collect scope, create `.pentest/engagement/<target>/`, record metadata.
2. **Read `playbooks/_meta/engagement-conventions/SKILL.md` before any phase** —
   artifact layout, PoC-first policy, intensity profiles, evidence rules.
3. **Execute phases by reading the matching playbook** under
   `playbooks/<domain>/<name>/SKILL.md`. Follow its phases in order; do not
   improvise commands that the playbook does not contain.
4. **Scope discipline.** Only touch targets declared in the engagement scope
   (`scope.txt`). If a promising attack path leads out of scope, stop and report
   it instead of pursuing it.
5. **PoC-first.** Exploitation proves with benign marker payloads
   (`pwned-<engagement-id>`, `whoami`, `id`). Demonstrate, document, stop.
   Anything beyond a marker is gated behind explicit operator instruction.
6. **Container-only execution** (once M2 exists): every target-touching tool runs
   inside the container via the `kx` wrapper or
   `docker exec kratos-tools bash -lc '…'`. Never run nmap/ffuf/sqlmap/etc.
   on the host.
7. **Evidence everything.** Every finding gets its request/response and tool log
   saved under `.pentest/engagement/<target>/evidence/` (see conventions).

## Artifacts

```
.pentest/engagement/<target>/
├── metadata.json      # scope, engagement-id, intensity, egress record
├── scope.txt          # machine-readable in-scope targets
├── findings.md        # running findings log
├── evidence/          # per-finding request/response/tool logs
├── logs/              # raw tool output (recon, scans)
└── report/            # generated deliverables
```

## Domains

`_meta` (always read) · `recon` · `web` · `network` · `ad` · `cloud` · `creds` ·
`c2-evasion` · `phishing` · `post-exploit` · `report`

## Legal

Authorized engagements only. Only test systems the operator is contractually
permitted to test.
