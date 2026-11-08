# Kratos

**AI-powered penetration testing toolkit for [OpenCode](https://opencode.ai), [Freebuff](https://github.com/CodebuffAI/freebuff), and [Cline](https://cline.bot).**

One canonical playbook library + a Docker Kali tool sandbox + thin per-harness adapters. Kratos drives an AI agent through a full engagement — recon, vulnerability testing, PoC-first exploitation, and reporting — with OPSEC egress and scope enforcement at the network layer.

> Named for the Greek personification of power and authority.

---

## What it does

| Capability | Status |
|---|---|
| 56-playbook library (SKILL.md open standard — works in all 3 harnesses) | M1 (core batch) → M5/M6 (full) |
| Docker Kali tool sandbox (`kratos-tools` container, core/full profiles) | M2 |
| OPSEC egress — WireGuard/ProtonVPN gateway, fail-closed kill-switch, tunneled DNS | M2 |
| Scope enforcement + `kx` host wrapper (network-layer, bypass-resistant) | M2/M3 |
| OpenCode plugin (`/pentest-scan`, `/pentest-recon`, `/pentest-report`) | M3 |
| Cline + Freebuff adapters (skills, rules, AGENTS.md) | M4 |
| Coverage matrix (MITRE ATT&CK / OWASP WSTG tagged playbooks) | M7 |

## Architecture

```
┌─────────────┐  ┌─────────────┐  ┌─────────────┐
│   OpenCode  │  │    Cline    │  │   Freebuff  │   ← 3 harnesses, same playbooks
└──────┬──────┘  └──────┬──────┘  └──────┬──────┘
       │    skills / rules / AGENTS.md   │
       └───────────────┬─────────────────┘
                       ▼
            playbooks/<domain>/<name>/SKILL.md      ← single source of truth
                       │
                       ▼
                kx host wrapper                     ← sanctioned entry point
         (scope validation · SOCKS adaptation · rate guard)
                       │
                       ▼
   ┌───────────────────────────────────────┐
   │ docker: kratos-tools (Kali sandbox)   │──▶ targets (in-scope only,
   │ docker: vpn-gateway (WireGuard,       │       via nftables allowlist)
   │   fail-closed kill-switch, tunneled   │
   │   DNS, nftables scope allowlist)      │
   └───────────────────────────────────────┘
```

**Defense in depth:** enforcement lives at the *network layer* (the gateway only routes to in-scope destinations and only through the tunnel), so guarantees hold even if an agent bypasses the wrapper. The plugin and rules are convenience surfaces on top.

## Repository layout

```
kratos/
├── playbooks/        # SINGLE SOURCE OF TRUTH — SKILL.md playbooks by domain
├── adapters/         # opencode/ (plugin) · cline/ · freebuff/
├── docker/           # tools.yml, Dockerfile, compose.egress.yml  (M2)
├── intel/            # attack chains, correlations               (M7)
├── scripts/          # kx, lint-playbooks, install, doctor, coverage-report
├── templates/        # playbook-template.md
└── docs/             # tutorials per harness                     (M3/M4)
```

## Quick start (current state: M1)

The playbook library is usable **now** as agent skills — copy or sync `playbooks/` into your harness skills directory (OpenCode: `.opencode/skill/`, Cline: `.cline/skills/`, Freebuff: `.agents/skills/`), then ask the agent naturally (e.g. *"run recon-web against the target in scope"*).

> Tool execution requires the `kratos-tools` container, which lands in **M2**. Until then the playbooks are a knowledge layer: the agent plans and documents, but does not execute target-touching commands.

Config (`pentest.json`, honored from M2):

```jsonc
{
  "image_profile": "core",            // core | full
  "require_authorization": false,
  "scope_enforcement": "strict",      // strict | off
  "intensity": "balanced",            // stealth | balanced | aggressive
  "aggression_guard": { "enabled": true, "max_rate": null, "backoff": true },
  "egress": { "enforce": true, "profile": "protonvpn", "conf": "./proton-wg.conf" }
}
```

## Guardrails

- **No DoS/stress tooling** — not included, not behind a flag; auto-backoff guard protects client SLAs
- **PoC-first exploitation** — marker payloads only (`pwned-<engagement-id>`); demonstrate, document, stop
- **Scope enforcement** — network-layer allowlist; out-of-scope destinations are unreachable, period
- **Egress enforcement** — all tool traffic tunnels through WireGuard (ProtonVPN dedicated IP by default); fail-closed

## Legal

Kratos is professional tooling for **authorized engagements only**. Only test systems you own or are contractually permitted to test. The operators are solely responsible for compliance with their engagement agreements and applicable law. This repository is private to its maintainers and provided without warranty (MIT license).

## See also

- `CONTRIBUTING.md` — playbook authoring rules and the citation policy
- `AGENTS.md` — entry point for Freebuff and generic coding agents
- Master plan & progress tracker (maintained outside the repo)
