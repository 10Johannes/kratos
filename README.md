# Kratos

**AI-powered penetration testing toolkit for [OpenCode](https://opencode.ai), [Freebuff](https://github.com/CodebuffAI/freebuff), and [Cline](https://cline.bot).**

One canonical playbook library + a Docker Kali tool sandbox + thin per-harness adapters. Kratos drives an AI agent through a full engagement — recon, vulnerability testing, proof-first exploitation, and reporting — with OPSEC egress and scope enforcement at the network layer.

> Named for the Greek personification of power and authority.

---

## What it does

| Capability | Status |
|---|---|
| 79-playbook library across 15 domains (SKILL.md open standard — works in all 3 harnesses) | ✅ M1–M7 |
| Docker Kali tool sandbox (`kratos-tools` container, core/full profiles) | ✅ M2 |
| OPSEC egress — WireGuard/ProtonVPN gateway, fail-closed kill-switch, tunneled DNS | ✅ M2 |
| Scope enforcement + `kx` host wrapper (network-layer, bypass-resistant) | ✅ M2/M3 (aggression guard added) |
| OpenCode plugin (`/pentest-scan`, `/pentest-recon`, `/pentest-report`) | ✅ M3 (dogfooded) |
| MCP server (stdio, 14 tools, any MCP client) | ✅ `adapters/mcp/` |
| Cline + Freebuff adapters (skills sync, rules, AGENTS.md) | ✅ M4 |
| Coverage matrix (MITRE ATT&CK / OWASP WSTG tagged playbooks) | ✅ M7 — see `coverage.md` |
| Intel layer (attack chains, port/tech correlations) | ✅ M7 — `intel/` |
| Termux/Android wrapper-only runtime (NetHunter chroot / proot-distro Kali, OpenCode + Freebuff) | ✅ `docs/termux.md` (degraded enforcement) |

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
├── bench/            # fixed-corpus efficacy benchmark: manifests, runner, scorer
├── scripts/          # kx, lint-playbooks, install, doctor, coverage-report
├── templates/        # playbook-template.md
└── docs/             # tutorials per harness                     (M3/M4)
```

## Quick start (one command)

```powershell
.\kratos.ps1
```

First run: starts Docker Desktop if needed, builds the Kali sandbox + gateway images (multi-GB, 30-60+ min), creates `pentest.json`, starts the fail-closed stack, installs the OpenCode plugin, and runs the egress health check. Later runs are idempotent and take seconds.

```powershell
.\kratos.ps1 status                      # docker · images · stack · egress · plugin
.\kratos.ps1 engagement target.example   # scaffold an engagement
.\kratos.ps1 full                        # on demand: build + switch to C2/phishing tooling (full profile)
.\kratos.ps1 core                        # switch back to the core profile
.\kratos.ps1 down                        # stop the stack
```

Then open OpenCode in any project and run `/pentest-scan` — or scaffold an engagement first and tell the agent to continue it.

Testing prerequisite: `docker/secrets/wg0.conf` (WireGuard). Without it the stack still starts, but the gateway fails **closed** — no egress, and `kx` blocks execution with exit 3.

Linux/macOS: `./kratos` — same commands.

**Termux / Android (OpenCode and Freebuff in Termux):** there is no Docker daemon in
Termux, so Kratos runs in an explicit **wrapper-only** runtime backed by a rooted
NetHunter chroot (preferred) or a non-root `proot-distro` Kali rootfs:

```bash
bash scripts/termux/setup.sh            # backend + core tools + project-local harness wiring
bash scripts/termux-selftest.sh         # on-device backend/wrapper/shim/MCP checks
```

`kx` still enforces scope approval, guard policy, pacing, budgets and ledgering, and a
`docker` compatibility shim routes playbook `docker exec kratos-tools …` lines back
through `kx`. **Termux mode has no Docker isolation, no nftables scope allowlist and no
verified fail-closed WireGuard gateway (Android VPN is unmanaged; guard files are
agent-writable)** — use it only where the engagement accepts wrapper-only enforcement;
Docker stays the strict default. Details, env vars, network `adb` lab helper and known
limits: `docs/termux.md`.

Config (`pentest.json`, honored from M2):

```jsonc
{
  "image_profile": "core",            // core | full
  "scope_enforcement": "strict",      // strict | off  (off skips kx's pre-check; the network allowlist still governs)
  "intensity": "balanced",            // stealth | balanced | aggressive — read by kx.sh and kx.ps1
  "aggression_guard": { "enabled": true, "max_rate": null },
  "egress": { "enforce": true, "profile": "wireguard", "conf": "docker/secrets/wg0.conf" }
}
```

Scope entries accept `host:<fqdn>`, `ip:<addr>`, `cidr:<net>/<bits>`, `!<type>:<value>` for
exclusions, and `service:<fqdn>` for per-engagement infrastructure (a callback host, for example)
that must be reachable without becoming a target.

`scope.txt` is a **declaration**. The copy the wrappers and the gateway enforce is
`.pentest/guard/<slug>/scope.approved.txt` — mounted read-only into the gateway and never into
`kratos-tools`. Because the sandbox can write the engagement tree, an agent that appends a line to
`scope.txt` only creates drift: the next call exits 2 and the nftables allowlist is unchanged.
Widening is an operator action (`.\kratos.ps1 scope approve --note "why"` or `scope add host:<fqdn>`)
and is recorded in the ledger.

**Impact is authorised by the client, not chosen by the operator.** `intensity` is the throttle;
when a client asks to see how devastating an attack could be, that is an authorisation they issue:
`.\kratos.ps1 impact grant --profile elevated|maximum --ref "<RoE clause / signed email>"
--until <ISO>` (and `impact revoke` to end it). It is time-boxed, clamped to a hard maximum in `kx`,
and every command records the profile and the authority in the ledger. No grant lifts the Refusals:
unbounded denial of service against production, real users and third parties stay refused.

**Release verification.** Tagged releases (`v*`) are built by `.github/workflows/release.yml` as
`kratos-<version>.tar.gz` plus a CycloneDX 1.5 SBOM and `SHA256SUMS`; GitHub artifact attestations
are produced with `actions/attest-build-provenance`. Verify a downloaded artifact with:

```bash
sha256sum -c SHA256SUMS
gh attestation verify kratos-<version>.tar.gz --repo <owner>/<repo>
```

Local dry run: `python scripts/kratos-release.py --version v0.1.0 --out dist`.

## Benchmark

`bench/` measures efficacy against a fixed corpus of **8 lab targets** (3 web — OWASP
Juice Shop, DVWA, WebGoat; 3 VulnHub — DC:1, Kioptrix: Level 1, Mr-Robot: 1; 2 Active
Directory — GOAD and an isolated multi-domain AD lab). Each manifest pins its target,
scope, command budget and seed ground truth. `bench/run.py` runs one headless Kratos
engagement per lab (agent command template or built-in smoke fixture) and `bench/scorer.py`
scores the result:

- **Recall** — required ground-truth rows matched / required rows (one-to-one match on
  playbook class + title/tags/evidence regex).
- **False-positive rate** — unmatched reported findings / reported findings, overall and
  per playbook class.
- **Chain rate** — expected attack chains covered by reported chains' matched members.
- **Commands spent** — ledger `exec` rows; **time to first finding** — earliest finding
  minus earliest exec, in seconds.

**Published number (pilot only):** the historical Juice Shop lab engagement
(`.pentest/engagement/127-0-0-1/`) re-scored against the Juice Shop manifest gives
**recall 1/7 = 14.3%** (`JS-01` via `F-01`), **FP rate 0/1 = 0%**, **chain rate 0/1 = 0%**
(expected `JS-C01`), **32 commands spent**, **TTFF 32 s**. A **full-corpus run has not
been executed** (no agent CLI or lab VMs provisioned on this host; ground truth is a seed
list) — this pilot is not a per-playbook efficacy claim. Reproduce:

```bash
python bench/run.py list
python bench/run.py score --lab juice-shop \
  --engagement .pentest/engagement/127-0-0-1 --out bench/pilot-juice-shop.json --json
python bench/run.py run --lab all --adapter command \
  --agent-cmd '<agent command with {prompt_file} {engagement_dir} {slug}>'
```

Method, corpus pins, caveats and the smoke self-test are in `bench/README.md`.

## Execution authority

**Hard boundaries** — non-negotiable:

- **Scope enforcement** — network-layer allowlist; out-of-scope destinations are unreachable, period
- **Egress enforcement** — all tool traffic tunnels through WireGuard (ProtonVPN dedicated IP by default); fail-closed
- **Evidence** — every finding carries its request/response and the tool log that produced it
- **Availability** — unbounded DoS against client production is excluded; bounded fault injection, capacity, failover and restore testing run only when the engagement authorizes them, with an agreed window, stop conditions and rollback

**Default posture** — prove cheaply first:

- Prefer a benign marker (`pwned-<engagement-id>`) when it proves the finding. It is the cheapest
  proof and the strongest evidence; it is a default, not a ceiling.
- Escalate depth when the finding needs it and the target is in scope. No approval round-trip.

**Permitted in scope** — no per-step confirmation for reversible work:

- Destructive actions, data modification, credential use, lateral movement, C2 and phishing are all
  available on in-scope targets. Reversible actions record a blast-radius note and a rollback plan;
  irreversible actions (wipe, drop, reformat, teardown, decommission) record a blast-radius note and
  a disposition authorization reference instead. Both are written to the ledger before execution, and
  an irreversible action takes one confirmation first.
- Within scope the agent chooses technique and ordering. Leaving scope is the only stop condition.

## Legal

Kratos is professional tooling for **authorized engagements only**. Only test systems you own or are contractually permitted to test. The operators are solely responsible for compliance with their engagement agreements and applicable law. This repository is private to its maintainers and provided without warranty (MIT license).

## See also

- `CONTRIBUTING.md` — playbook authoring rules and the citation policy
- `AGENTS.md` — entry point for Freebuff and generic coding agents
- Master plan & progress tracker (maintained outside the repo)
