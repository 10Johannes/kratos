# Handoff — Kratos

Final state, what is actually validated, and what the next session should pick up.

Last updated: 2026-11-23, branch `doctrine/flat-authority`.

---

## 1. Final state

| Area | Delivered |
|---|---|
| Playbooks | **65** across `_meta · recon(5) · web(28) · network(5) · ad(8) · cloud(4) · creds · c2-evasion(6) · phishing(3) · post-exploit(2) · report` — lint-clean |
| Doctrine | flat authority: scope + law are the boundary; PoC is the default proof, not a ceiling; continuation conditions replace approval gates; DoS excluded by design |
| Enforcement | `kx` (scope validation, base64 transport, egress gate, aggression guard, destructive precondition), ps1 + sh |
| Ledger | `.pentest/engagement/<slug>/ledger.jsonl` — every exec and every bypass, with scope/egress flags |
| State model | `scripts/kratos-state.py` → `findings.json` + `graph.db` (assets, scope coverage, runs) |
| MCP | `adapters/mcp/kratos_mcp.py` — stdio server, 9 tools, untrusted-output framing |
| Harness | `scripts/verify.ps1` — 15 checks: **15 pass / 0 fail / 5 skip** with Docker unavailable |
| OpenCode | plugin `kratos`: 7 tools, 3 commands, 3 agents, skills auto-registered |
| Cline + Freebuff | `sync-playbooks` adapters, `.clinerules`, `AGENTS.md`, tutorials |
| Intel / coverage | `coverage.md` (48 ATT&CK / 24 WSTG), 18 chains, `intel/cve-families.json` (15 CVEs, dated), 25 ports, 17 technologies |
| Docs | README, usage, 3 harness tutorials, harness notes, sample report, this handoff |

## 2. Validated vs not

**Validated on the host (this session, no Docker required):**
- `verify.ps1` — 15 pass / 0 fail / 5 skip; the 5 skips are all container-dependent
- `lint-playbooks.py` — 65 playbooks, 0 errors
- `check-config.py` — every `pentest.json` key and every `tools.yml` entry is consumed or structurally valid
- `kx` behaviour, exercised directly: empty scope → exit 2; `service:` scope entry allowed; file target list → exit 2; lab-mode gate + ledger record; intensity from config on **both** wrappers
- `kratos-state.py` — build / coverage / accounting / resume, on fixtures
- MCP server — initialize, tools/list, tools/call, framing, path-traversal rejection, stateful round-trip
- Playbook command lines — `bash -n` across every `docker exec` line in the newest playbooks

**Not validated — needs Docker and the image:**
- Anything that runs inside `kratos-tools`: every playbook command, `nuclei`, `arjun`, `playwright`, the jq pipelines against real specs
- Gateway scope enforcement, egress health, kill-switch behaviour
- MCP tools that shell out to `kx` against a live target (`kratos_exec`, `kratos_http`, `kratos_egress`)
- Image contents: `websocket-client`, `mitmproxy`, and the six tools in the plan's §10.4 are declared but unbuilt

**Historical, from the earlier machine (not re-verified here):**
- M2: live WireGuard tunnel, fail-closed kill-switch, tunneled DNS, nftables allowlists
- M3: plugin loads in OpenCode Desktop, 7 tools smoke-tested, dogfood run against `compassiloilo.ph`
- M4: adapters programmatically (65 skills per harness, rules content, idempotent AGENTS block)
- M6 live validation: never done — no SIEM/EDR in the lab, no phishing/C2 infrastructure

## 3. Run it

```powershell
.\kratos.ps1              # start (builds on first run) + health check
.\kratos.ps1 status       # docker · images · stack · egress · plugin · profile
.\kratos.ps1 state        # rebuild findings.json + graph.db
.\kratos.ps1 coverage     # in-scope entries never observed
.\kratos.ps1 resume       # everything a fresh session needs to continue
.\kratos.ps1 full         # on demand: build + switch to C2/phishing tooling
.\scripts\verify.ps1      # full harness (15 checks)
```

Linux/macOS: `./kratos`, `./scripts/verify.sh`.

MCP server: `python adapters/mcp/kratos_mcp.py` — see `adapters/mcp/README.md` for client config.

## 4. VPN key rotation (before any real client work)

The current `docker/secrets/wg0.conf` holds a **disposable** ProtonVPN key.
Before a real engagement:

1. Proton dashboard → Downloads → WireGuard → delete the current key → create a new one (dedicated IP recommended)
2. Save it as `docker/secrets/wg0.conf` (never paste keys into chat/commits)
3. `.\scripts\check-wg-conf.ps1` → CONFIG OK
4. `docker compose -f docker/compose.egress.yml up -d --force-recreate`
5. `.\scripts\egress-check.ps1` → EGRESS HEALTHY, new exit IP recorded as baseline

Rotating the key in the provider dashboard is what revokes the old one — deleting the file alone doesn't.

## 5. Environment notes

- **Windows**: Docker Desktop + WSL2 required; `.ps1` files must stay ASCII (PS 5.1 treats smart punctuation as string terminators); Cline runs commands through PowerShell
- **Linux**: native Docker; all `.sh` files are `755` in git; `verify.sh` uses `timeout` when available
- **macOS**: works incidentally; script parity is maintained but not validated
- Flat `docker/secrets/`, `docker/wordlists/`, `pentest.json`, `.pentest/` are gitignored
- **Python on Windows**: `python` on PATH may be the Microsoft Store stub (exit 9009). `verify.ps1` probes PATH and standard install locations; MCP client configs must point at a real interpreter

## 6. Known limitations

- **No image on this machine.** Docker daemon is not running and neither `kratos-tools:core-v1` nor `kratos-vpn-gateway:v1` exists, so every container-backed check SKIPs. Nothing in this handoff claims otherwise.
- Image is **16.5 GB** where built — next slimming levers: multi-stage Go build, in-layer cache cleanup, Playwright/Chromium as an optional layer
- **CVE intel decays.** `intel/cve-families.json` is dated 2026-11-23; refresh on schedule and on every advisory
- **31 `refused` rows remain** in playbooks by decision: DoS/availability, real third-party users, and client-defence destruction. They are hazard exclusions, not permission gates
- OSINT breadth is bounded by `docker/services.txt` (add domains deliberately; keep it tight)
- Reverse-shell/C2 callbacks need an operator-owned callback host; `service:<fqdn>` in `scope.txt` is the per-engagement mechanism
- MCP server has not been exercised by a real MCP client, only by direct JSON-RPC
- Cline skills are experimental (enable in Settings; slash-menu quirk possible)
- Freebuff: ad-funded prompt analysis — owner-accepted; revisit against NDAs

## 7. Next session TODO

1. **Build the stack** — `.\kratos.ps1` (Docker Desktop must be running). Then `verify.ps1` should go 20/0/0 and every SKIP disappears.
2. **Re-validate what is only host-proven** — run one playbook end to end (`vuln-sqli` or `vuln-api-spec`) and confirm the ledger records it.
3. **MCP client smoke** — wire `adapters/mcp` into one real client (Cline or OpenCode) and call `kratos_scope` + `kratos_state`.
4. **Refresh `intel/cve-families.json`** — check for advisories after 2026-11-23 before using `vuln-shell-cves`.
5. **Image slimming** — the 16.5 GB figure deserves the measurement recipe in the plan (§6 of the working notes).
6. **M6 live validation** — when the lab gains SIEM/EDR: `siem-evasion` detection matrix; phishing/C2 campaigns in the lab only.
7. **`compassiloilo.ph` re-check** — one gentle GET each for `.git/HEAD`, `.env` after the WAF block ages.
8. **Folder rename / git remote** — `Rename-Item ai-pentester kratos`; repo is local-only, add a private remote when ready.

## 8. Quick reference

| Need | Command |
|---|---|
| Status | `.\kratos.ps1 status` |
| Health | `.\scripts\verify.ps1` |
| Tunnel | `.\scripts\egress-check.ps1` |
| Scoped execution | `.\scripts\kx.ps1 "<command>"` |
| Engagement | `.\kratos.ps1 engagement <host-or-cidr>` |
| State rebuild | `.\kratos.ps1 state` |
| Coverage gaps | `.\kratos.ps1 coverage` |
| Resume a session | `.\kratos.ps1 resume` |
| Ledger | `.pentest\engagement\<slug>\ledger.jsonl` |
| MCP server | `python adapters/mcp/kratos_mcp.py` |
| Sync Cline/Freebuff | `.\scripts\sync-playbooks.ps1 -Target <workspace>` |
| Coverage matrix | `.\scripts\coverage-report.ps1` |
| Logs | `.\kratos.ps1 logs [gateway|tools]` |
