# Handoff — Kratos

Final state, what is actually validated, and what the next session should pick up.

---

## 1. Final state

| Area | Delivered |
|---|---|
| Playbooks | **56** across `_meta · recon(5) · web(19) · network(5) · ad(8) · cloud(4) · creds · c2-evasion(6) · phishing(3) · post-exploit(2) · report` — lint-clean |
| Sandbox | `kratos-tools:core-v1` (Kali, ~40 tools, 16.5 GB) + `kratos-vpn-gateway:v1` (41 MB) |
| Enforcement | `kx` wrapper (scope validation, base64 transport, egress gate, aggression guard), ps1 + sh |
| Harness | `scripts/verify.ps1` — **15/15** on the rebuilt image |
| OpenCode | plugin `kratos`: 7 tools, 3 commands, 3 agents, skills auto-registered |
| Cline + Freebuff | `sync-playbooks` adapters, `.clinerules`, `AGENTS.md`, tutorials |
| Intel / coverage | `coverage.md` (47 ATT&CK / 9 WSTG), 18 chains, 25 ports, 16 technologies |
| Docs | README, usage, 3 harness tutorials, harness notes, sample report, this handoff |
| UX | `.\kratos.ps1` one-liner; `full`/`core` profile switching on demand |

## 2. Validated vs not

**Validated end-to-end (on this machine):**
- M2: live WireGuard tunnel, fail-closed kill-switch, tunneled DNS, nftables scope + service allowlists, in-scope 200 / out-of-scope blocked
- M3: plugin loads in OpenCode Desktop; all 7 tools smoke-tested; dogfood engagement ran against `compassiloilo.ph`
- M4: adapters programmatically (48 skills per harness, rules content, idempotent AGENTS block)
- M5/M7: lint, coverage generation, harness

**Documented-only (by decision):**
- M6 live validation — lab has no SIEM/EDR; phishing/C2 infrastructure pending
- M4 manual skill-load check in Cline/Freebuff (skipped by owner; adapters verified programmatically)
- `compassiloilo.ph` `.git`/`.env` candidate paths — unverified; Sucuri blocked the egress IP and the re-check was deferred

## 3. Run it

```powershell
.\kratos.ps1              # start (builds on first run) + health check
.\kratos.ps1 status       # docker · images · stack · egress · plugin · profile
.\kratos.ps1 full         # on demand: build + switch to C2/phishing tooling
.\kratos.ps1 core         # switch back
.\scripts\verify.ps1      # full harness (15 checks)
```

Linux/macOS: `./kratos`, `./scripts/verify.sh`.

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

## 6. Known limitations

- Image is **16.5 GB** — next slimming lever is moving Playwright/Chromium to an optional layer or a slimmer base
- OSINT breadth is bounded by `docker/services.txt` (add domains deliberately; keep it tight)
- Reverse-shell/C2 callbacks need an operator-owned callback host (no inbound ports published by default)
- Cline skills are experimental (enable in Settings; slash-menu quirk possible)
- Freebuff: ad-funded prompt analysis — owner-accepted; revisit against NDAs

## 7. Next session TODO

1. **M6 live validation** — when the lab gains SIEM/EDR: run `siem-evasion` detection matrix; when phishing/C2 infra exists: build the full profile and validate campaigns in the lab
2. **`compassiloilo.ph` re-check** — one gentle GET each for `.git/HEAD`, `.env` after the WAF block ages; verify status/content-type before recording anything
3. **Image slimming** — optional layer for Playwright; re-verify after any image change
4. **Full profile** — `.\kratos.ps1 full` when C2/phishing tooling is needed
5. **Folder rename** — `Rename-Item ai-pentester kratos` after this session closes (nothing depends on the folder name)
6. **Git remote** — repo is local-only; add a private remote when ready

## 8. Quick reference

| Need | Command |
|---|---|
| Status | `.\kratos.ps1 status` |
| Health | `.\scripts\verify.ps1` |
| Tunnel | `.\scripts\egress-check.ps1` |
| Scoped execution | `.\scripts\kx.ps1 "<command>"` |
| Engagement | `.\kratos.ps1 engagement <host-or-cidr>` |
| Sync Cline/Freebuff | `.\scripts\sync-playbooks.ps1 -Target <workspace>` |
| Coverage | `.\scripts\coverage-report.ps1` |
| Logs | `.\kratos.ps1 logs [gateway|tools]` |
