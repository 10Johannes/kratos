# Handoff — Kratos

Final state, what is actually validated, and what the next session should pick up.

Last updated: 2026-11-23, branch `doctrine/flat-authority`.

---

## 1. Final state

| Area | Delivered |
|---|---|
| Playbooks | **70** across `_meta · recon(5) · web(32) · network(5) · ad(8) · cloud(4) · creds · c2-evasion(6) · phishing(3) · post-exploit(2) · report` — lint-clean |
| Doctrine | flat authority: scope + law are the boundary; PoC is the default proof, not a ceiling; reversible continuation replaces approval gates, irreversible actions take one confirmation and a disposition authority; unbounded DoS excluded, bounded fault injection in scope |
| Exploit chains | `C-xx` entries are first-class: parser (`kind`/`members`/`rung`), **Attack chains** report section with constituents, chain retest with `broken_at`, `E0-negative` under untested/negative. `playbooks/_meta/exploit-chains/` holds 46 templates, the E0–E3 ladder and the per-family artifact gate |
| Sandbox | `kratos-tools:core-v1` (Kali, **32 tools verified runnable**, **8.83 GB**) + `kratos-vpn-gateway:v1` (41.2 MB) |
| Enforcement | `kx` (scope validation with deny-first `!host:` / `!ip:` / `!cidr:` exclusions and bare-hostname refusal, base64 transport, egress gate, aggression guard, two-class destructive precondition: exit 4 / exit 7; stop-condition gate for pause and the
  engagement window: exit 8; auth profiles via `KRATOS_AUTH`), ps1 + sh |
| Ledger | `.pentest/engagement/<slug>/ledger.jsonl` — every exec and every bypass, with scope/egress flags |
| State model | `scripts/kratos-state.py` → `findings.json` + `graph.db` (assets, scope coverage, runs) |
| C2 sessions | `scripts/c2-session.py` + `sessions.json`; `kx` refuses new C2 actions while a session is open (exit 5) |
| Traffic capture | **not implemented** — mitmproxy is in the image, but per-command wiring proved unstable (see limitations) |
| Report | `scripts/kratos-report.py`, `kratos.ps1 report`, MCP `kratos_report` — works in any harness |
| MCP | `adapters/mcp/kratos_mcp.py` — stdio server, 12 tools, untrusted-output framing |
| Harness | `scripts/verify.ps1` — 59 checks: **59 pass / 0 fail / 0 skip** |
| OpenCode | plugin `kratos`: 7 tools, 3 commands, 3 agents, skills auto-registered |
| Cline + Freebuff | `sync-playbooks` adapters, `.clinerules`, `AGENTS.md`, tutorials |
| Intel / coverage | `coverage.md` (48 ATT&CK / 24 WSTG), 18 chains, `intel/cve-families.json` (15 CVEs, dated), 25 ports, 17 technologies |
| Docs | README, usage, 3 harness tutorials, harness notes, sample report, this handoff |

## 2. Validated vs not

**Validated end to end (this machine, images built, stack running):**
- `verify.ps1` — **59 pass / 0 fail / 0 skip**, including live gateway enforcement (in-scope `200`, out-of-scope `000`, excluded `000`), the exclusion matrix on both wrappers, and the kill-switch (no config / dead peer: gateway up, deny-by-default, egress dark)
- Egress — WireGuard handshake fresh, exit IP `149.40.62.107`, DNS resolved through the tunnel
- `check-tools.py` — 32 tools verified runnable inside the image, 0 required missing
- **First engagement run through the full path** — OWASP Juice Shop as a lab target on loopback inside the gateway namespace (never traverses egress), `vuln-sqli` found a pre-auth login bypass: `401` → `200` with an admin JWT; evidence package, `findings.md`, `ledger.jsonl` (2 runs) and `graph.db`/`findings.json` all populated
- **MCP driven by a real client** — OpenCode connected to `adapters/mcp`, `kratos_state` / `kratos_assets` / `kratos_ledger` returned nonce-framed results
- **OOB harness end to end (live)** — `interactsh-client` registered through `kx` against
  `oast.pro`, a real HTTP interaction arrived carrying the engagement marker (recorded as `http`,
  `tagged: true`), and `ingest` wrote `evidence/oob/oob.jsonl` (30 interactions, 1 tagged) in a
  throwaway `oob-lab` engagement. Notes from the run: the client needs `-duc -s oast.pro` (its
  version check and server rotation time out behind the allowlist), and the gateway resolves
  `service:` entries at sync time while the provider round-robins A records, so the first sync can
  admit only one of the collector's two addresses — a second `kx` call (which re-syncs) converges.
  A marker in the host label is only proof when the *target* does the lookup; our own resolver can
  answer the wildcard from cache and register nothing, so HTTP callbacks carry the marker in the path.
- `lint-playbooks.py` — 70 playbooks, 0 errors
- `check-config.py` — every `pentest.json` key and every `tools.yml` entry is consumed or structurally valid
- `check-refs.py` — 222 playbook cross-references resolve
- `kx` behaviour, exercised directly: empty scope → exit 2; `service:` scope entry allowed; file target list → exit 2; lab-mode gate + ledger record; intensity from config on **both** wrappers
- `kratos-state.py` — build / coverage / accounting / resume, on the real engagement

**Not yet validated:**
- A second, different class end to end (the SQLi path proved the loop; injection classes share it)
- `vuln-shell-cves` against a live host, and `intel/cve-families.json` freshness after 2026-11-23
- Traffic capture and the `full` profile (see §6)

**Historical, from the earlier machine (not re-verified here):**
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
.\scripts\verify.ps1      # full harness (41 checks)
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

- **Gateway scripts are baked into the image.** `scope-sync.sh` is `COPY`d, not mounted, so a change
  to it only takes effect after `docker compose -f docker/compose.egress.yml build vpn-gateway`
  and a recreate (`up -d --force-recreate`). This is how the exclusion sets reached the live stack.

## 6. Known limitations

- **Image built and measured.** `kratos-tools:core-v1` is **8.83 GB** (6.18 GB install layer + ~2.6 GB Kali base), down from 16.5 GB. Remaining lever: Playwright/Chromium as an optional layer.
- **CVE intel decays.** `intel/cve-families.json` is dated 2026-11-23; refresh on schedule and on every advisory
- **31 `refused` rows remain** in playbooks by decision: DoS/availability, real third-party users, and client-defence destruction. They are hazard exclusions, not permission gates
- OSINT breadth is bounded by `docker/services.txt` (add domains deliberately; keep it tight)
- Reverse-shell/C2 callbacks need an operator-owned callback host; `service:<fqdn>` in `scope.txt` is the per-engagement mechanism
- **Traffic capture is not wired.** mitmproxy is installed and a persistent daemon captured flows correctly once, but the lifecycle is not safe: a daemon started for one engagement writes into that engagement's directory, keeps running after the directory is deleted, and a `docker exec`-started process dies with the session. Four wiring attempts failed (stale daemon, wrong engagement, dead capture, a request hanging for 5 minutes); the code was reverted rather than shipped. Evidence still relies on `tee`/`-o` per command.
- **No token budgets.** Turn budgets exist (`budgets.max_commands` in `pentest.json` → `kx` exit 6;
  `budgets.max_mcp_calls` per MCP session), but neither layer can see model token usage —
  `accounting` counts commands and duration, not spend.
- **Tool output parsers cover ten formats.** `kratos_parsers.py` handles nmap XML/text, nuclei
  JSONL, httpx JSONL/text, ffuf JSON, masscan JSON/list, testssl JSON, nikto text, feroxbuster
  JSONL/table and katana JSONL; anything else still falls back to the generic URL/host scan.
- MCP server is exercised by OpenCode; other clients (Cline, Claude Code) remain untested
- **Full profile not built** — sliver/metasploit/set/gophish/evilginx3 live only in `full-v1`, so the C2 playbooks are not executable here; the session/teardown harness is tool-agnostic and enforced already
- **C2 session establishment untested** — needs a listener on operator-owned infrastructure; the loopback lab proved the harness, not a real callback path
- Cline skills are experimental (enable in Settings; slash-menu quirk possible)
- Freebuff: ad-funded prompt analysis — owner-accepted; revisit against NDAs

## 7. Next session TODO

0. **Read the two new rule sections in `AGENTS.md`** — `## Refusals` (absolute, not negotiable in
   chat) and `## Next-step contract` (four-part message at decision points; routine in-scope work
   still runs without asking). A resumed session that skips them will behave like the old one.
   Chain work now has a home: `playbooks/_meta/exploit-chains/SKILL.md` (46 templates, tier order,
   artifact gate) and the `C-xx` format in `engagement-conventions`.
1. ~~**Build the stack**~~ — done: images built, stack running, `verify.ps1` **27/0/0**, egress healthy.
2. ~~**First real validation**~~ — done: Juice Shop lab target, `vuln-sqli` pre-auth bypass, evidence + ledger + state all recorded.
3. ~~**MCP client smoke**~~ — done: OpenCode connects and calls the kratos tools.
4. **Refresh `intel/cve-families.json`** — check for advisories after 2026-11-23 before using `vuln-shell-cves`.
5. **Further slimming (optional)** — 8.83 GB now (was 16.5). Remaining lever: Playwright/Chromium as an optional layer, ~1.2–2.2 GB.
6. **M6 live validation** — when the lab gains SIEM/EDR: `siem-evasion` detection matrix; phishing/C2 campaigns in the lab only.
7. **Rotate the VPN key** — the current `wg0.conf` is the disposable key; rotate before any client work (§4).
8. **`compassiloilo.ph` re-check** — one gentle GET each for `.git/HEAD`, `.env` after the WAF block ages.
9. **Folder rename / git remote** — done in part: history is pushed to the private remote `origin`
   (`https://github.com/10Johannes/kratos.git`), `master` tracks `origin/master`, and `.pentest/` stays
   out of the push. Remaining: `Rename-Item ai-pentester kratos` — Windows refuses the move while this
   folder is open, so run it with the editor closed and reopen the workspace at `Documents\kratos`.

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
