---
name: opsec-egress
description: "Operate and verify the engagement egress layer: profile selection (WireGuard/ProtonVPN vs proxychains vs direct), tunnel and DNS leak checks, tool behavior under each profile, service allowlist, fingerprint hygiene, and the account-rotation workflow. Read before the first active phase of any engagement. Triggers: 'egress', 'opsec', 'proxychains', 'vpn', 'wireguard', 'protonvpn', 'tunnel check', 'dns leak', 'egress ip', 'rotation', 'opsec-egress'."
attack: [T1090]
cwe: [CWE-200]
last_reviewed: 2026-12-15
risk: medium
intensity: [stealth, balanced, aggressive]
---

# OPSEC Egress

All target-touching traffic leaves through the engagement egress layer. This
playbook covers choosing the profile, proving the tunnel is healthy, and
understanding how tools behave under each mode. It is the operational
companion to the gateway and `kx` wrapper.

## Preconditions

- Engagement initialized; `.pentest/engagement/<slug>/` exists
- `pentest.json` has an `egress` block (default: wireguard)
- Requires the `kratos-tools` container and gateway (M2)
- Operator has supplied the WireGuard config (`docker/secrets/wg0.conf`)

## Phases

### Phase 1 — Select the profile

| Profile | Use when | Trade-offs |
|---|---|---|
| `wireguard` / `protonvpn` | default for all client work; full tool compatibility | needs a config; dedicated IP recommended |
| `proxychains` | targeted web work through a specific SOCKS chain | TCP only: no masscan, nmap must use `-sT`; `kx` rewrites flags and blocks masscan |
| `direct` | lab-only, explicit opt-in | never for client engagements |

`kx` enforces the profile; do not bypass it. The gateway applies a
deny-by-default kill-switch, so a dead tunnel blocks traffic rather than
leaking from the host IP.

### Phase 2 — Pre-flight verification

```bash
# host-level: one PowerShell-safe line
.\scripts\egress-check.ps1
```

Expected: `EGRESS HEALTHY` with the tunnel exit IP. The check verifies:

1. Gateway container running
2. WireGuard handshake freshness (fails if stale beyond 300s)
3. Egress IP reachable **through** the tunnel
4. DNS resolution works inside the sandbox
5. Egress IP baseline matches (flags account/IP rotation)

The exit IP is stamped into `metadata.json` (`egress.verified_ip`) so the
report documents exactly where traffic originated.

### Phase 3 — Tool behavior under each profile

- **Raw-socket tools** (masscan, nmap SYN scans) require the VPN gateway mode.
  Under `proxychains` they are impossible — `kx` refuses masscan and rewrites
  `nmap -sS` to `-sT -Pn`.
- **DNS** always resolves through the tunnel; the gateway only permits port 53
  on the `wg0` interface.
- **Service allowlist** (`docker/services.txt`): OSINT and egress-verification
  services are reachable even though they are not engagement targets (crt.sh,
  GitHub, ifconfig.me, …). Everything else is limited to the engagement scope.
  Extend the list deliberately, never to "make something work".

### Phase 4 — Fingerprint hygiene

- Default tool user-agents and banners scream "scanner": set a realistic UA for
  web tooling (`-H "User-Agent: …"` on curl/ffuf requests; `nuclei -H`).
- Version-revealing headers from nmap/niche scanners are part of the traffic
  profile — under `stealth`, prefer paced `-T2` and fewer probing scripts.
- TLS fingerprint matters for advanced WAFs; note it as a limitation rather
  than claiming invisibility.

### Phase 5 — Rotation (subscription expiry / account change)

When the tunnel breaks or the account changes:

```bash
# 1) validate the new config (never prints keys)
.\scripts\check-wg-conf.ps1
# 2) recreate the stack so the gateway reads the new config
docker compose -f docker/compose.egress.yml up -d --force-recreate
# 3) verify + record the new baseline
.\scripts\egress-check.ps1
```

Until step 3 succeeds, `kx` exits 3 and no target-touching command runs.
Regenerate the key in the provider dashboard if it was ever exposed; deleting
the file alone does not revoke it.

### Phase 6 — Pacing under stealth

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| request rate | 1 rps + jitter | ~10 rps | aggression-guard ceiling |
| scan timing | `-T2` | `-T4` | `-T5` |
| concurrency | low | medium | high |

## Expected output

- `EGRESS HEALTHY` with exit IP recorded in `metadata.json`
- No DNS leaks (resolution fails if the tunnel is down)
- Out-of-scope destinations unreachable — prove it once per engagement

## Evidence

Record the egress check output under
`.pentest/engagement/<slug>/logs/opsec-egress/` for the report appendix
(origin infrastructure documentation).

## Next phase

- → `recon-domain` / `recon-web` (first active phases)
- → `waf-bypass` (M5) when filtering blocks payloads

## Definition of done

- [ ] Profile selected, tunnel/DNS/IP checks recorded, allowlist verified, egress evidence saved in metadata.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- VPN/proxy cannot hide authorized traffic from client logging; egress health depends on the external tunnel; third-party hosts excluded.

## References

- WireGuard: https://www.wireguard.com/
- proxychains-ng: https://github.com/rofl0r/proxychains-ng
- ProtonVPN WireGuard configs: https://protonvpn.com/support/wireguard-configurations/
- red-book Red-Teaming (further reading, not copied): https://red.infiltr8.io/redbook/redteam/recon/
