---
name: recon-aggressive
description: "High-throughput reconnaissance: masscan full-range sweeps, active amass with permutations (alterx/puredns), AXFR attempts, vhost fuzzing, and cloud asset hunting. Aggressive intensity only; bounded by the aggression guard. Triggers: 'masscan', 'full port scan', 'aggressive recon', 'active enumeration', 'amass active', 'puredns', 'zone transfer', 'axfr', 'vhost fuzz', 'subdomain permutations', 'recon-aggressive'."
attack: [T1595, T1595.002]
cwe: [CWE-200]
wstg: [WSTG-INFO-04, WSTG-INFO-06]
last_reviewed: 2026-12-15
risk: high
intensity: [balanced, aggressive]
---

# Aggressive Reconnaissance

The loud phase: full-range port sweeps, active DNS enumeration, and vhost
discovery. Use only when the operator has accepted the traffic and the target's
capacity is understood. The aggression guard's ceiling and backoff apply.

## Preconditions

- Engagement initialized; target CIDRs/domains in `scope.txt`
- `recon-web` completed (live hosts, WAF/CDN classified — a WAF changes pacing)
- `engagement-conventions` read
- Aggressive traffic within the aggression guard ceiling; target in scope
- `kratos-tools` sandbox up; wordlists fetched

## Phases

### Phase 1 — Full-range port sweep (scope CIDRs only)

```bash
# host level: one PowerShell-safe line; scope CIDR required
docker exec kratos-tools bash -lc 'masscan 203.0.113.0/24 -p1-65535 --rate 2000 --wait 3 -oL /workspace/logs/recon-aggressive/masscan.txt'
```

Rates: `balanced` 2000 pps · `aggressive` 10000 pps. Never sweep the whole
internet or any address outside `scope.txt`. On a shared host, cap the rate.

### Phase 2 — Service fingerprint on discovered ports

```bash
docker exec kratos-tools bash -lc 'awk "/open/{print \$4}" /workspace/logs/recon-aggressive/masscan.txt | sort -u > /workspace/logs/recon-aggressive/ips.txt; nmap -iL /workspace/logs/recon-aggressive/ips.txt -Pn -sCV --open -T4 -oN /workspace/logs/recon-aggressive/services.txt'
```

### Phase 3 — Active DNS enumeration

```bash
docker exec kratos-tools bash -lc 'amass enum -active -d TARGET -brute -w /opt/wordlists/subdomains-5000.txt -o /workspace/logs/recon-aggressive/amass-active.txt'
docker exec kratos-tools bash -lc 'alterx -l /workspace/logs/recon-domain/subdomains.txt -o /workspace/logs/recon-aggressive/permutations.txt -silent'
docker exec kratos-tools bash -lc 'puredns resolve /workspace/logs/recon-aggressive/permutations.txt -r /workspace/logs/recon-aggressive/resolvers.txt -w /workspace/logs/recon-aggressive/resolved-perms.txt'
```

Populate `resolvers.txt` from the provider's public resolver list; never point
puredns at an unvetted resolver.

### Phase 4 — Zone transfer attempts

```bash
docker exec kratos-tools bash -lc 'for ns in $(dig +short NS TARGET); do echo "== $ns"; dig AXFR TARGET @$ns | head -20; done | tee /workspace/logs/recon-aggressive/axfr.txt'
```

A successful AXFR is a finding; capture the first records as proof, not the
full zone.

### Phase 5 — Vhost fuzzing

```bash
docker exec kratos-tools bash -lc 'ffuf -w /opt/wordlists/subdomains-5000.txt -H "Host: FUZZ.TARGET" -u https://TARGET/ -mc 200,301,302,401,403 -fs 0 -t 40 -rate 80 -o /workspace/logs/recon-aggressive/vhosts.json -of json -s'
```

### Phase 6 — Cloud asset hunting

```bash
docker exec kratos-tools bash -lc 'cloud_enum -k TARGET 2>&1 | tee /workspace/logs/recon-aggressive/cloud-assets.txt'
```

Public bucket/app findings are report material; accessing contents is in scope.

### Guard and stop conditions

- Stop on any sustained 5xx/timeout spike and let the guard's backoff settle
- Re-check scope before each masscan/nmap invocation; merge new hosts into `scope.txt` deliberately
- If the WAF begins blocking (000 timeouts), stop and record — this happened on a real engagement at 60 rps

## Expected output

- `masscan.txt`, `services.txt`, `amass-active.txt`, `resolved-perms.txt`
- `axfr.txt` (attempt result), `vhosts.json`, `cloud-assets.txt`
- New live hosts appended to `scope.txt` after operator review

## Evidence

Artifacts under `/workspace/logs/recon-aggressive/`; notable findings promoted
to `evidence/` with the confirming output.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Scanning a host outside the declared CIDRs | stop | never |
| Accessing a discovered cloud bucket | `cloud-aws` | in scope + blast radius noted |
| Exploiting a service found by nmap | matching `vuln-*` / `net-protocol-attacks` | normal gate rules |

## Next phase

- → `recon-web` on newly discovered hosts
- → `net-protocol-attacks` / web playbooks by service
- → `report-generation`

## Definition of done

- [ ] Full-range/tuned sweeps, AXFR/vhost/permutation/cloud hunt results saved with in-scope filtering.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Aggressive intensity only and bounded by the aggression guard; permutations may touch third-party resolvers; no DoS.

## References

- masscan: https://github.com/robertdavidgraham/masscan
- amass: https://owasp.org/www-project-amass/
- puredns: https://github.com/d3mondev/puredns
- alterx: https://github.com/projectdiscovery/alterx
- red-book Reconnaissance (further reading, not copied): https://red.infiltr8.io/redbook/redteam/recon/
