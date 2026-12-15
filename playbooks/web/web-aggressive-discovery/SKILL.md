---
name: web-aggressive-discovery
description: "High-throughput content and surface discovery: recursive feroxbuster with extension fuzzing, full-tag nuclei with OOB, mass dalfox, arjun parameter discovery, kiterunner API brute, and vhost fuzzing — parameterized by intensity and bounded by the aggression guard. Triggers: 'aggressive discovery', 'content discovery', 'directory brute', 'feroxbuster', 'ffuf', 'nuclei full', 'dalfox mass', 'arjun', 'kiterunner', 'vhost fuzz', 'web-aggressive'."
attack: [T1595]
cwe: [CWE-200, CWE-538]
wstg: [WSTG-INFO-04, WSTG-INFO-06]
last_reviewed: 2026-12-15
risk: medium
intensity: [balanced, aggressive]
---

# Aggressive Web Discovery

The loud, fast surface-mapping pass. Everything here is bounded by the
aggression guard (rate ceiling + auto-backoff); a 5xx spike stops the run. Use
after `recon-web` has classified the WAF/CDN so the pacing is deliberate.

## Preconditions

- Engagement initialized; target in `scope.txt`
- `recon-web` completed (live hosts, fingerprinted, WAF/CDN classified)
- `engagement-conventions` read
- Wordlists present (`./scripts/fetch-wordlists.sh` / `.ps1`)
- `kratos-tools` sandbox up; operator accepts aggressive traffic

## Phases

### Phase 1 — Recursive content discovery

```bash
# host level: one PowerShell-safe line
docker exec kratos-tools bash -lc 'feroxbuster -u https://TARGET -w /opt/wordlists/raft-medium-directories.txt --depth 2 -t 50 -x php,asp,aspx,jsp,json,bak,zip,sql -o /workspace/logs/web-aggressive-discovery/ferox.txt'
```

Intensity: `-t 10` (stealth-ish), `-t 50` (balanced), `-t 200` (aggressive).
Stop on repeated 5xx; report it.

### Phase 2 — Full-tag nuclei with OOB

```bash
docker exec kratos-tools bash -lc 'nuclei -l /workspace/logs/recon-web/live-urls.txt -tags cve,exposure,misconfig,takeover,default-login -severity critical,high,medium -c 25 -o /workspace/logs/web-aggressive-discovery/nuclei.txt'
```

Add `-iserver`/`-interactsh-url` with the engagement's OOB endpoint for blind
templates; without one, run the non-OOB tags only.

### Phase 3 — Mass XSS and parameter discovery

```bash
docker exec kratos-tools bash -lc 'dalfox file /workspace/logs/recon-web/live-urls.txt --silence --output /workspace/logs/web-aggressive-discovery/dalfox.txt'
docker exec kratos-tools bash -lc 'arjun -i /workspace/logs/recon-web/live-urls.txt -oJ /workspace/logs/web-aggressive-discovery/arjun.json'
```

### Phase 4 — API brute and vhost fuzz

```bash
docker exec kratos-tools bash -lc 'ffuf -w /workspace/logs/web-aggressive-discovery/arjun.json -u https://TARGET/FUZZ -mc 200,201,204,301,302,401,403 -t 50 -o /workspace/logs/web-aggressive-discovery/paths.json -of json'
docker exec kratos-tools bash -lc 'ffuf -w /opt/wordlists/subdomains-5000.txt -H "Host: FUZZ.TARGET" -u https://TARGET/ -mc 200,301,302,401,403 -t 50 -fs 0 -o /workspace/logs/web-aggressive-discovery/vhosts.json -of json'
```

`kiterunner` (if present in the image) targets API seeds:
`kr scan https://TARGET -w /opt/wordlists/raft-large-directories.txt` is
**not** its intended wordlist — use an API-specific seed list if the operator
provides one; otherwise skip and note it.

### Phase 5 — Triage

Sort findings into: exposed admin/API paths, backup/config files, new
parameters (feed the vuln playbooks), WAF-block patterns (feed `waf-bypass`),
and vhosts (scope check before any follow-up).

### Intensity and guard

| Setting | balanced | aggressive |
|---|---|---|
| feroxbuster threads | 50 | 200 |
| nuclei concurrency | 25 | 75 |
| dalfox workers | default | `--workers 30` |
| stop condition | any sustained 5xx | any sustained 5xx |

`stealth` is intentionally unsupported here — use `recon-web` for quiet passes.

## Expected output

- `ferox.txt`, `nuclei.txt`, `dalfox.txt`, `arjun.json`, `paths.json`, `vhosts.json`
- A triage table of high-value paths and parameters

## Evidence

Artifacts under `/workspace/logs/web-aggressive-discovery/`; findings promoted
to `evidence/` only when a vuln playbook confirms them.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Testing discovered paths for vulnerabilities | matching `vuln-*` playbook | normal gate rules |
| Brute-forcing authentication from findings | `cred-bruteforce` | in scope + blast radius noted |
| Vhosts outside scope | stop | never touch out-of-scope vhosts |

## Next phase

- → `vuln-*` playbooks against confirmed high-value paths
- → `waf-bypass` when responses show filtering
- → `report-generation`

## Definition of done

- [ ] Recursive content/parameter/vhost/API discovery run with bounded tools; in-scope filtered results saved.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Aggressive intensity only, bounded by the aggression guard; wordlists create noise/SPA catch-alls; third-party WAF/CDN infra out of scope.

## References

- feroxbuster: https://github.com/epi052/feroxbuster
- nuclei: https://github.com/projectdiscovery/nuclei
- dalfox: https://github.com/hahwul/dalfox
- arjun: https://github.com/s0md3v/Arjun
- ffuf: https://github.com/ffuf/ffuf
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
