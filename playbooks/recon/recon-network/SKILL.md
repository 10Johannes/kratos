---
name: recon-network
description: "Active host and port reconnaissance across in-scope IP ranges: host discovery with nmap -sn, staged port scanning (top-100 first, then the full range on live hosts, with masscan available for the aggressive sweep), and service/version detection with nmap -sCV using the default script category only. Produces the live-host, open-port, and service inventory later phases build on. Triggers: 'network recon', 'host discovery', 'ping sweep', 'port scan', 'port scanning', 'nmap', 'masscan', 'service detection', 'version detection', 'recon-network'."
attack: [T1595]
cwe: [CWE-200]
wstg: [WSTG-INFO-02, WSTG-INFO-04]
last_reviewed: 2026-12-15
risk: low
intensity: [stealth, balanced, aggressive]
---

# Network Reconnaissance — Host & Port Discovery

Active discovery across the in-scope IP ranges: which hosts are alive, which
ports are open, and which services and versions answer behind them. This is
the entry point whenever scope contains CIDR ranges or IP lists, and its
output feeds `recon-web` for every live web service.

Not covered: passive domain enumeration (`recon-domain`), web-layer
fingerprinting (`recon-web`), and exploitation of anything found here —
service findings are recorded, never attacked, in this playbook (the web and
network vuln playbooks own that, M5+).

Execution host: all commands run inside the `kratos-tools` container; nmap and
masscan rely on the container's raw-socket privileges (M2 provides them).

## Preconditions

- Engagement initialized via `engagement-start` — `.pentest/engagement/<target-slug>/` exists; `<engagement_id>` is in `metadata.json`
- `engagement-conventions` read — intensity profiles, aggression guard, evidence rules
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)
- `scope.txt` respected: scan ONLY the `cidr:` and `ip:` entries; never the resolved IPs of out-of-scope infrastructure flagged by `recon-domain`; never a range "next to" scope
- Commands below are written at balanced intensity; substitute flags per the Phase 4 table

## Phases

### Phase 1 — Host discovery

Build the target list from scope, then ping-sweep it.

```bash
# host level: ONE PowerShell-safe line per command; outer quotes always single
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/recon-network'
docker exec kratos-tools bash -lc '(grep "^cidr:" /workspace/scope.txt | cut -d ":" -f 2; grep "^ip:" /workspace/scope.txt | cut -d ":" -f 2) | sort -u | tee /workspace/logs/recon-network/scope-targets.txt'
```

Verify `scope-targets.txt` is non-empty and matches `scope.txt` line for line
(adjust the `cut` if the scope file uses a different separator) before
continuing.

```bash
docker exec kratos-tools bash -lc 'nmap -sn -T4 -iL /workspace/logs/recon-network/scope-targets.txt -oN /workspace/logs/recon-network/host-sweep.txt -oG /workspace/logs/recon-network/host-sweep.gnmap'
docker exec kratos-tools bash -lc 'grep "Status: Up" /workspace/logs/recon-network/host-sweep.gnmap | cut -d " " -f 2 | tee /workspace/logs/recon-network/live-hosts.txt'
```

`-sn` never scans ports. Interpretation: hosts that drop ICMP may show as
down — the port scans are the authority, so re-check any host the client
explicitly declared alive before writing it off.

### Phase 2 — Staged port scanning

Stage A — top-100 ports across live hosts (minutes, finds the common
services, lets `recon-web` start early):

```bash
docker exec kratos-tools bash -lc 'nmap --top-ports 100 -T4 -iL /workspace/logs/recon-network/live-hosts.txt -oN /workspace/logs/recon-network/top100.txt -oG /workspace/logs/recon-network/top100.gnmap'
```

Stage B — full 65535-port range on live hosts:

```bash
docker exec kratos-tools bash -lc 'nmap -p- -T4 -iL /workspace/logs/recon-network/live-hosts.txt -oN /workspace/logs/recon-network/allports.txt -oG /workspace/logs/recon-network/allports.gnmap'
```

Aggressive alternative for Stage B — masscan at a controlled rate (raw SYN
packets; requires raw sockets; the rate is hard-capped by the aggression
guard):

```bash
docker exec kratos-tools bash -lc 'masscan -p- --rate 1000 -iL /workspace/logs/recon-network/live-hosts.txt -oL /workspace/logs/recon-network/masscan-allports.txt'
```

```bash
# normalize masscan output into host:port lines for review (nmap stays the Phase 3 engine)
docker exec kratos-tools bash -lc 'while read -r st proto port ip rest; do if [ "$st" = "open" ]; then echo "$ip:$port"; fi; done < /workspace/logs/recon-network/masscan-allports.txt | sort -u | tee /workspace/logs/recon-network/masscan-hostports.txt'
```

Staging rationale: the full sweep exists to find the odd high ports (admin
panels, dev services) that the top-100 pass cannot see.

### Phase 3 — Service and version detection

Build the union of open TCP/UDP ports found in Phase 2, then interrogate the
services on them:

```bash
docker exec kratos-tools bash -lc 'grep -oE "[0-9]+/open/(tcp|udp)" /workspace/logs/recon-network/allports.gnmap | cut -d "/" -f 1 | sort -un | paste -sd, - | tee /workspace/logs/recon-network/open-ports-union.txt'
```

```bash
# if Stage B used masscan, derive the union from the normalized list instead
docker exec kratos-tools bash -lc 'cut -d ":" -f 2 /workspace/logs/recon-network/masscan-hostports.txt | sort -un | paste -sd, - | tee /workspace/logs/recon-network/open-ports-union.txt'
```

```bash
docker exec kratos-tools bash -lc 'nmap -sCV -p $(cat /workspace/logs/recon-network/open-ports-union.txt) -T4 -iL /workspace/logs/recon-network/live-hosts.txt -oN /workspace/logs/recon-network/versions.txt -oG /workspace/logs/recon-network/versions.gnmap'
```

Rules for this phase:

- `-sC` runs the **default** script category only — vulnerability and exploit script categories are M5 and never run here
- `-sV` probes are the noisiest part of this playbook and also the source of the report's service inventory — record product/version lines verbatim
- Optional at balanced and above: a slow UDP top-50 sweep when scope includes UDP-relevant hosts:

```bash
docker exec kratos-tools bash -lc 'nmap -sU --top-ports 50 -T4 -iL /workspace/logs/recon-network/live-hosts.txt -oN /workspace/logs/recon-network/udp-top50.txt'
```

### Phase 4 — Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| nmap timing | `-T2 --max-rate 1` | `-T3 --max-rate 5` | `-T4 --max-rate 20` |
| host discovery | `-sn -T2` | `-sn -T3` | `-sn -T4` |
| full-range engine | `nmap -p- -T2` | `nmap -p- -T3` | masscan `--rate 2000` (or `nmap -p- -T4`) |
| masscan rate | refused - use nmap -sT | `--rate 500` | `--rate 2000` baseline, capped by the aggression guard |
| service scripts | `-sCV`, default category — identical at every profile (vuln scripts are M5) |

Notes:

- `-T4` removes retransmission delays: on slow or filtered links it can *miss*
  open ports. When both speed and accuracy matter, use masscan for the sweep
  and keep the `-sCV` pass at `-T3`
- masscan sends raw SYN packets at line rate — only ever against
  `live-hosts.txt`, which itself came from `scope.txt`
- The aggression guard's auto-backoff applies at every profile and cannot be
  disabled by this playbook

## Expected output

- Artifacts: `scope-targets.txt`, `live-hosts.txt`, `top100.*`, `allports.*` (or `masscan-allports.txt` + `masscan-hostports.txt`), `open-ports-union.txt`, `versions.*`, `udp-top50.txt`
- `versions.txt` reads like `22/tcp open ssh OpenSSH 8.9p1` — that line set is the engagement's service inventory
- Common failure modes: everything filtered (firewall drop policy — record it; do not raise rates on your own); masscan permission errors (container must run privileged); empty `scope-targets.txt` (scope.txt format mismatch — fix the parsing, never widen scope manually)

## Evidence

Everything is already saved under `/workspace/logs/recon-network/` (readable
`-oN` plus greppable `-oG` per phase). Notable discoveries — an admin
interface on a high port, an internet-reachable management service, a service
version matching a known-vulnerable release — each get
`evidence/recon-network-<slug>/`:

- `nmap.log` — the relevant raw scan output (excerpt or standalone re-run)
- `README.md` — the exact command line plus one paragraph of interpretation

Append each to `findings.md` per the conventions playbook (info severity
here; the vuln playbooks own anything higher).

## Next phase

- → `recon-web` — for every live host with a web-bearing port (80/443/8080/8443 and friends)
- → web / network vuln playbooks (M5+) once a surface is chosen
- → `report-generation` at engagement end

## Definition of done

- [ ] Live hosts and open ports/services (nmap -sCV) saved; staged scan complete per intensity with profile rate flags.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Firewalls may hide/filter ports and versions; UDP/ICMP often blocked; scans trigger IDS; full-range only where pacing allows.

## References

- nmap man page: https://nmap.org/man/
- masscan: https://github.com/robertdavidgraham/masscan
- MITRE ATT&CK T1595 (Active Scanning): https://attack.mitre.org/techniques/T1595/
- OWASP WSTG (further reading): https://owasp.org/www-project-web-security-testing-guide/
- red-book (further reading only, not copied): https://red.infiltr8.io/redbook/
