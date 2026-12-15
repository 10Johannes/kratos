---
name: net-protocol-attacks
description: "Service-level testing for SMB, LDAP, RDP, SSH, DNS, and SMTP: banner and policy discovery, anonymous/null-session checks, signing requirements, safe enumeration, and known-issue checks without exploitation. Triggers: 'smb', 'ldap', 'rdp', 'smtp', 'dns enumeration', 'null session', 'anonymous bind', 'smb signing', 'zone transfer', 'axfr', 'service enumeration', 'net-protocol'."
attack: [T1021, T1087]
cwe: [CWE-306, CWE-319, CWE-284]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Network Protocol Testing

Per-protocol checks that are safe by construction: banner and policy discovery,
anonymous-access checks, and enumeration. Exploitation is deliberately absent —
each finding routes to the playbook that owns it, behind a gate.

## Preconditions

- Engagement initialized; the service's host/port is in `scope.txt`
- Authenticated checks in scope (if any account is used)
- `kratos-tools` sandbox available

## Phases

### Phase 1 — Identify what is speaking

```bash
# host level: one PowerShell-safe line per command
docker exec kratos-tools bash -lc 'nmap -Pn -sV -p 22,53,88,139,389,445,465,587,636,3389,5985 TARGETHOST -oN /workspace/logs/net-protocol-attacks/services.txt'
```

Confirm product/version strings before running any protocol-specific check.

### Phase 2 — SMB (445/139)

```bash
docker exec kratos-tools bash -lc 'nxc smb TARGETHOST --shares -u "" -p "" 2>&1 | tee /workspace/logs/net-protocol-attacks/smb-null.txt'
docker exec kratos-tools bash -lc 'nxc smb TARGETHOST 2>&1 | tee /workspace/logs/net-protocol-attacks/smb-info.txt'
```

Check: signing required, null-session share listing, guest access, SMBv1
presence. Null-session share **listing** is the PoC; opening shares is in scope.

### Phase 3 — LDAP (389/636)

```bash
docker exec kratos-tools bash -lc 'nxc ldap TARGETHOST -u "" -p "" 2>&1 | tee /workspace/logs/net-protocol-attacks/ldap-anon.txt'
```

Check anonymous bind, rootDSE readability, and whether directory enumeration is
possible anonymously. Do not dump the directory — note feasibility only.

### Phase 4 — DNS (53)

```bash
docker exec kratos-tools bash -lc 'dig @TARGETHOST AXFR TARGETDOMAIN 2>&1 | tee /workspace/logs/net-protocol-attacks/dns-axfr.txt'
```

A successful zone transfer is a finding; capture the first records as proof,
not the whole zone dump. Also note recursion behaviour for the report.

### Phase 5 — SMTP (25/465/587)

```bash
docker exec kratos-tools bash -lc 'printf "EHLO kratos.invalid\r\nVRFY postmaster\r\nQUIT\r\n" | timeout 10 openssl s_client -quiet -connect TARGETHOST:587 -starttls smtp 2>/dev/null | tee /workspace/logs/net-protocol-attacks/smtp-probe.txt'
```

Check STARTTLS availability, banner information, and whether VRFY/EXPN leak
addresses. Never send mail.

### Phase 6 — RDP / WinRM exposure (3389 / 5985-5986)

```bash
docker exec kratos-tools bash -lc 'nmap -Pn -p 3389 --script rdp-enum-encryption,rdp-ntlm-info TARGETHOST -oN /workspace/logs/net-protocol-attacks/rdp.txt'
```

Report NLA/encryption posture and NTLM info disclosure. Authentication attempts
belong to `cred-bruteforce`.

## Expected output

- `services.txt` — confirmed services and versions
- Per-protocol evidence in `logs/net-protocol-attacks/`
- Findings for: null sessions, anonymous binds, missing signing, zone transfer, info disclosure

## Evidence

`evidence/net-protocol-attacks-<proto>/`:

- `request.txt`/`response.txt` or the tool transcript
- `README.md` — protocol, check performed, result, interpretation, remediation

## PoC

**Read-only existence proof:**

- Null-session share *listing*, anonymous bind result, zone-transfer first records, banner/version lines
- No share contents, no directory dumps, no mail delivery

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Share access / directory dump | `ad-recon-enum` / `ad-*` (M5) | in scope + blast radius noted |
| Authentication attempts | `cred-bruteforce` (M5) | in scope + blast radius noted + lockout policy checked |
| Service exploitation (known CVEs) | the matching vuln playbook, proof-first | in scope + blast radius noted |
| Mail sending / relay abuse | **refused** | not permitted |

## Next phase

- → `ad-recon-enum` (M5) when SMB/LDAP results indicate a domain
- → `cred-bruteforce` when authentication testing is approved
- → `report-generation` when protocol testing wraps

## Definition of done

- [ ] Banner/anon/signing/policy checks per protocol (SMB/LDAP/RDP/SSH/DNS/SMTP) recorded with negative evidence.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Safe enumeration only, no exploitation; protocol behaviour varies by server version and some checks need credentials.

## References

- NetExec documentation: https://www.netexec.wiki/
- enum4linux-ng: https://github.com/cddmp/enum4linux-ng
- Nmap NSE rdp scripts: https://nmap.org/nsedoc/scripts/
- red-book Network protocols (further reading, not copied): https://red.infiltr8.io/redbook/network-pentesting/protocols/
