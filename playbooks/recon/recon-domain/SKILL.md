---
name: recon-domain
description: "Passive external domain enumeration for an in-scope apex domain: subdomains via subfinder, amass passive, and Certificate Transparency (crt.sh); per-host DNS records with dig; WHOIS/registrar/ASN ownership of the resolved IP space; and a consolidated resolved-subdomain list for later phases. No packets touch in-scope infrastructure — third-party OSINT sources and public resolvers only. Triggers: 'domain recon', 'subdomain enumeration', 'passive dns', 'certificate transparency', 'crt.sh', 'dns records', 'whois', 'asn ownership', 'subdomain takeover candidate', 'recon-domain'."
attack: [T1592]
cwe: [CWE-200]
wstg: [WSTG-INFO-01, WSTG-INFO-04]
last_reviewed: 2026-12-15
risk: low
intensity: [stealth, balanced, aggressive]
---

# External Domain Reconnaissance — Passive Enumeration

First phase of an external engagement: map what the public record says about
the in-scope apex domain — subdomains, DNS records, and who owns the resolved
IP space — then consolidate a resolved-subdomain list that `recon-web` probes
for live web content and `recon-network` cross-checks against IP scope.

Passive by design: every query goes to a third-party OSINT service or a public
resolver from inside the container, never to the target's own servers. Not
covered: port/service scanning (`recon-network`), web fingerprinting and
crawling (`recon-web`), secret hunting in crawled content
(`recon-secrets-osint`), and active DNS techniques such as brute-force
enumeration or zone transfer (M5).

Execution host: all commands run inside the `kratos-tools` container; the
host shell only launches `docker exec`.

## Preconditions

- Engagement initialized via `engagement-start` — `.pentest/engagement/<target-slug>/` exists and the engagement id `<engagement_id>` is in `metadata.json`
- `engagement-conventions` read — artifact layout, intensity profiles, evidence rules
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)
- `scope.txt` respected: only the in-scope apex domain (TARGET below) and its subdomains may be enumerated; discoveries that fall outside scope are recorded, never scanned
- subfinder/amass find more when OSINT API keys are configured in the image; keyless runs are valid, just thinner

## Phases

### Phase 1 — Subdomain enumeration (passive sources)

Three independent passive sources, merged and deduped.

```bash
# host level: ONE PowerShell-safe line per command; outer quotes always single
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/recon-domain'
docker exec kratos-tools bash -lc 'subfinder -d TARGET -silent -o /workspace/logs/recon-domain/subfinder.txt'
docker exec kratos-tools bash -lc 'amass enum -passive -d TARGET -o /workspace/logs/recon-domain/amass.txt'
```

```bash
# crt.sh: %25 is a URL-encoded * (all subdomains). The service is slow — retry once or twice on timeout.
docker exec kratos-tools bash -lc 'curl -s --max-time 90 "https://crt.sh/?q=%25.TARGET&output=json" | jq -r ".[].name_value" | grep . | sort -u | tee /workspace/logs/recon-domain/crtsh.txt'
```

```bash
# touch guards the merge against one source having failed
docker exec kratos-tools bash -lc 'touch /workspace/logs/recon-domain/subfinder.txt /workspace/logs/recon-domain/amass.txt /workspace/logs/recon-domain/crtsh.txt && cat /workspace/logs/recon-domain/subfinder.txt /workspace/logs/recon-domain/amass.txt /workspace/logs/recon-domain/crtsh.txt | sort -u > /workspace/logs/recon-domain/discovered.txt'
```

Expect amass to return the widest set, subfinder the fastest, and crt.sh to
include wildcard names (`*.sub.TARGET`) that simply fail resolution in Phase 2.

### Phase 2 — DNS resolution and record mapping

First check for wildcard DNS (a zone that answers for any name at all):

```bash
docker exec kratos-tools bash -lc 'dig +short wildcard-probe-<engagement_id>.TARGET A'
```

If that returns an IP, the zone is wildcarded: every discovered name will
appear to resolve. Note it in findings and treat hosts whose only IP is the
wildcard IP as unconfirmed.

Resolve every discovered name, keeping hosts that answer on A and recording
their first IPv4:

```bash
docker exec kratos-tools bash -lc ': > /workspace/logs/recon-domain/subdomains.txt; : > /workspace/logs/recon-domain/resolved-ips.txt; while read -r h; do ip=$(dig +short "$h" A | grep -E "^[0-9.]+$" | head -n 1); if [ -n "$ip" ]; then echo "$h" >> /workspace/logs/recon-domain/subdomains.txt; echo "$ip" >> /workspace/logs/recon-domain/resolved-ips.txt; fi; done < /workspace/logs/recon-domain/discovered.txt; sort -u /workspace/logs/recon-domain/resolved-ips.txt -o /workspace/logs/recon-domain/resolved-ips.txt'
```

Then sweep the full record set per resolved host:

```bash
docker exec kratos-tools bash -lc 'for h in $(cat /workspace/logs/recon-domain/subdomains.txt); do for r in A AAAA MX TXT NS CNAME; do echo "== $h $r"; dig +short "$h" "$r"; done; done | tee /workspace/logs/recon-domain/dns-records.txt'
```

On large lists this is thousands of resolver queries (to public resolvers,
not the target). Zone-level types (MX/NS/TXT) carry most of their signal at
the apex, so for very large lists it is acceptable to sweep A/AAAA/CNAME per
host and zone types for the apex only.

Interpretation:

- **A/AAAA** — where each host lives; `resolved-ips.txt` feeds Phase 3
- **CNAME** — alias chains. A CNAME pointing at a third-party service name that itself no longer resolves is a **subdomain takeover candidate** — record it in `findings.md` and route to the web domain for verification; never attempt to claim it here
- **MX/TXT** — mail setup, SPF/DKIM selectors, and provider-verification strings that reveal the client's SaaS footprint
- **NS** — the DNS provider (context for scope and later DNS attacks)

### Phase 3 — WHOIS and ownership (registrar, ASN, netblocks)

Who owns the domain, and who owns the IP space it resolves to.

```bash
docker exec kratos-tools bash -lc 'whois TARGET | tee /workspace/logs/recon-domain/whois-domain.txt'
```

```bash
docker exec kratos-tools bash -lc 'for ip in $(cat /workspace/logs/recon-domain/resolved-ips.txt); do echo "== $ip"; whois "$ip" | grep -Ei "orgname|org-name|netname|originas|origin:|route:|country|descr"; done | tee /workspace/logs/recon-domain/whois-ips.txt'
```

```bash
# optional: origin ASN per IP via Team Cymru DNS interface (replace <ip> with each resolved IP)
docker exec kratos-tools bash -lc 'dig +short TXT <ip>.origin.asn.cymru.com | tee /workspace/logs/recon-domain/asn-cymru.txt'
```

Interpretation: registrar and expiry dates, name servers, hosting
organization, ASN, and netblock per IP. Two cross-checks matter:

1. **Scope cross-check** — resolved IPs outside the `cidr:`/`ip:` entries in
   `scope.txt` (shared hosting, third-party SaaS) must NOT be scanned in later
   phases; list them in `findings.md` as out-of-scope infrastructure
2. **Ownership clusters** — groups of subdomains on one provider's netblock
   hint at staging, corporate, or backup environments worth probing later

### Phase 4 — Consolidation and hand-off

Keep only names that actually sit under the in-scope domain, then summarize:

```bash
docker exec kratos-tools bash -lc 'grep -E "(^|\.)TARGET$" /workspace/logs/recon-domain/subdomains.txt > /workspace/logs/recon-domain/subdomains.tmp && mv /workspace/logs/recon-domain/subdomains.tmp /workspace/logs/recon-domain/subdomains.txt'
docker exec kratos-tools bash -lc 'wc -l /workspace/logs/recon-domain/discovered.txt /workspace/logs/recon-domain/subdomains.txt /workspace/logs/recon-domain/resolved-ips.txt | tee /workspace/logs/recon-domain/summary.txt'
```

Hand-off artifacts:

- `subdomains.txt` — resolved, scope-filtered hostnames; consumed by `recon-web`
- `resolved-ips.txt` — for ownership cross-checks only; `recon-network` scans targets from `scope.txt`, never from this list
- `dns-records.txt`, `whois-domain.txt`, `whois-ips.txt`, `asn-cymru.txt` — report appendix material

### Intensity parameterization

Intensity changes OSINT breadth and runtime, not target impact — the target is
never touched in this playbook:

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| subfinder | default sources | default sources | `-all` (every source, incl. keyed) |
| amass | skipped | `enum -passive` | `enum -passive` |
| crt.sh | yes | yes | yes, with retries |
| record sweep | apex + top hosts | full sweep | full sweep |

Third-party service rate limits still apply — back off on HTTP 429 from
crt.sh regardless of profile.

## Expected output

- Artifacts: `discovered.txt` (hundreds to thousands of names on a typical enterprise domain), `subdomains.txt` (the resolved subset — 10-40% is normal), `resolved-ips.txt`, `dns-records.txt`, `whois-domain.txt`, `whois-ips.txt`, `summary.txt`
- Common failure modes: keyless amass returns little (expected, not an error); crt.sh times out (retry, or lean on the other two sources); every name resolves to the same IP (wildcard DNS — see Phase 2); all IPs sit in CDN ranges (normal for modern clients — `recon-web` Phase 3 classifies them)

## Evidence

Recon artifacts are the evidence base: everything above already lands under
`/workspace/logs/recon-domain/` (=
`.pentest/engagement/<target-slug>/logs/recon-domain/` on the host).

Per notable discovery (e.g. a dangling-CNAME takeover candidate), create
`evidence/recon-domain-<slug>/` containing:

- the relevant `dig` output (excerpt of `dns-records.txt` or a standalone re-run)
- `README.md` — the exact command lines used plus one paragraph of interpretation

Append the entry to `findings.md` per the conventions playbook (info severity
until the web domain verifies it higher).

## Next phase

- → `recon-web` — probe `subdomains.txt` for live web hosts (default next step)
- → `recon-network` — scan the `cidr:`/`ip:` entries of `scope.txt`
- → `recon-secrets-osint` — after `recon-web` has crawled (consumes its JS inventory)
- → `report-generation` at engagement end

## Definition of done

- [ ] Subdomains from subfinder/amass/CT resolved and saved; per-host DNS records and WHOIS/ASN ownership recorded.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Passive OSINT is point-in-time and incomplete; CT/aggregators never list everything; no packets reach in-scope infrastructure here.

## References

- subfinder: https://github.com/projectdiscovery/subfinder
- OWASP Amass: https://owasp.org/www-project-amass/
- crt.sh (Certificate Transparency search): https://crt.sh
- jq: https://jqlang.github.io/jq/
- MITRE ATT&CK T1592 (Gather Victim Host Info): https://attack.mitre.org/techniques/T1592/
- OWASP WSTG (Information Gathering, further reading): https://owasp.org/www-project-web-security-testing-guide/
- red-book (further reading only, not copied): https://red.infiltr8.io/redbook/
