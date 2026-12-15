---
name: waf-bypass
description: "Fingerprint a WAF/CDN and bypass it methodically: encoding and mutation families, HTTP parameter pollution, content-type switching, tamper chains, and origin discovery — proven with a blocked-payload vs bypassed-payload marker pair. Triggers: 'waf', 'waf bypass', 'wafw00f', 'origin ip', 'cdn bypass', 'payload encoding', 'tamper', 'modsecurity', 'cloudflare bypass', 'imperva', 'waf-bypass'."
attack: [T1190]
cwe: [CWE-693]
wstg: [WSTG-CONF-06, WSTG-INPV-15]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# WAF & CDN Bypass

The deliverable is a before/after pair: the payload the WAF blocks, and the
equivalent payload it lets through carrying the marker. Bypassing the WAF is
not a finding by itself — it is the route that lets an owned playbook prove a
vulnerability.

## Preconditions

- Engagement initialized; target (and origin, if discovered) in `scope.txt`
- `recon-web` completed: WAF/CDN classified (`wafw00f`, `cdncheck`)
- `engagement-conventions` read — marker is `pwned-<engagement_id>`
- The payload family to bypass comes from a specific playbook (`vuln-sqli`, `vuln-xss`, `vuln-rce`, …)
- `kratos-tools` sandbox up

## Phases

### Phase 1 — Fingerprint the filtering

```bash
# host level: one PowerShell-safe line
docker exec kratos-tools bash -lc 'wafw00f https://TARGET -o /workspace/logs/waf-bypass/waf.json -f json; curl -s -i https://TARGET/ -H "User-Agent: blocked-probe-ENGID" | tee /workspace/logs/waf-bypass/headers.txt'
```

Record: vendor if identified, block status codes, block page signature, which
headers/params trigger it, and whether it is rate-based or signature-based.

### Phase 2 — Establish the blocked baseline

Send the target payload unmodified and capture the block:

```bash
docker exec kratos-tools bash -lc 'curl -s -o /dev/null -w "%{http_code}" "https://TARGET/search?q=%27%20OR%20%271%27%3D%271" | tee /workspace/logs/waf-bypass/blocked.txt'
```

### Phase 3 — Bypass families (one at a time)

| Family | Examples |
|---|---|
| Encoding | double URL-encode, Unicode/overlong, mixed-case keywords |
| Syntax mutation | comment injection (`/**/`), whitespace alternatives, keyword splitting |
| HPP | duplicate params (`q=a&q=b`), parameter precedence differences |
| Content-type switch | form ↔ JSON ↔ XML, charset tricks |
| Transfer | chunked encoding, HTTP/2 (if exposed), method override |
| Path/route tricks | trailing dots/slashes, case, `%2e`, matrix params |
| Numeric encoding | hex, octal, scientific notation for SQLi |

For SQLi specifically, `sqlmap --tamper=space2comment,between,randomcase` is the
practical workhorse. For XSS, dalfox's mutation mode. For RCE, the separator and
encoding ladder in `vuln-rce` (Phase 2b).

```bash
# host level: same payload, mutated; look for the marker instead of the block page
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/search?q=%2527%2520OR%2520%25271%2527%253D%25271" | tee /workspace/logs/waf-bypass/mutated-1.txt'
```

### Phase 4 — Origin discovery (only when in scope)

If the origin is in scope, try to bypass the CDN entirely: certificate
transparency for origin names, historical DNS, direct-IP responses, and
host-header/SNI mismatch. If the origin IP is **not** in `scope.txt`, stop —
the network allowlist will block it anyway and testing it is out of scope.

### Phase 5 — Prove and route

PoC = blocked baseline + bypassed variant carrying the marker from the owning
playbook. Return to that playbook's gate with the successful payload.

## Expected output

- WAF fingerprint + block signatures
- A working bypass family with before/after evidence
- Origin discovery result (only when in scope)

## Evidence

`evidence/waf-bypass-<endpoint>/`: blocked request/response, bypassed
request/response with the marker, and a README naming the family used.

## PoC

**Blocked-vs-bypassed pair with the marker:**

- Baseline payload → block page / 403
- Mutated payload → marker from the owning playbook (`pwned-<id>`, `49`, banner, …)

Never use the bypass to reach a capability the owning playbook gates.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Exploiting the bypassed payload | the owning `vuln-*` playbook and its gate | normal gate rules |
| Heavy request-volume bypass testing | aggression guard limits | permitted in scope |
| Attacking the WAF/CDN provider itself | **refused** | never |
| Origin outside scope | stop | never |

## Next phase

- → the owning `vuln-*` playbook with the working payload
- → `report-generation` (document the filtering as an obstacle, not a finding)

## Definition of done

- [ ] WAF/CDN fingerprinted; blocked-vs-bypassed marker pair proven for one payload family; origin paths tested only in scope.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Vendor infrastructure is out of scope; bypass is proven only for the tested payload/edge; rules change; no cache poisoning for real users.

## References

- wafw00f: https://github.com/EnableSecurity/wafw00f
- PayloadsAllTheThings — WAF bypass: https://github.com/swisskyrepo/PayloadsAllTheThings
- sqlmap tamper scripts: https://github.com/sqlmapproject/sqlmap/wiki/Usage
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
