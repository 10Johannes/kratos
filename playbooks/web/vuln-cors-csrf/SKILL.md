---
name: vuln-cors-csrf
description: "Test CORS origin-reflection misconfigurations and CSRF protections: credentialed cross-origin reads, null/subdomain origin acceptance, token validation gaps, and SameSite posture. Proof-first: documented cross-origin read of your own resource and a marker-valued state change on your own account. Triggers: 'cors', 'cors misconfiguration', 'origin reflection', 'cross-origin', 'csrf', 'cross-site request forgery', 'samesite', 'anticsrf token', 'credentialed cors', 'vuln-cors-csrf'."
cwe: [CWE-352, CWE-942]
wstg: [WSTG-CLNT-07, WSTG-SESS-05]
last_reviewed: 2026-12-15
risk: medium
intensity: [stealth, balanced, aggressive]
---

# CORS Misconfiguration & CSRF

Two related browser-trust flaws: CORS saying "any origin may read my
credentialed responses", and CSRF accepting state changes the user did not
intend. CORS is proven by a documented cross-origin read of your **own**
resource; CSRF by a marker-valued change on **your own** disposable account.
Neither requires harming a real user.

Not covered: session/JWT handling (`vuln-auth-session`), stored XSS chains
(`vuln-xss`).

## Preconditions

- Engagement initialized (`engagement-start`); target in `scope.txt`
- `engagement-conventions` read — marker is `pwned-<engagement_id>`
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)
- A test account you control, and an operator-confirmed **disposable field** for the CSRF PoC
- `recon-web` mapping complete (endpoints, state-changing forms/APIs)

## Phases

### Phase 1 — CORS probe matrix

Send the same authenticated request with attacker-controlled origins and
diff the response headers.

```bash
# host level: ONE PowerShell-safe line per command; outer quotes always single
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/vuln-cors-csrf && curl -s -i "https://TARGET/api/me" -b "COOKIE" -H "Origin: https://evil.example" | tee /workspace/logs/vuln-cors-csrf/cors-evil.txt'
docker exec kratos-tools bash -lc 'curl -s -i "https://TARGET/api/me" -b "COOKIE" -H "Origin: null" | tee /workspace/logs/vuln-cors-csrf/cors-null.txt'
docker exec kratos-tools bash -lc 'curl -s -i "https://TARGET/api/me" -b "COOKIE" -H "Origin: https://anything.TARGET" | tee /workspace/logs/vuln-cors-csrf/cors-subdomain.txt'
```

Read the pair:

| Access-Control-Allow-Origin | With Allow-Credentials: true | Verdict |
|---|---|---|
| `*` | no | public data only — low risk |
| echoes the supplied origin | no | unauthenticated read — informational |
| echoes the supplied origin | **yes** | **vulnerable** — any site can read authenticated data |
| echoes `null` | yes | **vulnerable** — sandboxed-iframe origins exploitable |

Also check preflight behavior (`-X OPTIONS` with `Access-Control-Request-Method`)
and whether the reflection is origin-allowlist-based (test a lookalike origin
`https://TARGET.evil.example` — prefix/suffix matching bugs).

### Phase 2 — CORS PoC (own resource, no attacker page)

```bash
docker exec kratos-tools bash -lc 'curl -s -i "https://TARGET/api/me" -b "COOKIE" -H "Origin: https://pwned-ENGID.example" | tee /workspace/logs/vuln-cors-csrf/poc-cors.txt'
```

PoC proven when the response reflects `https://pwned-ENGID.example` **and**
carries `Access-Control-Allow-Credentials: true`, on an endpoint whose JSON
contains your own account data. Record the browser-side snippet in the
evidence README (for the report), but do not host or serve an attacker page.

### Phase 3 — CSRF surface mapping

For every state-changing request found by `recon-web`:

1. Token present? (form field, custom header, double-submit cookie)
2. Token actually validated? Probes on YOUR session: omit token, blank it,
   reuse a token from a previous session (check-only)
3. `SameSite` posture from the session cookies (`vuln-auth-session` output)
4. Does a GET mutate state? (fetch an action URL twice, diff state)

```bash
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/profile" -b "COOKIE" -H "Content-Type: application/json" --data "{\"nickname\":\"pwned-ENGID\"}" | tee /workspace/logs/vuln-cors-csrf/csrf-no-token.txt'
```

A 200/204 response that applied the change **without** any token, on an
endpoint reachable cross-site, is the finding. Cross-origin form-post
reachability: confirm the endpoint accepts `Content-Type:
application/x-www-form-urlencoded` or multipart (simple requests bypass
preflight).

### Phase 4 — CSRF PoC (own account, disposable field)

Operator confirms a disposable field (nickname/bio/description — never
password/email/payment). Set it to `pwned-<engagement_id>` through the
cross-site-compatible content type, then restore it.

PoC proven when the marker is stored without a valid token.

### Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| probe pacing | 1 rps + jitter | ~10 rps | ceiling per aggression guard |
| origin variants | evil + null | + subdomain/lookalike | + scheme/port variants |

## Expected output

- `cors-*.txt` — probe matrix with verdict per origin family
- `csrf-no-token.txt` / token-validation probes — applied change or rejection
- Findings: credentialed origin reflection = High; CSRF on sensitive action = High (Medium if non-sensitive field)
- Common failure modes: all origins get `*` without credentials (not exploitable — say so in the report); tokens enforced everywhere (record as a positive control); state endpoints require custom headers (preflight-protected — note it)

## Evidence

`evidence/vuln-cors-csrf-<slug>/`:

- `request.txt` / `response.txt` — the confirming pair (reflected origin + credentials, or tokenless applied change)
- `README.md` — probe matrix, verdict, and the browser-side reproduction snippet for the report
- Note the disposable field used and its restoration

`findings.md` entry per conventions.

## PoC

**Marker payloads only, by default:**

- CORS: orgin reflection of `https://pwned-<engagement_id>.example` with `Allow-Credentials: true` on your own account endpoint
- CSRF: one marker-valued write to a disposable field on your own account, token omitted

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Cross-user CORS read / CSRF action on another account | `report-generation` as critical finding | in scope + blast radius noted |
| Hosting a real attacker page / credential-harvesting PoC | operator-hosted PoC | torn down after evidence capture |
| Chaining CSRF into account takeover | `vuln-auth-session` gate | in scope + blast radius noted |

## Next phase

- → `vuln-auth-session` when session/JWT weaknesses compound the finding
- → `report-generation` when testing wraps

## Definition of done

- [ ] CORS origin reflection read on own resource, CSRF marker state change on own account, SameSite/token validation recorded.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Credentialed CORS needs browser/preflight conditions; CSRF PoC limited to own disposable objects; cross-site timing can differ.

## References

- PortSwigger — CORS: https://portswigger.net/web-security/cors
- PortSwigger — CSRF: https://portswigger.net/web-security/csrf
- OWASP WSTG (Client-side testing): https://owasp.org/www-project-web-security-testing-guide/
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
