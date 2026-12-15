---
name: vuln-host-header
description: "Test trust in the Host header and its overrides: reflection into links and password-reset mail, absolute-URI and X-Original-URL routing bypass, virtual-host and default-vhost confusion, and the cacheable-reflection boundary that stops before any real user is affected. Triggers: 'host header', 'host header injection', 'x-forwarded-host', 'x-original-url', 'x-rewrite-url', 'absolute uri', 'password reset poisoning', 'vhost confusion', 'default vhost', 'routing bypass'."
attack: [T1190, T1595]
cwe: [CWE-644, CWE-601]
wstg: [WSTG-INPV-15]
last_reviewed: 2026-12-15
risk: medium
intensity: [stealth, balanced, aggressive]
---

# Host header injection and routing bypass

The `Host` header and its proxies (`X-Forwarded-Host`, `X-Forwarded-For`, `X-Original-URL`,
`X-Rewrite-URL`, an absolute request URI) are attacker-controlled input that many frameworks
treat as the application's own identity. This playbook tests that trust.

Hard boundary, from `AGENTS.md`: a cacheable reflection is proved on **your own request**.
The moment a step would serve poisoned content to a real user, it stops and is reported.
Password-reset poisoning is proved against a test account with a test mailbox, never a real
employee's inbox.

## Preconditions

- Engagement initialized (`engagement-start`), target in `scope.txt`
- A test account whose password-reset mail can be read (client-provided test mailbox), or the
  reset flow tested only for the *response*, not the mail
- The engagement's OOB domain for callback proofs:
  `python scripts/kratos-oob.py init --domain ENGID.oast.example`
- Auth profile for authenticated paths, if needed

## Phases

### Phase 1 — Baseline and reflection

```bash
docker exec kratos-tools bash -lc 'curl -s -i https://TARGET/login | head -30'
docker exec kratos-tools bash -lc 'curl -s -i https://TARGET/login -H "Host: ENGID.oast.example"' | tee /workspace/logs/host/baseline-host.txt
```

Look for the host in `Location`, canonical links, `<base href>`, form actions, script `src`,
OpenGraph URLs, and any absolute URL in JSON. A reflection is not yet a finding — note where
it lands.

### Phase 2 — Which override wins

One request per header, same path, compare bodies:

```bash
docker exec kratos-tools bash -lc 'curl -s -o /tmp/a -w "%{http_code}\n" https://TARGET/ -H "X-Forwarded-Host: ENGID.oast.example"'
docker exec kratos-tools bash -lc 'curl -s -o /tmp/b -w "%{http_code}\n" https://TARGET/ -H "X-Forwarded-Server: ENGID.oast.example"'
docker exec kratos-tools bash -lc 'curl -s -o /tmp/c -w "%{http_code}\n" https://TARGET/ -H "X-Host: ENGID.oast.example"'
```

Also try a duplicate `Host` header, a host with a port, and `Host: target.com:443@ENGID.oast.example`.

### Phase 3 — Password-reset link poisoning

With the test account only:

```bash
docker exec kratos-tools bash -lc 'curl -s -i -X POST https://TARGET/api/forgot -H "Host: ENGID.oast.example" -H "Content-Type: application/json" --data "{\"email\":\"TESTMAIL@example.test\"}"'
```

If the test mailbox is available, the reset link pointing at your host is the finding. If not,
the proof is limited to the response/reflection and the finding is reported as *unconfirmed
impact* — say so.

### Phase 4 — Routing bypass

```bash
docker exec kratos-tools bash -lc 'curl -s -i https://TARGET/ -H "X-Original-URL: /admin" | head -20'
docker exec kratos-tools bash -lc 'curl -s -o /dev/null -w "%{http_code}\n" https://TARGET/ -H "X-Rewrite-URL: /admin"'
docker exec kratos-tools bash -lc 'curl -s -i --request-target "https://TARGET/admin" https://TARGET/ | head -20'
```

A `403` on `/admin` that becomes `200` through an override is the finding. Confirm the body is
the admin page and not an error page echoing the header.

### Phase 5 — Virtual host and default-vhost confusion

- Request the host by IP with the target's `Host`: does the origin answer directly?
- Request an internal-looking hostname (`Host: internal`, `Host: localhost`): default vhost served?
- Trailing dot, mixed case, IDN/punycode, and a one-label suffix (`Host: target.com.evil`)

A default vhost that serves the application without a WAF in front is a WAF-bypass path — note
it for `waf-bypass` rather than claiming an admin bypass.

### Phase 6 — Stop at the cache boundary

If the response is cacheable and carries the reflected host, the proof is the *reflected
response for your own request* plus the cache key analysis (which headers are in the key).
Do not retrieve a poisoned cached object on a URL a real user would hit. Record the header,
the cache key, and the reasoning; report the residual risk instead of demonstrating it.

## Expected output

An attacker host reflected into a security-relevant link, a routing bypass returning a
protected page, or a default vhost serving the origin. Reflection that never reaches a
security-relevant sink is recorded as `E0-negative`.

## Evidence

Save under `.pentest/engagement/<target>/evidence/vuln-host-header-<object>/`:

- `request.txt` / `response.txt` — the header override and the response that used it
- `headers-matrix.md` — one row per header tried, status and sink
- `README.md` — the cache-key analysis and the reason the demonstration stopped where it did

## PoC

**Proof-first policy — default to a benign marker, then continue as the finding and scope require.**

- Default proof: `Host: ENGID.oast.example` reflected into the reset link for the test account, or
  `X-Original-URL: /admin` returning the admin page where the direct path is `403`.
- The marker host is `ENGID.oast.example`; a DNS/HTTP hit there is the OOB variant.
- A marker is the cheapest unambiguous evidence, not a ceiling — but the cacheable-reflection
  boundary above is a ceiling here.

## Continuation

- Reflected host trusted by CORS → `vuln-cors-csrf`.
- Cacheable reflection where the cache key omits the host → report as residual risk; a live
  poisoning demonstration against real users is refused (see `AGENTS.md`).
- Origin reachable by IP without the WAF → `waf-bypass` against the client's own edge.
- Continuation is authorized by the engagement record, not by a chat message.

## Next phase

- → `vuln-cors-csrf`
- → `waf-bypass`
- → `report-generation` when testing is complete

## Definition of done

- [ ] Host/override reflection, absolute-URI routing, vhost/default-vhost and reset-mail boundaries tested with own requests.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Proof stops before affecting real user links/mail; cache behaviour depends on CDN; vhost confusion may need in-scope origin access.

## References

- PortSwigger — HTTP Host header attacks: https://portswigger.net/web-security/host-header
- RFC 7230 §5.4 — Host: https://www.rfc-editor.org/rfc/rfc7230#section-5.4
- OWASP WSTG — Testing for HTTP verb tampering / injection: https://owasp.org/www-project-web-security-testing-guide/
