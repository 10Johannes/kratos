---
name: vuln-cache-poisoning
description: "Test web cache poisoning and cache deception with unkeyed-header markers: cache detection, unkeyed input discovery, and marker propagation proof against your own requests. Never poisons shared caches for real users. Triggers: 'cache poisoning', 'web cache', 'unkeyed header', 'x-forwarded-host', 'cache deception', 'age header', 'cdn cache', 'cache key'."
attack: [T1190]
cwe: [CWE-349, CWE-20]
wstg: [WSTG-CONF-02, WSTG-INPV-15]
last_reviewed: 2026-12-15
risk: high
intensity: [balanced, aggressive]
---

# Web Cache Poisoning & Deception

The proof is a marker that appears in a cached response for **your own**
subsequent request. Pushing a poison into a shared cache for real users is
refused; the marker technique demonstrates the unkeyed input without collateral.

## Preconditions

- Engagement initialized; target in `scope.txt`
- `engagement-conventions` read — marker is `pwned-<engagement_id>`
- Cache layer identified by `recon-web` (CDN/WAF classification)
- `kratos-tools` sandbox up

## Phases

### Phase 1 — Confirm caching

```bash
# host level: two requests, inspect cache headers and timing
docker exec kratos-tools bash -lc 'curl -s -i https://TARGET/ | grep -iE "age|x-cache|cache-control|cf-cache|server-timing" | tee /workspace/logs/vuln-cache-poisoning/cache-headers.txt'
```

`Age:` > 0, `X-Cache: HIT`, or a CDN vendor header indicates caching. Record the
cache key hints (path + query? host?).

### Phase 2 — Unkeyed input discovery

Send a benign request per header with the marker value, then a clean follow-up:

```bash
# host level: marker in an unkeyed header, then a clean read
docker exec kratos-tools bash -lc 'curl -s -o /dev/null https://TARGET/ -H "X-Forwarded-Host: pwned-ENGID.example"; curl -s -i https://TARGET/ | grep -i "pwned-ENGID" | tee /workspace/logs/vuln-cache-poisoning/unkeyed-xfh.txt'
```

Candidate headers: `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Scheme`,
`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, `X-HTTP-Method-Override`.
Also test unkeyed query parameters and cookies.

Marker visible in the clean response = unkeyed input reflected into a cached page.

### Phase 3 — Cache deception checks (read-only)

Request a personalized/authenticated path with an added static-looking suffix
(`/account/profile.css`, `/api/me.js`) and check whether the cache stores it.
Proof = the cache serves the authenticated response to a fresh unauthenticated
session. Do not use another user's session.

### Phase 4 — Classify

- Marker propagates from an unkeyed input → poisoning confirmed (High)
- Personalized content cached → cache deception (High)
- Vary/cache-key discipline correct → positive control

## Expected output

- Cache detection evidence
- One confirmed unkeyed input with marker propagation, or a clean negative
- Cache deception verdict

## Evidence

`evidence/vuln-cache-poisoning-<path>/`: the poison request, the clean read
showing the marker, and a README with cache-key analysis.

## PoC

**Marker propagation on your own requests only:**

- Send the unkeyed header with `pwned-<engagement_id>`, then read the cached page as yourself
- Never wait for or target other users' traffic

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Serving a poisoned response to real users | **refused** | never on production |
| Redirect poisoning (Location header) against a shared cache | permitted | own objects only; unpoison verified |
| Cache deception to capture another session | permitted | disposable account only; session destroyed after evidence |

## Next phase

- → `vuln-request-smuggling` when the cache sits behind a desync
- → `report-generation`

## Definition of done

- [ ] Cache detected, unkeyed input found, marker propagation proven on own requests only; deception stops at the real-user boundary.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Never poisons shared caches for real users; proof stops once a step would affect a real user; CDN cache rules vary.

## References

- PortSwigger — Web cache poisoning: https://portswigger.net/web-security/web-cache-poisoning
- PortSwigger — Web cache deception: https://portswigger.net/web-security/web-cache-deception
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
