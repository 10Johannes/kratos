---
name: vuln-request-smuggling
description: "Detect HTTP request smuggling and desynchronization: front-end/back-end parsing differences via timing probes, CL.TE and TE.CL signatures, and header-handling anomalies. Timing-signature proof only; poisoning exploitation is in scope. Triggers: 'request smuggling', 'http smuggling', 'cl.te', 'te.cl', 'desync', 'transfer-encoding', 'content-length mismatch', 'h2c'."
attack: [T1190]
cwe: [CWE-444]
wstg: [WSTG-INPV-15]
last_reviewed: 2026-12-15
risk: high
intensity: [balanced, aggressive]
---

# HTTP Request Smuggling

Smuggling emerges from a parsing disagreement between a front-end and
back-end. Detection uses **timing signatures against a benign endpoint**;
constructing poison payloads that affect other users' requests is in scope and
rarely appropriate on production.

## Preconditions

- Engagement initialized; target in `scope.txt` (the CDN/WAF in front is part of the target path)
- `engagement-conventions` read
- `kratos-tools` sandbox up
- Proxy chain understood: CDN/WAF → origin (from `recon-web` classification)
- Operator confirmation that desync probing is acceptable (it can produce 400s/timeouts)

## Phases

### Phase 1 — Establish a benign timing baseline

```bash
# host level: 5 clean requests, record total times
docker exec kratos-tools bash -lc 'for i in 1 2 3 4 5; do curl -s -o /dev/null -w "%{time_total}\n" https://TARGET/; done | tee /workspace/logs/vuln-request-smuggling/baseline.txt'
```

Note the steady-state latency; a smuggled-prefix probe will add a consistent
delay when the back-end waits for more bytes.

### Phase 2 — CL.TE / TE.CL timing probes

Send chunked requests whose declared lengths disagree, hitting a harmless path,
and measure the extra delay:

```bash
docker exec kratos-tools bash -lc 'curl -s -o /dev/null -w "%{time_total}\n" --http1.1 -X POST https://TARGET/ -H "Content-Length: 6" -H "Transfer-Encoding: chunked" --data-binary $'"'"'0\r\n\r\nX'"'"''
```

Repeat with the TE.CL variant (chunked length smaller than the body). A
reproducible multi-second delay on the desync probe vs baseline is the
signature. Do **not** attempt to poison another user's request.

### Phase 3 — Header-handling anomalies

- Duplicate `Content-Length` headers (different values)
- `Transfer-Encoding: chunked` + `Content-Length` together
- Obfuscated TE (`Transfer-Encoding: xchunked`, tab/space variations)
- HTTP/2 downgrade behavior (`:method` overrides, `h2c` upgrade)

Each probe: harmless path, timing/status signature only, recorded.

### Phase 4 — Classify

- Timing signature → confirmed desync potential (High finding)
- No signature → record negative coverage
- 400/403 from the front-end on all variants → WAF normalisation likely;
  note it and route to `waf-bypass` only if a finding depends on it

## Expected output

- Baseline latency table
- One or more probes with a reproducible delay signature
- A finding describing the parsing disagreement and affected path

## Evidence

`evidence/vuln-request-smuggling-<path>/`: the probe commands, timing outputs,
and a README with the front-end/back-end hypothesis.

## PoC

**Timing-signature proof only:**

- Reproducible delay difference on a benign endpoint
- No poisoned request, no cache manipulation, no other user affected

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Crafting poison payloads against shared infrastructure | `vuln-cache-poisoning` | permitted when the shared infrastructure is in scope; cache purge/rollback recorded |
| Chaining desync into cache poisoning | `vuln-cache-poisoning` | in scope + blast radius noted |
| Accessing another user's request/response | permitted | captured pair disclosed to the client; body hashed |

## Next phase

- → `vuln-cache-poisoning` when the desync feeds a cache
- → `report-generation`

## Definition of done

- [ ] Front/back parsing discrepancy timing probe and CL.TE/TE.CL signature evidenced without poisoning real users.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Proof only on own requests; cache poisoning/desync affecting real users is refused; proxy normalization varies and timing needs repeats.

## References

- PortSwigger — HTTP request smuggling: https://portswigger.net/web-security/request-smuggling
- OWASP — HTTP Request Smuggling: https://owasp.org/www-community/attacks/HTTP_Request_Smuggling
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
