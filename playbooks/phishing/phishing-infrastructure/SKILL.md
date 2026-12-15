---
name: phishing-infrastructure
description: "Stand up authorized phishing infrastructure: an operator-owned domain with DNS/SPF/DKIM/DMARC, TLS via DNS-01, gophish/evilginx3 hosting on a VPS, a test-inbox delivery proof, and full teardown. Triggers: 'phishing infrastructure', 'gophish', 'evilginx', 'phishing domain', 'redirector', 'smtp relay', 'dns-01', 'phishing-infrastructure'."
attack: [T1583.001, T1585.001]
cwe: [CWE-451]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Phishing Infrastructure

Builds a campaign platform for **authorized** testing. Domain ownership,
recipient consent, and written approval are prerequisites — not details.

## Preconditions

- **Written approval** naming the campaign and the authorized recipient list
- Operator-owned domain (or client-provided test domain); lookalikes of third
  parties only with explicit permission
- Full-profile image (`kratos-tools:full-v1`: gophish/evilginx3) or the tool
  installed on the operator's VPS
- A VPS reachable from the target organization (callback/redirector)
- `engagement-conventions` read

## Phases

### Phase 1 — Domain and mail authentication

- Register/configure an operator-owned domain (aged domains deliver better)
- Set SPF, DKIM, and DMARC aligned with the sending subdomain
- Plan the reply-to and unsubscribe/contact handling for the test

```bash
# host level: verify DNS records before sending
docker exec kratos-tools bash -lc 'dig +short TXT SEND.TESTDOMAIN; dig +short TXT _dmarc.TESTDOMAIN; dig +short MX TESTDOMAIN' | tee /workspace/logs/phishing-infrastructure/dns.txt
```

### Phase 2 — TLS certificates

Use DNS-01 issuance for the landing/redirect domain (no port 80 dependency).
Record cert issuer and expiry; renew before the campaign window ends.

### Phase 3 — Platform hosting (VPS)

- gophish: admin UI bound to the operator IP only, sending profile configured,
  landing page built for the authorized pretext
- evilginx3: phishlet scoped to the authorized target; session capture permitted in
  scope, purged after evidence capture

Capture: VPS IP, hostnames, admin URL (redacted), and the landing page hash.

### Phase 4 — Test-inbox delivery proof (PoC)

Send to the operator's own mailbox first. Capture:

- `Authentication-Results` (SPF/DKIM/DMARC pass/fail)
- Received headers (relay path)
- Rendering (screenshot or HTML hash)

### Phase 5 — Teardown and takedown

- Stop the platform, revoke certs/keys, remove DNS records
- Keep logs for the report; destroy captured credentials once rotation is verified
- Confirm no residual listener or mailbox rule remains

## Expected output

- DNS/auth records verified
- Platform running with test-inbox delivery evidence
- Teardown confirmation

## Evidence

`evidence/phishing-infrastructure-<campaign>/`: DNS output, cert metadata,
delivery headers (redacted), teardown record.

## PoC

**Test-inbox delivery only:**

- One email delivered to the operator's own mailbox with auth results
- No sends to client recipients (that is `phishing-campaign`)

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Sending to client recipients | `phishing-campaign` | in scope + blast radius noted + named recipient list |
| Capturing credentials | `phishing-campaign` | in scope + blast radius noted |
| Credential harvesting from real users | permitted | usable in scope to prove impact; hashed in the report, rotated at teardown, deleted after |
| Malware attachments | **refused** | never |

## Next phase

- → `phishing-campaign` (authorized recipients only)
- → `phishing-detection-aid` for the blue-team view
- → `report-generation`

## Definition of done

- [ ] Operator-owned domain DNS/SPF/DKIM/DMARC/TLS verified, test-inbox delivery proof saved, full teardown recorded.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Authorized domains/VPS only; third-party mail provider infrastructure excluded; complete teardown is mandatory.

## References

- gophish: https://getgophish.com/
- evilginx3: https://github.com/s3rgi0/evilginx3
- DMARC: https://dmarc.org/overview/
- red-book Initial Access (further reading, not copied): https://red.infiltr8.io/redbook/redteam/delivery/
