---
name: vuln-subdomain-takeover
description: "Verify subdomain takeover candidates from dangling DNS records: provider fingerprinting, claim-free proof, and scoped remediation evidence. Never claims the resource without explicit agent decision, in scope. Triggers: 'subdomain takeover', 'dangling cname', 'dns takeover', 'unclaimed bucket', 'github pages takeover', 'heroku takeover', 'azure takeover', 'takeover'."
attack: [T1584.001]
cwe: [CWE-284, CWE-350]
wstg: [WSTG-INFO-04, WSTG-CONF-02]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Subdomain Takeover Verification

A dangling CNAME/NS pointing at a deprovisioned third-party resource is a
takeover candidate. This playbook **verifies** the candidate with provider
fingerprints and documents the exposure; claiming the resource is in scope and
usually out of scope.

## Preconditions

- Engagement initialized; the affected hostname is in `scope.txt`
- `recon-domain` produced dangling-CNAME candidates
- `engagement-conventions` read
- `kratos-tools` sandbox up

## Phases

### Phase 1 — Confirm the DNS state

```bash
# host level: one PowerShell-safe line
docker exec kratos-tools bash -lc 'dig +short CNAME SUB.TARGET; dig +short A SUB.TARGET; dig +short NS SUB.TARGET' | tee /workspace/logs/vuln-subdomain-takeover/dns.txt
```

Candidate = CNAME to a third-party name **that does not resolve**, or an NS
record pointing at a deprovisioned DNS provider.

### Phase 2 — Fetch and fingerprint

```bash
docker exec kratos-tools bash -lc 'curl -s -i --max-time 15 https://SUB.TARGET/ | tee /workspace/logs/vuln-subdomain-takeover/response.txt'
```

Match the response body/headers against provider fingerprints:

| Signal in body | Likely provider |
|---|---|
| "There isn't a GitHub Pages site here" | GitHub Pages |
| "NoSuchBucket" / "The specified bucket does not exist" | AWS S3 |
| "No such app" / "heroku | no such app" | Heroku |
| "This domain is not configured" / 404 from Azure | Azure App Service |
| "Domain not found" (Shopify) | Shopify |
| "project not found" / "404 (Netlify)" | Netlify |
| "Fastly error: unknown domain" | Fastly |

Fingerprint match + unclaimed provider resource = confirmed takeover exposure.

### Phase 3 — Prove without claiming

The proof is: dangling record + provider-specific unclaimed response. Do not
register the bucket/app/repo. If the client asks for full proof, that requires
explicit approval and a provider account under the operator's control.

### Phase 4 — Impact and remediation

Assess what the hostname trusts: cookies scoped to the parent domain, CORS
allowlists, OAuth redirect URIs, CSP sources. Document the remediation:
remove the dangling record or reclaim the resource.

## Expected output

- DNS evidence of the dangling record
- Provider fingerprint match with the unclaimed response
- Impact notes (which trust relationships the hostname carries)

## Evidence

`evidence/vuln-subdomain-takeover-<host>/`: DNS output, response pair, fingerprint
citation, and a README with impact and remediation.

## PoC

**Claim-free verification only:**

- A dangling-record signature plus the provider's unclaimed-resource response
- No resource registration, no content served from the hostname

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Claiming the bucket/app/repo to prove impact | permitted in scope | provider account under operator control; release plan recorded |
| Serving content from the hostname | permitted | claim only on explicit agent decision; released after evidence |
| Using the hostname in a phishing/OAuth chain | `phishing-*` (M6) | in scope + blast radius noted + contracted scope |

## Next phase

- → `report-generation` (takeover findings are report-only unless claiming is approved)
- → `phishing-infrastructure` (M6) only with explicit scope

## Definition of done

- [ ] Dangling DNS/provider fingerprint verified with claim-free proof and scoped remediation evidence.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Never claims the resource without an explicit agent decision and scope; provider fingerprints change; DNS TTL delays verification.

## References

- OWASP — Subdomain Takeover: https://owasp.org/www-community/attacks/Subdomain_takeover
- can-i-take-over-xyz (fingerprints): https://github.com/EdOverflow/can-i-take-over-xyz
- red-book Reconnaissance (further reading, not copied): https://red.infiltr8.io/redbook/redteam/recon/
