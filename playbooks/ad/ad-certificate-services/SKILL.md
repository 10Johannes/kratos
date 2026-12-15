---
name: ad-certificate-services
description: "Assess Active Directory Certificate Services: enumerate CAs and templates, identify ESC1-ESC8 misconfigurations with certipy, and document abuse paths. Read-only template analysis; certificate requests and relay exploitation are in scope. Triggers: 'adcs', 'certificate services', 'certipy', 'esc1', 'esc8', 'vulnerable template', 'pkinit', 'certificate template', 'ad-certificate'."
attack: [T1649]
cwe: [CWE-295, CWE-284]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# AD Certificate Services (AD CS)

AD CS misconfigurations turn a domain user into a domain admin without any
password attack. Enumeration is read-only; requesting certificates and
relaying are separate gates.

## Preconditions

- Engagement initialized; DC/CA in `scope.txt`
- `engagement-conventions` read
- A domain account (any user) or anonymous LDAP access
- `kratos-tools` sandbox rebuilt (certipy required)

## Phases

### Phase 1 — Discover CAs and templates

```bash
# host level: one PowerShell-safe line; -vulnerable filters to ESC findings
docker exec kratos-tools bash -lc 'certipy find -u USER@DOMAIN.LOCAL -p PASS -dc-ip DC-IP -vulnerable -stdout 2>&1 | tee /workspace/logs/ad-certificate-services/find-vuln.txt'
```

Full enumeration (all templates, for the appendix):

```bash
docker exec kratos-tools bash -lc 'certipy find -u USER@DOMAIN.LOCAL -p PASS -dc-ip DC-IP -stdout > /workspace/logs/ad-certificate-services/find-full.txt'
```

### Phase 2 — Classify ESC conditions

| Condition | What to record |
|---|---|
| ESC1 | Template allows enrollee-supplied SAN + client-auth EKU |
| ESC2 | Any-purpose EKU or no EKU restrictions |
| ESC3 | Enrollment agent template abuse |
| ESC4 | Template ACL grants write to low-priv principals |
| ESC6 | `EDITF_ATTRIBUTESUBJECTALTNAME2` set on the CA |
| ESC7 | CA officer rights abusable |
| ESC8 | Web enrollment (HTTP) allows NTLM relay |

For each: template name, CA, the specific flag observed, and the abuse path in
words. This is the finding.

### Phase 3 — Validate flags without abuse

- Confirm the CA's web enrollment presence with a read-only request to the
  enrollment endpoint (status only)
- Confirm template ACLs from `certipy find` output (already read-only)
- Do not request a certificate; that issues a credential (gate)

### Phase 4 — Route

- ESC1/ESC6/ESC8 potential → report as High/Critical with the abuse chain
- ESC8 (relay) → `ad-coerced-auth-relay` when approved
- No misconfigurations → positive control, document the assessed templates

## Expected output

- CA list with flags (web enrollment, EDITF attributes)
- Vulnerable template table with ESC mapping
- Abuse-path narrative per finding

## Evidence

`evidence/ad-certificate-services-<domain>/`: certipy output excerpts, template
table, and a README with the abuse chain (no certificates issued).

## PoC

**Read-only analysis only:**

- `certipy find -vulnerable` output naming the template and condition
- No certificate request, no PKINIT auth, no relay

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Requesting a certificate from a vulnerable template | this playbook (certipy request) | in scope + blast radius noted |
| Using the certificate for authentication | `ad-netexec` | in scope + blast radius noted |
| ESC8 relay to the CA | `ad-coerced-auth-relay` | in scope + blast radius noted |
| Modifying CA/template configuration | permitted | CA config and template exported before the edit; restore verified |

## Next phase

- → `ad-coerced-auth-relay` for ESC8
- → `ad-privesc-lateral` for certificate-based privilege paths
- → `report-generation`

## Definition of done

- [ ] CA/template inventory enumerated and ESC findings identified with template evidence; no cert issued unless the condition holds.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Read-only template analysis does not prove issuance rights or CA compromise; PKINIT/request attempts need explicit scope.

## References

- Certipy: https://github.com/ly4k/Certipy
- Certified Pre-Owned (AD CS research): https://posts.specterops.io/certified-pre-owned-d95910965cd2
- red-book Active Directory (further reading, not copied): https://red.infiltr8.io/redbook/ad/
