---
name: cloud-entra
description: "Assess Microsoft Entra ID (Azure AD) tenants with an approved token or app registration: identity, tenant posture, directory role enumeration, and conditional-access observations via Microsoft Graph. Read-only; token escalation and data access are in scope. Triggers: 'entra', 'azure ad', 'microsoft graph', 'tenant', 'conditional access', 'app registration', 'service principal', 'oauth consent', 'cloud-entra'."
attack: [T1078.004]
cwe: [CWE-284, CWE-269]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Microsoft Entra ID Assessment

Read-only tenant mapping through Microsoft Graph. Token acquisition methods
(device code, app registration) are operator-provided; data access beyond the
tenant profile is in scope.

## Preconditions

- Engagement initialized; tenant domain in `scope.txt`
- `engagement-conventions` read
- Operator-provided access token (or approval to run device-code flow)
- `kratos-tools` sandbox up

## Phases

### Phase 1 — Token review (no Graph calls)

- Decode the JWT payload locally (header/claims) and record: `aud`, `tid`,
  `scp`/`roles`, expiry. Do not paste the raw token into notes.

### Phase 2 — Tenant profile

```bash
# host level: one PowerShell-safe line (TOKEN from the operator's vault)
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://graph.microsoft.com/v1.0/organization" | jq ".value[0] | {displayName, id, verifiedDomains}" | tee /workspace/logs/cloud-entra/organization.json'
```

Redact tenant id in the report body; keep the full value in `logs/`.

### Phase 3 — Directory roles and principals (read-only, scoped)

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://graph.microsoft.com/v1.0/directoryRoles?\$top=10" | jq ".value[] | {displayName, roleTemplateId}" > /workspace/logs/cloud-entra/roles.json; curl -s -H "Authorization: Bearer TOKEN" "https://graph.microsoft.com/v1.0/users?\$top=5" | jq ".value[] | {userPrincipalName, accountEnabled}" > /workspace/logs/cloud-entra/users-sample.json'
```

Sample only; mass enumeration of users is not necessary for the posture finding.

### Phase 4 — Application and consent posture

- List app registrations / service principals the token can read
- Note overly broad Graph permissions and any admin-consent grants
- Check for expired/soon-expiring secrets on apps (metadata only)

### Phase 5 — Conditional access observations

- List policies, note gaps (no MFA for admins, legacy auth allowed)
- Do not test authentication flows against real accounts

## Expected output

- Tenant profile (redacted ids)
- Role assignment sample + principal counts
- App/consent posture notes
- Conditional-access gaps

## Evidence

`evidence/cloud-entra-<tenant>/`: redacted JSON excerpts and a README with the
Graph endpoints used.

## PoC

**Read-only Graph calls only:**

- Organization profile, role/principal samples, policy listing
- Sign-in, token and data access only under the preflight, purpose-bound to the engagement

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Reading mail/files/Teams data | permitted | purpose-bound to the engagement; access manifest recorded |
| Adding app secrets / consent grants | this playbook (app/consent path) | in scope + blast radius noted |
| Token escalation (refresh abuse, device code against real users) | permitted | in contracted scope; blast radius noted |

## Next phase

- → `cloud-aws` / `cloud-kubernetes` when present
- → `report-generation`

## Definition of done

- [ ] Tenant identity/roles/conditional-access observations saved via Graph read-only; token provenance recorded.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Requires an approved token/app registration; token escalation and data access need continuation; guest/other tenants excluded.

## References

- Microsoft Graph REST API: https://learn.microsoft.com/graph/api/overview
- Entra ID security best practices: https://learn.microsoft.com/entra/identity/
- red-book Cloud & CI/CD (further reading, not copied): https://red.infiltr8.io/redbook/cloud-cicd-pentesting/
