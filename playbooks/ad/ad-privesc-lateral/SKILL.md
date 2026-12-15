---
name: ad-privesc-lateral
description: "Validate Active Directory privilege-escalation and lateral-movement paths: ACL abuse, delegation (unconstrained/constrained/RBCD), GPO control, and admin-rights mapping. Validation is read-only; exploitation is in scope. Triggers: 'ad privesc', 'acl abuse', 'genericall', 'writedacl', 'delegation', 'rbcd', 'unconstrained delegation', 'gpo abuse', 'lateral movement', 'ad-privesc'."
attack: [T1098, T1484, T1550.002]
cwe: [CWE-269, CWE-732]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# AD Privilege Escalation & Lateral Movement

Takes the BloodHound graph and validates each candidate edge with read-only
checks. Writing to an ACL, abusing delegation, or moving laterally are separate
actions with their own gates.

## Preconditions

- Engagement initialized; affected hosts in `scope.txt`
- `engagement-conventions` read
- Approved credentials; BloodHound paths from `ad-bloodhound`
- `kratos-tools` sandbox up (impacket + netexec present)

## Phases

### Phase 1 — Validate ACL edges (read-only)

```bash
# host level: one PowerShell-safe line
docker exec kratos-tools bash -lc 'nxc ldap DC-IP -u USER -p PASS -d DOMAIN.LOCAL --find-delegation 2>&1 | tee /workspace/logs/ad-privesc-lateral/delegation.txt'
docker exec kratos-tools bash -lc 'ldapsearch -x -H ldap://DC-IP -D "USER@DOMAIN.LOCAL" -w PASS -b "DC=domain,DC=local" "(objectClass=*)") 2>/dev/null | head -200 > /workspace/logs/ad-privesc-lateral/ldap-sample.txt'
```

Read the ACLs from BloodHound output instead of hand-querying when possible.
Confirm the edge exists and note the exact principal pair:
`user → GenericAll → group`, `user → WriteDACL → OU`, etc.

### Phase 2 — Validate delegation

- **Unconstrained**: computers with `TRUSTED_FOR_DELEGATION`
- **Constrained**: `msDS-AllowedToDelegateTo` entries
- **RBCD**: `msDS-AllowedToActOnBehalfOfOtherIdentity` present

`certipy find` and BloodHound both surface these; cross-check with
`--find-delegation` above.

### Phase 3 — Validate GPO control

From BloodHound: who can edit which GPO, and which OUs it links to. Map to a
concrete effect (local admin group, script, security setting) without deploying
any modification.

### Phase 4 — Validate session/admin positions

From `ad-netexec` mapping: hosts where the approved account is local admin
(`Pwn3d!`), and sessions of higher-privileged users. This defines where lateral
movement *could* go — not where it goes.

### Phase 5 — Path summary

For each chain: entry principal → edge → intermediate → target privilege.
Record required actions and the gate each crosses.

## Expected output

- Confirmed ACL/ delegation/ GPO edges with exact principals
- Admin-position map from validated credentials
- Top chains with per-step gates

## Evidence

`evidence/ad-privesc-lateral-<domain>/`: the edge table, delegation output, and
README with chain narratives.

## PoC

**Validation only:**

- Edge confirmed (template/ACL/delegation flag) with read-only queries
- No ACL writes, no delegation tickets, no GPO deployment, no lateral session

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Writing an ACL (GenericAll/WriteDACL abuse) | this playbook (ACL write) | in scope + blast radius noted |
| RBCD / delegation abuse | `net-reverse-shells` + post-exploit | in scope + blast radius noted |
| GPO deployment | permitted in scope | change window and rollback recorded |
| Lateral session to another host | post-exploit path | in scope + blast radius noted |

## Next phase

- → `ad-kerberos` / `ad-certificate-services` for credential/ticket steps
- → `report-generation`

## Definition of done

- [ ] ACL/delegation/GPO paths listed with object-level evidence; validation read-only, exploitation only under its condition.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- ACL/GPO analysis cannot reveal every effective permission without live validation; RBCD/delegation edits need rollback.

## References

- BloodHound: https://bloodhound.readthedocs.io/
- Impacket: https://github.com/fortra/impacket
- red-book Active Directory (further reading, not copied): https://red.infiltr8.io/redbook/ad/
