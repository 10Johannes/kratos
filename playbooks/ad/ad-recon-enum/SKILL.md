---
name: ad-recon-enum
description: "Enumerate an Active Directory domain: users, groups, computers, trusts, and password policy via NetExec, LDAP queries, enum4linux-ng, and kerbrute, plus BloodHound collection where approved. Read-only enumeration; credential use and dumps are in scope. Triggers: 'ad recon', 'domain enumeration', 'active directory', 'ldap enumeration', 'domain users', 'netexec enum', 'bloodhound', 'kerbrute userenum', 'enum4linux', 'ad-recon'."
attack: [T1087.002, T1615]
cwe: [CWE-200]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Active Directory Reconnaissance

Maps the domain before any attack: principals, policy, trusts, and shares. All
of it is read-only. Discovery is the deliverable; using what you discover is
in scope.

## Preconditions

- Engagement initialized; the domain controller and domain are in `scope.txt`
- `engagement-conventions` read
- Operator-approved credentials or an anonymous path (null session, guest)
- `kratos-tools` sandbox up (rebuild needed for `certipy`/`ldapsearch`/`bloodhound-python`)

## Phases

### Phase 1 — Unauthenticated discovery

```bash
# host level: one PowerShell-safe line per command
docker exec kratos-tools bash -lc 'nxc smb DC-IP 2>&1 | tee /workspace/logs/ad-recon-enum/smb-info.txt'
docker exec kratos-tools bash -lc 'enum4linux-ng -A DC-IP 2>&1 | tee /workspace/logs/ad-recon-enum/enum4linux.txt'
docker exec kratos-tools bash -lc 'kerbrute userenum -d DOMAIN.LOCAL --dc DC-IP /opt/wordlists/usernames-shortlist.txt -o /workspace/logs/ad-recon-enum/kerbrute-users.txt'
```

Record: domain name, DC hostname/OS, SMB signing, null/guest access, valid
usernames (kerbrute), and any readable policies.

### Phase 2 — Authenticated enumeration (operator-approved account)

```bash
docker exec kratos-tools bash -lc 'nxc smb DC-IP -u USER -p PASS -d DOMAIN.LOCAL --users --groups --computers --pass-pol 2>&1 | tee /workspace/logs/ad-recon-enum/authed-enum.txt'
docker exec kratos-tools bash -lc 'ldapsearch -x -H ldap://DC-IP -D "USER@DOMAIN.LOCAL" -w PASS -b "DC=domain,DC=local" "(objectClass=user)" sAMAccountName memberOf 2>&1 | tee /workspace/logs/ad-recon-enum/ldap-users.txt'
```

Build the principal inventory: users, groups (especially Domain Admins),
computers, service accounts, trusts, and lockout policy (feeds
`cred-bruteforce`).

### Phase 3 — BloodHound collection (approved)

If collection is approved, use `bloodhound-python` from the sandbox (no
execution on the DC):

```bash
docker exec kratos-tools bash -lc 'bloodhound-python -u USER -p PASS -d DOMAIN.LOCAL -ns DC-IP -c All --zip -o /workspace/logs/ad-recon-enum/bh 2>&1 | tee /workspace/logs/ad-recon-enum/bh-collect.txt'
```

Route: SharpHound-on-target collection is in scope (it executes code on a host) →
`net-reverse-shells` / post-exploit path.

### Phase 4 — Share and session mapping (read-only)

```bash
docker exec kratos-tools bash -lc 'nxc smb DC-IP -u USER -p PASS -d DOMAIN.LOCAL --shares --sessions --loggedon-users 2>&1 | tee /workspace/logs/ad-recon-enum/shares.txt'
```

Listing is the PoC; opening shares is in scope.

## Expected output

- Domain/DC fingerprint, password policy, principal inventory
- Share and session listings
- BloodHound ZIP (if approved)

## Evidence

`evidence/ad-recon-enum-<domain>/`: the enumeration logs, principal counts, and
a README with the attack-surface summary.

## PoC

**Read-only inventory only:**

- Domain name, policy values, user/group/computer listings, share listing
- No share contents, no dumps, no credential use beyond the approved account

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Opening shares / reading files | `ad-netexec` share access path | in scope + blast radius noted |
| Credential dumping | `ad-netexec` / post-exploit | in scope + blast radius noted |
| SharpHound execution on a host | post-exploit path | in scope + blast radius noted |
| Kerberoasting from the inventory | `ad-kerberos` | in scope + blast radius noted |

## Next phase

- → `ad-kerberos` / `ad-certificate-services` / `ad-privesc-lateral`
- → `report-generation`

## Definition of done

- [ ] Users/groups/computers/trusts/policy enumerated via LDAP/NetExec/kerbrute and saved.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Enumeration is limited to the approved domain/hosts; LDAP/NetExec may alert or lock out accounts; output is a snapshot.

## References

- NetExec: https://www.netexec.wiki/
- BloodHound: https://bloodhound.readthedocs.io/
- kerbrute: https://github.com/ropnop/kerbrute
- red-book Active Directory (further reading, not copied): https://red.infiltr8.io/redbook/ad/recon/
