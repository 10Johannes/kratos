---
name: ad-bloodhound
description: "Collect and analyze Active Directory attack paths with BloodHound: remote collection via bloodhound-python, ingest, and the standard queries (shortest path to DA, kerberoastable, delegation, session edges). Collection only; executing a path is in scope. Triggers: 'bloodhound', 'sharphound', 'attack path', 'shortest path', 'graph analysis', 'bloodhound-python', 'session collection', 'ad-bloodhound'."
attack: [T1087.002, T1069.002]
cwe: [CWE-200, CWE-284]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# BloodHound Collection & Path Analysis

Turns the AD inventory into a graph of abusable edges. Collection is read-only
LDAP/RPC; executing a discovered path belongs to other, in scope playbooks.

## Preconditions

- Engagement initialized; DC in `scope.txt`
- `engagement-conventions` read
- Operator-approved domain credentials
- `kratos-tools` rebuilt (bloodhound-python)
- A BloodHound CE instance available to the operator for ingest/analysis

## Phases

### Phase 1 — Remote collection (no code on the DC)

```bash
# host level: one PowerShell-safe line
docker exec kratos-tools bash -lc 'bloodhound-python -u USER -p PASS -d DOMAIN.LOCAL -ns DC-IP -c All --zip -o /workspace/logs/ad-bloodhound 2>&1 | tee /workspace/logs/ad-bloodhound/collect.txt'
```

`-c All` includes users, groups, computers, sessions, trusts, GPOs, and ACLs.
If sessions are sparse, repeat collection after normal business hours or use
the operator's on-host option (in scope).

### Phase 2 — SharpHound on-host (in scope)

Running SharpHound on a target is code execution on a host — it requires the
post-exploitation gate. Collection is then performed through
`net-reverse-shells` / post-exploit, not from the sandbox.

### Phase 3 — Ingest and baseline queries

Ingest the ZIP into BloodHound CE, then run the standard set and record results
in text form for the report:

| Query | Purpose |
|---|---|
| Shortest path to Domain Admins | the headline chain |
| Kerberoastable users with paths | feeds `ad-kerberos` |
| AS-REP roastable users | feeds `ad-kerberos` |
| Unconstrained delegation | feeds `ad-privesc-lateral` |
| Users with admin rights to computers | lateral map |
| Sessions on high-value hosts | where DA tokens live |
| GPO control paths | feeds `ad-privesc-lateral` |

### Phase 4 — Summarize the graph

For each candidate path: nodes, edges (ACL, session, delegation), and required
actions. This summary is the deliverable; each edge carries its own gate.

## Expected output

- Collection ZIP + collection log
- A path table (source → edge → target) for the top 3–5 chains

## Evidence

`evidence/ad-bloodhound-<domain>/`: collection log, path table, and the ZIP
(stored in `logs/`, referenced by hash).

## PoC

**Collection + analysis only:**

- Collection log, principal/edge counts, and the top path summarized in text
- No edge executed (no ACL write, no session token use, no delegation abuse)

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Executing a discovered path | the owning playbook (`ad-privesc-lateral`, `ad-kerberos`, …) | in scope + blast radius noted |
| SharpHound on a target host | post-exploit path | in scope + blast radius noted |
| Session token theft | `ad-privesc-lateral` | in scope + blast radius noted |

## Next phase

- → `ad-privesc-lateral` for the graph's privesc chains
- → `ad-kerberos` for roastable accounts
- → `report-generation`

## Definition of done

- [ ] Collection completes without credential overreach; analysis queries and shortest-path evidence are saved (read-only).
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Collection needs valid domain credentials/network access; graph snapshots age and do not prove exploitability without validation.

## References

- BloodHound: https://bloodhound.readthedocs.io/
- bloodhound-python: https://github.com/dirkjanm/BloodHound.py
- red-book Active Directory (further reading, not copied): https://red.infiltr8.io/redbook/ad/
