---
name: vuln-idor
description: "Test for Insecure Direct Object References: inventory the object references (IDs, UUIDs, filenames) that requests carry, swap them between two controlled test accounts, diff responses for authorization failures, and check vertical admin-object access read-only. Proof-first: read-only retrieval of a second controlled account's object; mass enumeration and writes continue in scope. Triggers: 'idor', 'insecure direct object reference', 'broken access control', 'bola', 'horizontal privilege escalation', 'authorization bypass', 'object reference', 'response diffing'."
cwe: [CWE-639, CWE-284]
wstg: [WSTG-ATHZ-04]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Insecure Direct Object References — Authorization Testing

Covers object-level authorization failures: **horizontal** (one user reading
another same-role user's objects) and **vertical** (a low-priv user reading
admin-role objects) — tested read-only with controlled accounts. Guessable
ID spaces are assessed for impact, but mass enumeration and any
write/modification are in scope (see Continuation).

Not covered here: function-level authorization logic beyond read checks,
forced-browsing content discovery (`recon-web` owns directory fuzzing).

## Preconditions

- Engagement initialized (`engagement-start`); target in `scope.txt`
- `engagement-conventions` read — for this class the PoC marker is the controlled-account retrieval itself
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)
- **Controlled test accounts**: ideally two operator-provided accounts (A and B, same role) — record both in the engagement metadata. If only one account exists, test own-object session binding instead (Phase 2)
- Authenticated access noted: capture both accounts' session tokens/cookies and which objects each owns

## Phases

### Phase 1 — Object-reference inventory

Purpose: list every object reference the app exposes in requests, and its
pattern.

Sources: `recon-web` output plus manual browsing — capture requests as each
account walks the app's object pages. Reference shapes to log: numeric IDs
(`/api/orders/1042`), UUIDs, filenames (`/files/invoice_2026-q1.pdf`),
usernames in paths, composite keys, tokens in URLs.

**Harvest, do not enumerate.** A random UUIDv4 is not brute-forceable but is routinely handed out in
responses: list endpoints (`/api/users`, `/api/orders`), sitemaps, exported files, embedded JS and
earlier traffic logs. Collect every identifier shape any response ever returned, then test those
values across accounts. "UUIDv4 = effectively not enumerable" is only true when no response leaks
one — check first and record where they came from.

```bash
# host level: ONE PowerShell-safe line; outer quotes always single
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/vuln-idor'
docker exec kratos-tools bash -lc 'curl -s -b "SESSION=ACCOUNT-A" "https://TARGET/api/orders" | jq -r ".[].id" | tee /workspace/logs/vuln-idor/refs-orders.txt'
```

Record in `logs/vuln-idor/inventory.md`: endpoint · reference shape · owner
account · pattern (sequential / random UUID / opaque).

### Phase 2 — Horizontal testing (controlled accounts)

Purpose: does the server check object ownership, not just session validity?

With two accounts (A and B, same role):

1. As B, create or note one object, then fetch it as B — proves it exists and records the legit view
2. As A, request B's object — **read-only (GET) only**

```bash
docker exec kratos-tools bash -lc 'curl -s -D /workspace/logs/vuln-idor/b-own.headers -o /workspace/logs/vuln-idor/b-own.json -w "%{http_code}" -b "SESSION=ACCOUNT-B" "https://TARGET/api/orders/1043" | tee /workspace/logs/vuln-idor/b-own.status'
docker exec kratos-tools bash -lc 'curl -s -D /workspace/logs/vuln-idor/a-reads-b.headers -o /workspace/logs/vuln-idor/a-reads-b.json -w "%{http_code}" -b "SESSION=ACCOUNT-A" "https://TARGET/api/orders/1043" | tee /workspace/logs/vuln-idor/a-reads-b.status'
```

A returning 200 with B's object content = broken object-level authorization.

**A 200 is not proof on its own.** Establish identity, ownership and expected permissions separately
before calling it BOLA:

- A `200` whose body says permission denied / login required is a false positive — read the body.
- An endpoint that answers `200` **without** credentials proves nothing about authorization; the
  artifact is a `401 → 200` transition on the same URL with the credential present.
- Matching bodies alone are not enough when both accounts see their own empty list — confirm B's
  *specific* object (an identifier you harvested in Phase 1) came back to A.

Where the recording proxy or saved traffic is available, replay the **same request under identity A
and identity B** and diff the two recorded exchanges (status, size, identity-bound fields) instead
of hand-picking JSON files.

With one account only: test own-object session binding — fetch your own
object unauthenticated and from a logged-out second session; unauthenticated
retrieval of a private object is itself an authz failure.

### Phase 3 — Response diffing

Purpose: make the A-vs-B comparison mechanical and save it as evidence.

```bash
docker exec kratos-tools bash -lc 'wc -c /workspace/logs/vuln-idor/b-own.json /workspace/logs/vuln-idor/a-reads-b.json | tee /workspace/logs/vuln-idor/diff-sizes.txt'
docker exec kratos-tools bash -lc 'jq -r "[.owner,.email]|@csv" /workspace/logs/vuln-idor/b-own.json /workspace/logs/vuln-idor/a-reads-b.json | tee /workspace/logs/vuln-idor/diff-owner.txt'
```

Diff across three axes: **status** (200 vs 403/404), **size** (near-identical
to B's legit view suggests the full object was returned), **privacy fields**
(owner/email/address — B's values present in A's copy is the smoking gun;
adjust field names to the object shape).

### Phase 4 — Vertical testing (check-only)

As the low-priv account, single GETs against admin-role objects/endpoints —
check-only here, though writes are permitted in scope:

```bash
docker exec kratos-tools bash -lc 'curl -s -o /dev/null -w "%{http_code}" -b "SESSION=ACCOUNT-A" "https://TARGET/api/admin/users" | tee /workspace/logs/vuln-idor/vertical-admin-users.txt'
```

Record the status matrix per admin endpoint (200 = finding; 403 = enforced;
404 = masked - note which). If a 200 lands, capture one response as evidence
and continue - reading further admin data is in scope.

Function-level checks beyond a plain GET status matrix:

| Vector | Probe |
|---|---|
| method swap | same path with `PUT` / `PATCH` / `DELETE` / `POST` as the low-priv account (writes: blast radius noted) |
| version downgrade | `/v2/admin/x` -> `/v1/admin/x` (older version may carry weaker authz) |
| batch / bulk injection | append an admin object id to a bulk body (`ids[]`, array payload) on an allowed endpoint |
| alternate paths | trailing slash, case, `%2f`, `/api/admin` alias |

### Phase 5 — Enumeration feasibility note

Assess (without executing) whether the ID space is guessable: sequential
integers → trivially enumerable; UUIDv4 → effectively not; mixed patterns →
partial. This multiplies impact in the findings entry — a single
controlled-account PoC plus a guessable ID space describes the full risk in
the report without enumerating real users' objects. **Mass enumeration is
in scope.**

Intensity:

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| endpoints tested | key object endpoints, manual | every reference seen while browsing | full inventory + vertical endpoint matrix |
| requests per endpoint | A→B swap | A→B and B→A | both directions + unauthenticated variant |

## Expected output

- The evidence pair: B's legit fetch (baseline) and A's 200 retrieval of B's object
- Diff showing matching size and B's privacy fields inside A's response
- Vertical matrix: one status per admin endpoint probed
- Failure modes: 403/404 on the swap → object-level authz enforced there (record, move on); a 404 that differs from B's 200 → verify the object ID is correct before concluding
- Single-account mode: unauthenticated fetch of own private object returns 200 → finding

## Evidence

`evidence/vuln-idor-<endpoint>/` under `.pentest/engagement/<target-slug>/`:

- `b-own.*` + `a-reads-b.*` — both sides of the pair (headers, bodies, statuses)
- `diff-*.txt` — the mechanical comparison
- `README.md` — accounts used (A/B identifiers), object IDs, endpoint, enumeration-feasibility note

`findings.md` entry per conventions — CVSS typically High (AV:N/AC:L/PR:L,
C:H). Note in the entry that the PoC is the controlled-account retrieval
itself.

## PoC

**Read-only retrieval of a second controlled account's object — nothing beyond:**

- Default PoC: A's GET returns B's object (200 + B's fields), captured as the evidence pair
- The retrieval IS the marker for this class — note it explicitly in the `findings.md` entry
- Marker first: retrieval of a controlled account's object proves it. Writes and mass enumeration continue in scope with blast radius recorded.

**E3 artifact without exfiltration (mass read):** fetch N object ids, then record only the **count** of reachable objects, the response **schema** (field names and types), and a **sha256 per row**. Delete the bodies. That proves mass reach across the tenant boundary to Critical without storing a single client record.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Mass enumeration of object IDs | this playbook (enumeration) | in scope + blast radius noted |
| Writes / modification / deletion of other users' objects | this playbook (write path) | in scope + blast radius noted |
| Other users' PII beyond the controlled accounts | `report-generation` as finding | in scope + blast radius noted |
| Vertical escalation (acting with admin capability) | `post-exploit` (M5) | in scope + blast radius noted |

Continue past the controlled-account retrieval when the finding needs it and the target is in
scope: mass enumeration, writes and deletes on other objects, and vertical escalation are
available under the continuation conditions. Record the blast radius before a write or a mass run.

## Next phase

- → `vuln-auth-session` when object access ties to token/session handling
- → `report-generation` when testing wraps
- → routes above continue when the target set is in scope; record blast radius before writes or mass enumeration

## Definition of done

- [ ] Object reference inventory, two-controlled-account swap, 401->200/200-not-proof rule and enumeration feasibility recorded with evidence.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Requires two controlled accounts or approved test objects; only B's specific object proof, no production mass-read; routing is not authorization.

## References

- OWASP — Broken Access Control (Top 10 A01): https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- PortSwigger — Access control vulnerabilities: https://portswigger.net/web-security/access-control
- OWASP WSTG (Authorization testing): https://owasp.org/www-project-web-security-testing-guide/
- jq — documentation: https://jqlang.github.io/jq/
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
