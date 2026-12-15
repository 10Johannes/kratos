---
name: vuln-graphql
description: "Test a GraphQL endpoint: introspection and schema mapping, introspection-disabled recovery, field-level authorization on queries versus mutations, and bounded cost-control checks (batching, depth, aliasing). Read-only proof by default. Triggers: 'graphql', 'introspection', 'schema', 'graphql batching', 'query depth', 'query cost', 'graphql aliasing', 'field authorization', 'graphql mutations', 'graphql-ws', 'vuln-graphql'."
attack: [T1190]
cwe: [CWE-284, CWE-20]
wstg: [WSTG-INFO-06, WSTG-ATHZ-02]
last_reviewed: 2026-12-15
risk: medium
intensity: [stealth, balanced, aggressive]
---

# GraphQL Testing

GraphQL collapses authorization into per-field resolvers, so per-endpoint checks do not apply. The
work is schema-first: enumerate what exists, then test whether each field and each mutation enforces
the caller's role.

The WebSocket transport, origin checks and cross-site hijacking live in `vuln-websocket`. This
playbook owns the schema and resolver surface.

## Preconditions

- Engagement initialized; endpoint in `scope.txt`
- `kratos-tools` running through the healthy gateway — every command via `kx`
- Endpoint known from `recon-web` (`/graphql`, `/api/graphql`, `/v1/graphql`, `/query`)
- A low-privilege credential, and a second role where the engagement supplies one
- `engagement-conventions` read — marker is `pwned-<engagement_id>`

## Phases

### Phase 1 — Introspection

```bash
docker exec kratos-tools bash -lc 'curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" --data "{\"query\":\"{__schema{queryType{name} mutationType{name} types{name kind fields{name args{name type{name kind ofType{name}}}}}}}\"}" | tee /workspace/logs/vuln-graphql/introspection.json'
```

```bash
# reduce the schema to something readable
docker exec kratos-tools bash -lc 'jq -r ".data.__schema.types[] | select(.name|startswith(\"__\")|not) | \"\(.kind) \(.name): \([.fields[]?.name] | join(\", \"))\"" /workspace/logs/vuln-graphql/introspection.json | tee /workspace/logs/vuln-graphql/schema-map.txt'
```

Record `queryType` and `mutationType` by name: they are not always `Query` and `Mutation`.

### Phase 2 — Introspection disabled

Disabled introspection is not a control, only an inconvenience. Recover the schema from what the
server still volunteers.

```bash
# field suggestions: send a misspelled field and read the "did you mean" list
docker exec kratos-tools bash -lc 'curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" --data "{\"query\":\"{ usr { id } }\"}" | tee /workspace/logs/vuln-graphql/suggestion.json'
```

```bash
# the schema may also be served over GET, or from a persisted-query manifest
docker exec kratos-tools bash -lc 'for p in "graphql?query=%7B__typename%7D" "graphql/schema" ".well-known/graphql"; do code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/$p"); echo "$code /$p"; done | tee /workspace/logs/vuln-graphql/alt-paths.txt'
```

Build the field list from suggestions and errors. If `clairvoyance` is available in the image, it
automates the same recovery; the manual path above always works.

### Phase 3 — Authorization matrix, read-only

For each query field, three probes: unauthenticated, low-privilege, and — where supplied — a second
role. Compare, do not assume.

```bash
docker exec kratos-tools bash -lc 'for q in "{ me { id email role } }" "{ users { id email role } }" "{ auditLog { id action } }"; do echo "== $q"; curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" --data "{\"query\":\"$q\"}" | head -c 400; echo; done | tee /workspace/logs/vuln-graphql/queries-anon.txt'
```

The finding is a field that returns data the caller's role should not see: `users` listing other
accounts, `auditLog`, admin-only scalars, or a `role` field on someone else's record.

Node-ID access (fetching another user's object by ID) belongs to `vuln-idor`; record the observation
and route it.

### Phase 4 — Mutations

Mutations are where field-level checks are most often missing. Test on objects you own, with marker
values, and reverse what you change.

```bash
docker exec kratos-tools bash -lc 'curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" --data "{\"query\":\"mutation { updateProfile(input:{displayName:\\\"pwned-ENGID\\\"}) { id displayName } }\"}" | tee /workspace/logs/vuln-graphql/mutation-own.txt'
```

Then test whether a mutation accepts fields the caller should not set — `role`, `isAdmin`, `ownerId`
— exactly as `vuln-mass-assignment` does over REST. The binding defect is the same class.

### Phase 5 — Bounded cost-control checks

Batching, aliasing and deep nesting reveal missing limits. Every probe here is read-only and small:
the point is whether the control exists, not how far it can be pushed.

```bash
# ten aliases of one query in a single request
docker exec kratos-tools bash -lc 'q=""; for i in $(seq 1 10); do q="$q a$i: __typename"; done; curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" --data "{\"query\":\"{$q}\"}" -o /dev/null -w "%{http_code} %{size_download}\n" | tee /workspace/logs/vuln-graphql/batching.txt'
```

```bash
# nested depth: 10 levels of a self-referencing field, if the schema has one
docker exec kratos-tools bash -lc 'curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" --data "{\"query\":\"{ a: user { friends { friends { friends { friends { id } } } } } }\"}" -o /dev/null -w "%{http_code}\n" | tee /workspace/logs/vuln-graphql/depth.txt'
```

A missing limit is a finding in the report. Do not turn it into a load test — that is availability
impact and out of scope.

### Phase 6 — Classify

- Schema exposure: introspection or suggestion-based recovery (usually informational)
- Field-level authorization: data returned to a role that should not see it
- Mutation binding: privileged field accepted (route to `vuln-mass-assignment`)
- Cost control: absent batching/depth limits (report only)

## Expected output

- Schema artifacts: full introspection, or the recovered field list and how it was obtained
- Per-field authorization results for each role used
- Mutation binding results, with the field named
- Cost-control observations, with the request that demonstrated the absence

## Evidence

`evidence/vuln-graphql-<field-or-mutation>/`:

- `introspection.json` or `suggestion.json` / `alt-paths.txt` for the disabled case
- `queries-anon.txt`, `mutation-own.txt`, `batching.txt`, `depth.txt`
- `README.md` — the schema excerpt tested and the role matrix

Append findings with class `vuln-graphql`. Name the field, not just the endpoint.

## PoC

**Read-only, and attributable to a role.**

- A query returning data outside the caller's role, with the response quoted
- A mutation that accepted a privileged field, proven by read-back
- Introspection or recovery evidence when the schema itself is the exposure

No mutations on other users' objects. No subscription data from real users.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Node-ID access to another user's object | `vuln-idor` | in scope; two controlled accounts |
| Privileged field accepted by a mutation | `vuln-mass-assignment` | in scope; own-account objects |
| State-changing business flow | `vuln-business-logic` | in scope |
| Subscription channels over WebSocket | `vuln-websocket` | in scope; read-only probe |
| Cost controls absent | `report-generation` as finding | report only; no load testing |

## Next phase

- → `vuln-websocket` for the transport and origin surface
- → `vuln-idor` / `vuln-mass-assignment` for the resolver-level flaws
- → `report-generation`

## Definition of done

- [ ] Schema mapped via introspection or recovery; field authz on queries/mutations checked with bounded cost and evidence saved.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Read-only proof by default; introspection-disabled recovery is heuristic; cost/depth probes stay bounded and never DoS.

## References

- PortSwigger — GraphQL: https://portswigger.net/web-security/graphql
- OWASP GraphQL Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html
- GraphQL — Introspection: https://graphql.org/learn/introspection/
