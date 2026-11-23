---
name: vuln-graphql-websocket
description: "Test GraphQL and WebSocket attack surfaces: introspection and schema review, batching and depth abuse checks, authorization gaps on queries versus mutations, and WebSocket origin/message-authentication checks. Proof-first: read-only queries and handshake/origin evidence. Triggers: 'graphql', 'introspection', 'schema', 'graphql batching', 'query depth', 'websocket', 'ws security', 'socket.io', 'graphql-ws', 'subscription'."
attack: [T1190]
risk: medium
intensity: [stealth, balanced, aggressive]
---

# GraphQL & WebSocket Testing

Both surfaces bypass classic per-endpoint authorization models, so the work is
schema-first: enumerate what exists, then test whether authorization is applied
per field and per operation. PoC is read-only.

## Preconditions

- Engagement initialized; target in `scope.txt`
- `engagement-conventions` read
- `kratos-tools` sandbox up
- Endpoint discovered by `recon-web` / `recon-secrets-osint` (`/graphql`, `/graphql-ws`, `/socket.io`)

## Phases

### Phase 1 — GraphQL introspection

```bash
# host level: one PowerShell-safe line
docker exec kratos-tools bash -lc 'curl -s -X POST https://TARGET/graphql -H "Content-Type: application/json" --data "{\"query\":\"{__schema{types{name fields{name}}}}\"}" | tee /workspace/logs/vuln-graphql-websocket/introspection.json'
```

- Introspection enabled → schema in hand; map queries, mutations, subscriptions, and admin-only types
- Disabled → try field suggestions and error messages to enumerate types

### Phase 2 — Authorization matrix (read-only)

For each query type, test with the lowest-privilege account and no auth:

- Own data only? (IDOR on node IDs — cross-check `vuln-idor`)
- Admin fields reachable?
- Mutations: are authorization checks per-field or only per-endpoint?

Record responses; do not execute mutations that change state beyond your own
disposable object.

### Phase 3 — Abuse checks (bounded)

- **Batching**: 10 aliases in one request — does rate-limiting apply per request or per field?
- **Depth/complexity**: nested query at depth 10 — rejected or executed?
- **Field duplication**: same expensive field ×20 — cost controls?

All probes read-only and paced; a missing cost control is a finding, not a reason
to push further.

### Phase 4 — WebSocket surfaces

- Handshake: inspect `Sec-WebSocket-Protocol`, auth token placement (query string vs header)
- Origin check: connect with a foreign `Origin` header — accepted?
- Message auth: send an unauthenticated message and compare with the authenticated response
- Subscriptions: can you subscribe to another user's topic/channel? (read-only probe)

```bash
# host level: handshake check with a foreign origin (no frames sent)
docker exec kratos-tools bash -lc 'curl -s -i -N --max-time 5 https://TARGET/graphql-ws -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Origin: https://pwned-ENGID.example" | tee /workspace/logs/vuln-graphql-websocket/ws-handshake.txt'
```

Accepted foreign origin = CSWSH exposure (finding); do not flood frames.

### Phase 5 — Classify

Schema exposure, missing field-level auth, absent cost controls, foreign-origin
acceptance, unauthenticated subscriptions. Route IDOR-shaped results to
`vuln-idor`, auth flaws to `vuln-auth-session`.

## Expected output

- Introspection/schema artifacts (or the negative)
- Authorization matrix per query/mutation
- Bounded abuse results (batching/depth)
- WebSocket handshake result with origin verdict

## Evidence

`evidence/vuln-graphql-websocket-<surface>/`: requests/responses, schema excerpt,
and a README with the authorization verdicts.

## PoC

**Read-only proof:**

- Introspection result or field-suggestion evidence
- Unauthorized read of a *non-sensitive* schema field or your own object
- Foreign-origin handshake acceptance

No mutations beyond own objects, no subscription data from real users.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Reading other users' data via GraphQL/WS | `vuln-idor` | in scope + blast radius noted |
| State-changing mutations (admin, payments) | `vuln-business-logic` | in scope + blast radius noted |
| Message-frame flooding | **refused** | never (availability risk) |
| Subscription to real user channels | `report-generation` as finding | in scope + blast radius noted |

## Next phase

- → `vuln-idor` / `vuln-auth-session` for the underlying flaws
- → `report-generation`

## References

- PortSwigger — GraphQL: https://portswigger.net/web-security/graphql
- OWASP — GraphQL Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html
- OWASP — WebSocket Security: https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
