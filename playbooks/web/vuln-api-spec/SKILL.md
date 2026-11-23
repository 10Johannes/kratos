---
name: vuln-api-spec
description: "Drive API testing from the contract: acquire the OpenAPI or Swagger document, build an operation inventory, test authorization per operation, probe for undocumented parameters, and check schema-level input validation. Produces the inventory the mass-assignment, BFLA and inventory playbooks consume. Triggers: 'api', 'openapi', 'swagger', 'api spec', 'operation inventory', 'api auth matrix', 'schema validation', 'rest api testing', 'vuln-api-spec'."
attack: [T1190, T1595]
wstg: [WSTG-INFO-06]
risk: high
intensity: [stealth, balanced, aggressive]
---

# Spec-Driven API Testing

Turns an API contract into a tested surface: every declared operation, its authorization
requirement, and whether the implementation matches the document. This is the entry point for the API
family — `vuln-mass-assignment`, `vuln-bfla` and `vuln-api-inventory` all start from the inventory
built here.

Postman collections are not supported. Convert them to OpenAPI offline or ask the client for the
spec; `newman` is not in the image.

## Preconditions

- Engagement initialized via `engagement-start`; API host in `scope.txt`
- `kratos-tools` running through the healthy gateway — every command via `kx`
- At least one valid credential pair (two roles if the engagement provides them), and one without
  credentials for the unauthenticated pass
- Session variables: create `/workspace/.secrets.env` once. Every command below sources it, so
  tokens stay out of the command lines and out of the evidence. The engagement directory is mounted
  at `/workspace` and is gitignored.
- `engagement-conventions` read — marker is `pwned-<engagement_id>`

```bash
docker exec kratos-tools bash -lc 'umask 077; printf "TOKEN=%s\nLOW_TOKEN=%s\n" "PASTE_USER_TOKEN" "PASTE_LOW_PRIV_TOKEN" > /workspace/.secrets.env'
```

## Phases

### Phase 1 — Acquire the specification

Try the conventional locations, then stop: a spec is a convenience, not a requirement. If none is
published, fall back to crawling (`recon-web`) and build the inventory by hand.

```bash
docker exec kratos-tools bash -lc 'for p in openapi.json openapi.yaml swagger.json v3/api-docs api-docs swagger-resources .well-known/openapi; do code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/$p"); echo "$p $code"; done | tee /workspace/logs/vuln-api-spec/candidates.txt'
```

```bash
# save whichever answered, into the engagement so the finding stays reproducible
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/openapi.json" -o /workspace/evidence/vuln-api-spec/openapi.json'
```

Copy the file into `evidence/` even when the spec was supplied by the client — a spec that changes
under the test invalidates the finding.

### Phase 2 — Build the operation inventory

Reduce the spec to what you will actually test: method, path, parameters, and the security
requirement the document claims.

```bash
# @tsv avoids nested quotes entirely: no string literals inside the jq program
# method is upper-cased here because the matrix loops pass it straight to -X
docker exec kratos-tools bash -lc 'jq -r ".paths | to_entries[] | .key as \$p | .value | to_entries[] | [(.key|ascii_upcase), \$p, (.value.security | tostring)] | @tsv" /workspace/evidence/vuln-api-spec/openapi.json | sort | tee /workspace/logs/vuln-api-spec/operations.txt'
```

```bash
docker exec kratos-tools bash -lc 'jq -r ".paths | keys[]" /workspace/evidence/vuln-api-spec/openapi.json | wc -l'
```

Write the inventory to `evidence/vuln-api-spec/README.md` as a table: operation, spec-declared auth,
parameters, and the role each credential represents. Everything later references these rows.

### Phase 3 — Authorization matrix per operation

Two passes over the same operation set: unauthenticated, then authenticated as the lowest-privilege
account. Compare against what the spec claims.

```bash
docker exec kratos-tools bash -lc 'while read -r m p _; do code=$(curl -s -o /dev/null -w "%{http_code}" -X "$m" "https://TARGET$p"); echo "$code $m $p"; done < /workspace/logs/vuln-api-spec/operations.txt | sort | tee /workspace/logs/vuln-api-spec/auth-anon.txt'
```

```bash
docker exec kratos-tools bash -lc '. /workspace/.secrets.env || exit 1; while read -r m p _; do code=$(curl -s -o /dev/null -w "%{http_code}" -X "$m" -H "Authorization: Bearer $TOKEN" "https://TARGET$p"); echo "$code $m $p"; done < /workspace/logs/vuln-api-spec/operations.txt | sort | tee /workspace/logs/vuln-api-spec/auth-user.txt'
```

Read the matrix three ways:

- `2xx` unauthenticated where the spec says auth is required — an authorization gap, report it
- `401/403` authenticated where the spec says public — auth misconfiguration, usually minor
- `405/501` — the operation exists on paper only; note it and move on

Only `GET`/`HEAD` belong in this pass. State-changing methods are sent with a marker body in Phase 5
after the surface is understood.

### Phase 4 — Undocumented parameters

The spec describes the API the developers intended. `arjun` finds the one they forgot to document.

```bash
docker exec kratos-tools bash -lc 'arjun -u "https://TARGET/api/v1/users" -m GET --stable 2>/dev/null | tee /workspace/logs/vuln-api-spec/arjun-users.txt'
```

Compare against the spec's parameter list. Anything extra is a candidate for mass assignment or
filter injection — hand it to `vuln-mass-assignment` rather than testing blindly here.

### Phase 5 — Schema-level input validation

Send structurally wrong values one at a time and watch for `500`s, stack traces, and type coercion.
A `400` with a message is correct behaviour; a `500` is the finding.

```bash
docker exec kratos-tools bash -lc '. /workspace/.secrets.env || exit 1; for body in "{\"email\":123}" "{\"email\":null}" "{\"email\":{\"a\":1}}" "{\"unknown_field\":\"pwned-ENGID\"}"; do code=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" -d "$body" "https://TARGET/api/v1/users"); echo "$code $body"; done | tee /workspace/logs/vuln-api-spec/validation.txt'
```

### Phase 6 — Confirm the boundary

Do not mutation-test the whole inventory. Pick the operations that returned surprises — unauthenticated
`2xx`, undocumented parameters, `500`s — and confirm each with a marker request that changes nothing
outside the test account.

## Expected output

- The spec, or a statement that none was published and the inventory was built from crawling
- Operation inventory: count, methods, declared auth per operation
- Authorization matrix showing every operation the spec's claim does not match
- Undocumented parameters, with the operation they belong to
- Input-validation failures evidenced by `500`s, not by intuition

## Evidence

Save under `.pentest/engagement/<target>/evidence/vuln-api-spec/`:

- `openapi.json` (or the equivalent) — exactly what was tested against
- `operations.txt`, `auth-anon.txt`, `auth-user.txt`, `validation.txt`, `arjun-*.txt`
- `README.md` — the inventory table, the credential roles used, and the interpretation

Append findings with class `vuln-api-spec`. Authorization gaps belong to `vuln-bfla` if they are
function-level and to `vuln-idor` if they are object-level; record the observation here and route it.

## PoC

**One confirmed deviation, not a list of suspicions.**

- Unauthenticated `2xx` on a spec-protected operation, captured with request and response
- A `500` from a malformed body, with the body quoted
- An undocumented parameter that changes the response, proven with two requests that differ only in
  that parameter

Marker values (`pwned-<engagement_id>`) go in string fields on disposable objects.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Writable privileged fields discovered | `vuln-mass-assignment` | target in scope; own-account objects only |
| Function-level authorization gaps | `vuln-bfla` | in scope; blast radius noted |
| Object-level authorization gaps | `vuln-idor` | in scope; two controlled accounts |
| Older or shadow versions of the same API | `vuln-api-inventory` | in scope |
| Specification missing entirely | `recon-web` then hand-built inventory | in scope |

## Next phase

- → `vuln-mass-assignment` for the create/update operations
- → `vuln-bfla` for admin-scoped operations
- → `vuln-api-inventory` when version and host sprawl appear
- → `report-generation` when the matrix is complete

## References

- OWASP API Security Top 10: https://owasp.org/API-Security/editions/2023/en/0x00-header/
- OWASP WSTG — Identify application entry points: https://owasp.org/www-project-web-security-testing-guide/
- OpenAPI Specification: https://spec.openapis.org/oas/latest.html
- arjun (parameter discovery): https://github.com/s0md3v/Arjun
