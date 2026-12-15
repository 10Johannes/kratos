---
name: vuln-api-inventory
description: "Find API versions and hosts that are forgotten rather than secured: deprecated and shadow versions, staging and gateway hosts, and exposed documentation and actuator endpoints. Compares authorization posture across versions instead of testing a single known surface. Triggers: 'api inventory', 'shadow api', 'deprecated api', 'api versioning', 'swagger exposure', 'actuator', 'api9', 'improper inventory management', 'old api version', 'vuln-api-inventory'."
attack: [T1595, T1190]
cwe: [CWE-200, CWE-284]
wstg: [WSTG-INFO-06, WSTG-CONF-05]
last_reviewed: 2026-12-15
risk: medium
intensity: [stealth, balanced, aggressive]
---

# API Inventory and Version Sprawl

Every API grows a second, older surface that nobody hardened. This playbook finds the versions,
hosts, and documentation endpoints that are still reachable, then tests whether the old one carries
the new one's authorization.

This is OWASP API9. It feeds `vuln-api-spec` for each version it discovers, and every host it names
must already be in `scope.txt` — an out-of-scope host is a report line, not a target.

## Preconditions

- Engagement initialized via `engagement-start`; every candidate host in `scope.txt`
- `kratos-tools` running through the healthy gateway — every command via `kx`
- The version you are already testing, established by `vuln-api-spec`
- Session variables: create `/workspace/.secrets.env` once. Every command below sources it, so
  tokens stay out of the command lines and out of the evidence.
- `engagement-conventions` read — marker is `pwned-<engagement_id>`

```bash
docker exec kratos-tools bash -lc 'umask 077; printf "TOKEN=%s\nLOW_TOKEN=%s\n" "PASTE_USER_TOKEN" "PASTE_LOW_PRIV_TOKEN" > /workspace/.secrets.env'
```

## Phases

### Phase 1 — Version enumeration on a known host

Version paths are guessable. Enumerate them, and compare what each returns for the same operation.

```bash
docker exec kratos-tools bash -lc 'for v in v1 v2 v3 v4 beta internal legacy; do for op in health users me; do code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/api/$v/$op"); echo "$code /api/$v/$op"; done; done | sort | tee /workspace/logs/vuln-api-inventory/versions.txt'
```

Also check the header form where the gateway routes on a version header rather than the path:

```bash
docker exec kratos-tools bash -lc 'for v in 1 2 3; do code=$(curl -s -o /dev/null -w "%{http_code}" -H "Accept-Version: $v" "https://TARGET/api/users"); echo "$code Accept-Version:$v"; done | tee /workspace/logs/vuln-api-inventory/version-headers.txt'
```

A version path that answers `200` is not a finding by itself — the finding is when it answers
*differently* on authorization.

### Phase 2 — Documentation and management endpoints

Published API docs describe the surface; management endpoints describe the host. Both are worth
enumerating on every version you found.

```bash
docker exec kratos-tools bash -lc 'for p in v3/api-docs swagger-ui/index.html swagger-resources api-docs openapi.json actuator actuator/health actuator/env actuator/mappings actuator/configprops health metrics debug; do code=$(curl -s -o /dev/null -w "%{http_code}" "https://TARGET/$p"); echo "$code /$p"; done | sort -r | tee /workspace/logs/vuln-api-inventory/docs.txt'
```

`actuator/env` and `actuator/configprops` returning `200` is a serious finding: they frequently carry
credentials. Capture the response, then stop — do not walk the rest of the tree.

### Phase 3 — Shadow hosts

Hosts serving the same API outside the documented set: staging, uat, dev, legacy, internal, a
gateway in front of a service, and the service's own hostname. Only hosts already in `scope.txt` may
be touched.

```bash
docker exec kratos-tools bash -lc 'for h in api api-staging api-dev api-uat api-gateway api-legacy; do code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 "https://$h.DOMAIN/"); echo "$code $h.DOMAIN"; done | tee /workspace/logs/vuln-api-inventory/hosts.txt'
```

Cross-check against `recon-domain` output — a subdomain that resolves and answers is a candidate, and
one that is in scope is testable. Anything out of scope goes in the report as an observation.

### Phase 4 — Compare authorization across versions

The core of this playbook. Pick one operation that is protected on the current version, and ask the
old one for it with the same credential — then without it.

```bash
docker exec kratos-tools bash -lc '. /workspace/.secrets.env || exit 1; for v in v1 v2 v3; do for auth in "Authorization: Bearer $TOKEN" "Authorization: Bearer invalid"; do code=$(curl -s -o /dev/null -w "%{http_code}" -H "$auth" "https://TARGET/api/$v/admin/users"); echo "$code /api/$v/admin/users [$auth]"; done; done | tee /workspace/logs/vuln-api-inventory/cross-version.txt'
```

The finding is a row where an old version returns `200` while the current one returns `401/403`, with
the same credential and the same operation. A version that returns `404` is gone; record it and move
on.

### Phase 5 — Spec diff between versions

Where two versions publish a spec, the diff names exactly what changed — and what the old version
still accepts.

```bash
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/api/v2/openapi.json" -o /workspace/logs/vuln-api-inventory/openapi-v2.json; curl -s "https://TARGET/api/v3/openapi.json" -o /workspace/logs/vuln-api-inventory/openapi-v3.json; jq -r ".paths | keys[]" /workspace/logs/vuln-api-inventory/openapi-v2.json | sort > /workspace/logs/vuln-api-inventory/v2-paths.txt; jq -r ".paths | keys[]" /workspace/logs/vuln-api-inventory/openapi-v3.json | sort > /workspace/logs/vuln-api-inventory/v3-paths.txt; comm -23 /workspace/logs/vuln-api-inventory/v2-paths.txt /workspace/logs/vuln-api-inventory/v3-paths.txt | tee /workspace/logs/vuln-api-inventory/only-in-v2.txt'
```

Operations present only in the older version are the shadow surface: no current client calls them, so
nobody notices they are still live. Feed them to `vuln-bfla` and `vuln-idor`.

### Phase 6 — Report the sprawl

Inventory the result rather than escalating it: how many versions answer, which host serves which
version, and which of them disagree on authorization. That table is the deliverable.

## Expected output

- Version paths and headers that resolve, with status codes
- Documentation and management endpoints that answer, and what they exposed
- Shadow hosts in scope that serve the same API
- Cross-version authorization differences, operation by operation
- Operations present only in an older version

## Evidence

Save under `.pentest/engagement/<target>/evidence/vuln-api-inventory/`:

- `versions.txt`, `version-headers.txt`, `docs.txt`, `hosts.txt`, `cross-version.txt`, `only-in-v2.txt`
- The specs themselves when published, and the management-endpoint responses that constitute findings
- `README.md` — the inventory table and the authorization comparison

Append findings with class `vuln-api-inventory`. Keep version and host in the title.

## PoC

**A version that disagrees with its replacement.**

- Same operation, same credential, old version `200` where current version `403`
- Or a documentation/management endpoint returning configuration, with the secret-shaped fields quoted
  and redacted

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Older version exposes operations | `vuln-bfla` / `vuln-idor` | in scope; per-operation authorization testing |
| Spec for a discovered version | `vuln-api-spec` | in scope; build its inventory |
| Management endpoint leaking credentials | `report-generation` as critical | in scope; do not use the leaked secret |
| Host discovered but out of scope | report only | never touch it |

## Next phase

- → `vuln-api-spec` for each version discovered
- → `vuln-bfla` for the operations only the old version exposes
- → `report-generation` when the inventory table is complete

## Definition of done

- [ ] Deprecated/shadow/staging hosts and actuator/swagger/docs exposure compared across versions with evidence.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Version comparison depends on reachable docs/hosts; staging may be out of scope; authorization gaps still need vuln-bfla/vuln-idor.

## References

- OWASP API Security Top 10 — API9: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP WSTG — Enumerate applications on webserver: https://owasp.org/www-project-web-security-testing-guide/
- Spring Boot Actuator endpoints: https://docs.spring.io/spring-boot/reference/actuator/endpoints.html
