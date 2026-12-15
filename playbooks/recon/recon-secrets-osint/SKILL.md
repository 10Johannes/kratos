---
name: recon-secrets-osint
description: "Mine the crawled JavaScript and public OSINT for hidden endpoints, parameters, and leaked secrets: JS endpoint extraction, secret-pattern hunting, gitleaks scanning, and an operator-review dork checklist. Turns recon artifacts into attack surface and exposure findings. Triggers: 'js analysis', 'javascript secrets', 'secret hunting', 'leaked keys', 'api keys', 'gitleaks', 'dorking', 'osint', 'recon-secrets', 'exposed credentials'."
attack: [T1552, T1592]
cwe: [CWE-798, CWE-200]
wstg: [WSTG-INFO-05, WSTG-INFO-03]
last_reviewed: 2026-12-15
risk: low
intensity: [stealth, balanced, aggressive]
---

# Secrets Hunting & OSINT Mining

Modern SPAs ship their API surface — and sometimes their secrets — to the
browser. This phase mines the JS inventory from `recon-web` for hidden
endpoints, parameters, and credential material, and prepares the public-OSINT
checklist for operator review. Confirmed secrets become findings; they are
**never used to log in** without its continuation condition.

Not covered: crawling (`recon-web`), vulnerability testing the discovered
endpoints (web playbooks), credential reuse (`cred-bruteforce` / `ad-*`, M5).

## Preconditions

- Engagement initialized (`engagement-start`)
- `recon-web` ran — `/workspace/logs/recon-web/js-inventory.txt` exists
- `engagement-conventions` read
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)

## Phases

### Phase 1 — Consolidate the JS corpus

```bash
# host level: ONE PowerShell-safe line per command; outer quotes always single
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/recon-secrets-osint/js && i=0; while read -r u; do i=$((i+1)); curl -s --max-time 20 "$u" -o "/workspace/logs/recon-secrets-osint/js/asset-$i.js"; done < /workspace/logs/recon-web/js-inventory.txt'
docker exec kratos-tools bash -lc 'cat /workspace/logs/recon-secrets-osint/js/*.js > /workspace/logs/recon-secrets-osint/js-corpus.txt; wc -c /workspace/logs/recon-secrets-osint/js-corpus.txt'
```

On huge corpora, deduplicate by content hash first
(`md5sum js/* | sort | uniq -w32`) — vendors ship the same bundle on every host.

**Context hygiene.** The corpus is often >100 KB: never `cat`/Read it into context; batch-process
with the scripts here, pipe grep through `| head -20` or `-m 5`, and verify with `wc -l`. Report
counts and path summaries, not bundle content. See conventions Phase rules — context hygiene.

### Phase 2 — Endpoint and parameter extraction

```bash
docker exec kratos-tools bash -lc 'grep -Eo "(/api/[a-zA-Z0-9_./-]+|/v[0-9]+/[a-zA-Z0-9_./-]+)" /workspace/logs/recon-secrets-osint/js-corpus.txt | sort -u > /workspace/logs/recon-secrets-osint/endpoints.txt'
docker exec kratos-tools bash -lc 'grep -Eo "[?&][a-zA-Z0-9_]+=" /workspace/logs/recon-secrets-osint/js-corpus.txt | sort | uniq -c | sort -rn | head -100 > /workspace/logs/recon-secrets-osint/params.txt'
```

Also extract absolute URLs to other in-scope hosts, websocket endpoints
(`wss://`), and third-party service identifiers (Firebase project ids, S3
bucket names — cross-check those in scope before touching them).

The endpoint list feeds every web vulnerability playbook: hidden admin routes,
undocumented APIs, and debug endpoints are the highest-value targets found in
this phase.

### Phase 3 — Secret pattern hunting

```bash
docker exec kratos-tools bash -lc 'grep -Eon "(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]+|-----BEGIN (RSA |EC )?PRIVATE KEY-----|api[_-]?key[\"'\"'\"'\" :=]{1,4}[A-Za-z0-9_-]{16,}|secret[\"'\"'\"'\" :=]{1,4}[A-Za-z0-9_-]{16,}|Bearer [A-Za-z0-9_.-]{20,})" /workspace/logs/recon-secrets-osint/js-corpus.txt | sort -u | head -200 > /workspace/logs/recon-secrets-osint/secret-hits.txt'
```

Rules for hits: **verify shape, never use it.** A JWT-looking string is not a
working credential until a non-authenticated validity check exists that does
not act on the account (e.g. decoding the JWT payload locally to read claims).
Any actual use continues in scope (see Continuation).

### Phase 4 — gitleaks scan

```bash
docker exec kratos-tools bash -lc 'gitleaks detect --no-git --source /workspace/logs/recon-secrets-osint/js --report-format json --report-path /workspace/logs/recon-secrets-osint/gitleaks.json'
```

Cross-reference gitleaks output with the manual hits. True positives become
findings with the exact file/excerpt as evidence; obvious false positives
(placeholder strings, test keys publishing docs) are noted and dropped.

### Phase 5 — Public OSINT checklist (operator review)

Prepare the dork list for the operator; do not mass-query search engines from
the container.

```markdown
site:TARGET ext:pdf|docx|xlsx
site:TARGET inurl:admin|login|portal
site:TARGET "password"|"api_key"|"secret"
site:github.com "TARGET"
site:trello.com "TARGET"
"TARGET" filetype:sql|bak|env
```

Operator reviews and reports back anything sensitive; agent folds results into
`findings.md`. This keeps search-engine rate limits and account hygiene out of
the automated path.

### Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| JS fetch | first 25 assets | all assets | all assets + source-map reconstruction attempts |
| gitleaks | manual hits only | full scan | full scan + entropy tuning |
| OSINT | dork list only | dork list only | dork list + in scope review session |

## Expected output

- `endpoints.txt` — deduplicated hidden API routes (feeds web playbooks)
- `params.txt` — parameter vocabulary with frequency
- `secret-hits.txt` + `gitleaks.json` — candidate secrets, false positives filtered
- `findings.md` entries for confirmed exposures (info → high depending on credential type)
- Common failure modes: minified corpus with no readable routes (rely on source maps if shipped); secrets already scrubbed from production bundles (note it); nothing found — record "no exposure" so the report proves coverage

## Evidence

`evidence/recon-secrets-osint-<slug>/` per confirmed finding: the corpus
excerpt (line context), the `gitleaks.json` entry, and a `README.md` with
command lines and interpretation. Attach the JS asset URL as the source.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Using a discovered credential to authenticate anywhere | `cred-bruteforce` (M5) / in scope | in scope + blast radius noted |
| Testing a found API key against its provider | none — report the exposure as-is | in scope + blast radius noted |
| Claiming a discovered dangling cloud asset (bucket, takeover) | `vuln-subdomain-takeover` (M5) | in scope + blast radius noted |
| Third-party host discovered out of scope | stop, list in findings | — (never touch) |

## Next phase

- → web vulnerability playbooks using `endpoints.txt` as the target surface
- → `report-generation` at engagement end

## Definition of done

- [ ] Endpoints/params/secret candidates and gitleaks results saved, false positives filtered, confirmed exposures filed with corpus excerpt.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- JS/OSINT may be minified or scrubbed; discovered secrets are reported but not used without continuation; dorking is operator-reviewed.

## References

- gitleaks: https://github.com/gitleaks/gitleaks
- jq: https://jqlang.github.io/jq/
- OWASP WSTG (Information Gathering / Review Web Content): https://owasp.org/www-project-web-security-testing-guide/
- MITRE ATT&CK T1552 (Unsecured Credentials): https://attack.mitre.org/techniques/T1552/
- red-book Reconnaissance (further reading, not copied): https://red.infiltr8.io/redbook/redteam/recon/
