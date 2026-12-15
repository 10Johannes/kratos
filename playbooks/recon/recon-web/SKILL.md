---
name: recon-web
description: "Web fingerprinting and baselining for every live web host in scope: httpx probing, whatweb fingerprinting, WAF/CDN/origin classification (wafw00f + cdncheck), baseline content discovery, and a JS/asset inventory handed to recon-secrets-osint. Most client targets sit behind a WAF/CDN — classification here decides later bypass routes. Triggers: 'web recon', 'web fingerprinting', 'httpx', 'whatweb', 'waf detection', 'wafw00f', 'cdn check', 'content discovery', 'feroxbuster', 'js inventory', 'katana', 'recon-web'."
attack: [T1595, T1592]
cwe: [CWE-200, CWE-538]
wstg: [WSTG-INFO-02, WSTG-INFO-03, WSTG-INFO-06, WSTG-INFO-08]
last_reviewed: 2026-12-15
risk: low
intensity: [stealth, balanced, aggressive]
---

# Web Reconnaissance — Fingerprinting & Baseline

Turn the resolved hostname list from `recon-domain` into a map of live web
services: what answers, what technologies, which WAF/CDN fronts it (and whether
an origin is reachable behind it), a baseline content map, and every JavaScript
asset worth reading. This is the last recon phase before vulnerability testing.

Not covered: port scanning (`recon-network`), secret extraction from JS
(`recon-secrets-osint`), active WAF bypass payloads (`waf-bypass`, M5).

## Preconditions

- Engagement initialized (`engagement-start`); target hosts in `scope.txt`
- `recon-domain` ran — `/workspace/logs/recon-domain/subdomains.txt` exists (or an operator-provided host list)
- `engagement-conventions` read — intensity profiles, evidence rules
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)
- Wordlists from the curated subset inside the image (`/opt/wordlists/…`)

## Phases

### Phase 1 — Live host probing

```bash
# host level: ONE PowerShell-safe line per command; outer quotes always single
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/recon-web && httpx -l /workspace/logs/recon-domain/subdomains.txt -silent -status-code -title -tech-detect -cdn -o /workspace/logs/recon-web/live.txt'
docker exec kratos-tools bash -lc 'awk "{print \$1}" /workspace/logs/recon-web/live.txt > /workspace/logs/recon-web/live-urls.txt'
```

Interpret: 200/301/302/403 = live web service; 403 often means a WAF is
interposing (record it); dead hosts are dropped. Keep the full httpx line —
title, tech, and CDN flags are triage input.

### Phase 2 — Technology fingerprinting

```bash
docker exec kratos-tools bash -lc 'whatweb --no-errors -i /workspace/logs/recon-web/live-urls.txt --log-brief=/workspace/logs/recon-web/fingerprint.txt'
```

Record per host: server, framework, CMS, language, JS libraries, and any
version strings (version-revealing headers are a finding of their own —
they map to known-CVE lookups in `report-generation`).

### Phase 3 — WAF / CDN / origin classification

This decides how the rest of the engagement will test the host.

```bash
docker exec kratos-tools bash -lc 'wafw00f -i /workspace/logs/recon-web/live-urls.txt -o /workspace/logs/recon-web/wafw00f.json -f json'
docker exec kratos-tools bash -lc 'cdncheck -l /workspace/logs/recon-web/live-urls.txt -resp | tee /workspace/logs/recon-web/cdncheck.txt'
```

Classify each host:

| Signal | Meaning | Consequence |
|---|---|---|
| WAF vendor identified (wafw00f) | payload filtering likely | route blocked payloads to `waf-bypass` (M5) |
| CDN provider in front (cdncheck) | origin hidden behind CDN | origin discovery becomes a bypass route (M5) |
| No WAF/CDN response | direct origin exposure | normal testing path |
| 403 with vendor page | aggressive filtering | start `stealth` pacing on this host |

If the WAF is a known managed service, note the vendor — `waf-bypass` keys its
family selection off this file.

### Phase 4 — Baseline content discovery

Before discovery, calibrate the not-found behavior — catch-all responses make
wordlist output meaningless:

```bash
# host level: unknown path — note status AND size
docker exec kratos-tools bash -lc 'curl -s -o /dev/null -w "status=%{http_code} size=%{size_download}\n" https://TARGET/nonexistent-kratos-probe'
```

If unknown paths return 200/301/403 with a stable size (cPanel default vhosts,
SPA fallbacks, WAF block pages), add `-fs <size>` (feroxbuster) or `-fc <status>`
(ffuf) — otherwise every word "matches" and the result is noise. Prefer ffuf's
`-mc 200,301,302,401` with `-fc 403` when 403 is the catch-all.

```bash
docker exec kratos-tools bash -lc 'for p in robots.txt sitemap.xml .well-known/security.txt; do echo "== $p"; curl -s -o /dev/null -w "%{http_code} %{url_effective}\n" "https://TARGET/$p"; done | tee /workspace/logs/recon-web/wellknown.txt'
docker exec kratos-tools bash -lc 'feroxbuster -u https://TARGET -w /opt/wordlists/common.txt --depth 1 -t 10 --quiet -o /workspace/logs/recon-web/content-baseline.txt'
```

`robots.txt` and `sitemap.xml` often hand over admin paths and forgotten
endpoints for free. Raise feroxbuster threads per intensity (10/50/200) and
respect `--rate-limit` under `stealth`.

### Phase 5 — JS / asset inventory

Crawl a shallow depth and collect every JS asset — they are the primary source
of hidden endpoints, parameters, and leaked secrets in modern apps.

```bash
docker exec kratos-tools bash -lc 'katana -list /workspace/logs/recon-web/live-urls.txt -jc -d 2 -em js -silent -o /workspace/logs/recon-web/js-inventory.txt'
```

Intensity: depth 1 (`stealth`) / 2 (`balanced`) / 3 + `-kf all` (`aggressive`).
The inventory file is the input contract for `recon-secrets-osint` — do not
skip this phase on SPA-heavy targets.

**Context hygiene.** Never Read or grep a >100 KB bundle into context: batch-process it with a
script, pipe grep through `| head -20` or `-m 5`, and verify counts with `wc -l`. See conventions
Phase rules — context hygiene.

### Phase 6 — Parameter reverse engineering

Discovered endpoints need a field inventory before `vuln-mass-assignment`, `vuln-bfla` and
`vuln-idor` can test them. Work from anchors in the client, then confirm with safe requests.

**6a. Anchor-window expansion.** Pick a known parameter/route fragment from the JS corpus and print
the ±160-char window around every occurrence; neighbouring object keys are your candidates.

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/recon-web/params; ANCHOR="userId"; grep -Eo ".{0,160}${ANCHOR}.{0,160}" /workspace/logs/recon-secrets-osint/js-corpus.txt 2>/dev/null | sort -u | head -120 > /workspace/logs/recon-web/params/anchors.txt'
docker exec kratos-tools bash -lc 'grep -Eo "[A-Za-z_][A-Za-z0-9_]{1,30}[\"'\'']?[[:space:]]*:" /workspace/logs/recon-web/params/anchors.txt | tr -d "\"'\'' :" | sort -u > /workspace/logs/recon-web/params/candidates.txt'
```

**6b. UI binding chain.** Trace each form/input to the payload key: input `name`/`v-model` →
component state → request body. A key with a UI binding is a real field; an anchor-only key may be
dead code.

```bash
docker exec kratos-tools bash -lc 'grep -Eo "(name|v-model|formControlName|id)[\"'\'']?[[:space:]]*[:=][[:space:]]*[\"'\''][^\"'\'']{1,40}[\"'\'']" /workspace/logs/recon-secrets-osint/js-corpus.txt 2>/dev/null | sort -u | head -120 > /workspace/logs/recon-web/params/ui-bindings.txt'
```

**6c. Multi-sample diff (required vs optional).** Send 3–5 marker-valued requests per endpoint:
minimal `{}`, one field at a time, then the full accepted body. Compare status and response keys;
omission that returns `400`/`422` naming the field means **required**, omission that still succeeds
means **optional**. Use only your own disposable objects and marker values (`pwned-<engagement_id>`);
state-changing requests record `KRATOS_BLAST_RADIUS` and rollback where reversible.

```bash
docker exec kratos-tools bash -lc '. /workspace/.secrets.env || exit 1; mkdir -p /workspace/logs/recon-web/params/samples; i=0; for body in "{}" "{\"email\":\"pwned-ENGID@invalid\"}" "{\"email\":\"pwned-ENGID@invalid\",\"name\":\"pwned-ENGID\"}"; do i=$((i+1)); code=$(curl -s -o "/workspace/logs/recon-web/params/samples/r$i.json" -w "%{http_code}" -X POST -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" -d "$body" "https://TARGET/api/v1/users"); echo "$code $body"; done | tee /workspace/logs/recon-web/params/samples/multi.txt'
```

**6d. Error-driven inference.** Read the 400/422 bodies for `required`, `missing`, `unexpected`,
`invalid type` and field names, then add only those fields until accepted. Cap requests per
endpoint (stealth 3 / balanced 8 / aggressive 15), stop on 429/5xx, and back off that host with
`kratos-pace.py backoff --host <host> --retry-after <sec>`.

**6e. Confidence per field.** Record how each field was learned; never label a guess "required":

| Confidence | Evidence |
|---|---|
| `high` | server 400/422 names the field, or omitted-vs-present multi-sample diff reproduces |
| `medium` | bundle payload key + UI binding chain, no server confirmation yet |
| `low` | anchor-window keyword only (possible dead code or unrelated object key) |

Write the inventory to `/workspace/logs/recon-web/fields.json`:

```json
{"endpoint": "POST /api/v1/users",
 "fields": [
   {"name": "email", "location": "body", "type": "string", "required": true,
    "confidence": "high", "source": ["ui-binding", "400-minimal"]},
   {"name": "role", "location": "body", "type": "string", "required": false,
    "conditional": "only accepted with admin token", "confidence": "medium",
    "source": ["bundle-anchor"]}
 ]}
```

**Hidden** parameters are keys in the bundle/UI/error messages that the API spec does not declare;
**conditional** parameters only take effect with another flag, role or field (role/tenant/feature
flags). Hand `fields.json` to `vuln-mass-assignment`, `vuln-bfla`, `vuln-idor` and `vuln-api-spec`.

### Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| feroxbuster threads | `-t 2 --rate-limit 1` | `-t 4 --rate-limit 5` | `-t 10 --rate-limit 20` |
| katana depth | `-d 1` | `-d 2` | `-d 3 -kf all` |
| content list | `common.txt` | `common.txt` + tech-specific | + `raft-medium`-class list |
| param probes / endpoint | 3 samples | 8 samples | 15 samples, stop on 429 |

## Expected output

- `live.txt` / `live-urls.txt` — live web services with tech and CDN flags
- `fingerprint.txt` — per-host technology map
- `wafw00f.json` + `cdncheck.txt` — WAF/CDN/origin classification
- `content-baseline.txt` — discovered paths (admin panels, APIs, backups)
- `js-inventory.txt` — JS asset URLs for `recon-secrets-osint`
- `params/fields.json` — field inventory with required/optional, hidden/conditional and confidence per field
- Common failure modes: every host 403 (WAF default-deny — record vendor, test through `waf-bypass` routes later); empty content discovery (SPA — rely on JS inventory); CDN in front of everything (origin discovery is a dedicated task in `waf-bypass`)

## Evidence

Recon artifacts under `/workspace/logs/recon-web/` are the evidence base.
Notable discoveries (exposed admin panel, version disclosure, backup file)
get `evidence/recon-web-<slug>/` with the confirming request/response and a
`README.md` (command lines + interpretation), plus a `findings.md` entry.

## Next phase

- → `recon-secrets-osint` — consumes `js-inventory.txt`
- → `recon-api-surface` — credential-free SPA shell map (`api_merged.txt`, `route_map.json`) for SPAs
- → `vuln-api-spec` — consumes `fields.json` and the discovered endpoint inventory
- → web vulnerability playbooks (`vuln-sqli`, `vuln-xss`, `vuln-ssrf`, …) against the mapped surface
- → `waf-bypass` (M5) when WAF filtering blocks later payloads

## Definition of done

- [ ] Live hosts, tech/WAF/CDN classification, content baseline, JS inventory and fields.json saved per intensity.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- SPA catch-alls and WAF blocks distort content discovery; WAF/CDN origin classification is heuristic; fields carry confidence labels.

## References

- httpx: https://github.com/projectdiscovery/httpx
- whatweb: https://github.com/urbanadventurer/WhatWeb
- wafw00f: https://github.com/EnableSecurity/wafw00f
- cdncheck: https://github.com/projectdiscovery/cdncheck
- feroxbuster: https://github.com/epi052/feroxbuster
- katana: https://github.com/projectdiscovery/katana
- OWASP WSTG (Information Gathering): https://owasp.org/www-project-web-security-testing-guide/
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
