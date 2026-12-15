---
name: vuln-shell-cves
description: "Assess 2026 shell-yield CVE families (PHP2Shell, the November PHP batch, Nginx2Shell and the nginx extras) without detonating them: fingerprint the runtime, check exposure preconditions, compare against the dated intel file, and detect with templates. Every proof here is a memory-corruption crash, so exploitation stays on a lab replica. Triggers: 'php2shell', 'nginx2shell', 'nginx2root', 'cve-2026-109618', 'cve-2026-123007', 'shell cve', 'php rce', 'nginx rce', 'http2 rce', 'unpatched php', 'vuln-shell-cves'."
attack: [T1190, T1059]
cwe: [CWE-1104]
wstg: [WSTG-INFO-02]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# 2026 Shell-Yield CVE Families

Covers the 2026 families whose impact is unauthenticated code execution in the runtime itself, not
in the application: **PHP2Shell** (`CVE-2026-109618`, `CVE-2026-109619`), the **November PHP batch**
(`CVE-2026-129289` and six related), **Nginx2Shell** (`CVE-2026-123007`, `CVE-2026-123633`) and the
**nginx extras** (`CVE-2026-121810`, `-123634`, `-113425`, `-118899`).

The governing constraint: **every one of these is a memory-corruption bug, and a "successful" proof
crashes the worker.** That is availability impact, which this toolkit excludes. This playbook
therefore establishes exposure and stops. Exploitation is a lab-replica activity, not a production
test.

CVE data lives in `intel/cve-families.json`, dated and sourced. Do not paste version tables into
findings — cite the record.

## Preconditions

- Engagement initialized via `engagement-start`; host in `scope.txt`
- `kratos-tools` running through the healthy gateway — every command via `kx`
- `intel/cve-families.json` copied into the engagement directory once, because the container only
  sees the engagement mount. Refresh it before use if the file is older than the engagement.
- `engagement-conventions` read — marker is `pwned-<engagement_id>`

## Phases

### Phase 1 — Fingerprint the runtime, not the application

Version first. Application behaviour is irrelevant here: these bugs sit under it.

```bash
docker exec kratos-tools bash -lc 'curl -sI "https://TARGET/" | grep -iE "^(server|x-powered-by|via|x-generator):" | tee /workspace/logs/vuln-shell-cves/headers.txt'
```

```bash
# PHP version is often hidden; probe the two common tells
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/nonexistent-pwned-ENGID" | grep -oiE "php/[0-9]+\.[0-9]+\.[0-9]+|nginx/[0-9]+\.[0-9]+\.[0-9]+" | head -3 | tee /workspace/logs/vuln-shell-cves/version-hints.txt'
```

Record what you can actually see. "Version hidden" is a finding about visibility, not evidence of
safety — the exposure check continues with the preconditions.

### Phase 2 — Check the exposure preconditions

A vulnerable version behind a configuration that cannot reach the bug is not exploitable. Test the
condition, not just the version.

```bash
# HTTP/2 is the gate for the nginx family: 2 means the vulnerable code path is reachable
docker exec kratos-tools bash -lc 'curl -s -o /dev/null -w "%{http_version}\n" --http2 "https://TARGET/" | tee /workspace/logs/vuln-shell-cves/http-version.txt'
```

```bash
# HTTP/3 presence (Alt-Svc) is the gate for the -121810 path
docker exec kratos-tools bash -lc 'curl -sI "https://TARGET/" | grep -i "^alt-svc:" | tee /workspace/logs/vuln-shell-cves/alt-svc.txt'
```

For the PHP family, infer the handler rather than assuming it:

- `X-Powered-By` present with no `Server` rewrite → often mod_php
- a `PHPSESSID` cookie with FastCGI behaviour (`Status:` headers on errors) → PHP-FPM
- neither visible → treat the runtime as unknown and report the version gap only

FastCGI connection reuse (`CVE-2026-129289`) is not externally observable. State that limitation
instead of implying the check was made.

### Phase 3 — Compare against the dated intel record

```bash
docker exec kratos-tools bash -lc 'jq -r ".families[] | select(.product==\"php\") | .id, (.cves|join(\", \")), \"fixed: \(.fixed|tostring)\", \"requires: \(.requires)\", \"\"" /workspace/cve-families.json | tee /workspace/logs/vuln-shell-cves/php-records.txt'
```

```bash
docker exec kratos-tools bash -lc 'jq -r ".families[] | select(.product==\"nginx\") | .id, (.cves|join(\", \")), \"fixed: \(.fixed|tostring)\", \"requires: \(.requires)\", \"\"" /workspace/cve-families.json | tee /workspace/logs/vuln-shell-cves/nginx-records.txt'
```

Note the quoting lesson in those two commands: the jq program is double-quoted for bash, so every
inner double quote is escaped `\"` and no string literal is built inside jq. Keep that shape when
editing them.

### Phase 4 — Template detection

Nuclei templates lag disclosure by days to weeks. Refresh, then run the CVE tag scoped to this host.

```bash
docker exec kratos-tools bash -lc 'nuclei -update-templates -silent >/dev/null 2>&1; nuclei -u "https://TARGET/" -tags cve -severity critical,high -silent | tee /workspace/logs/vuln-shell-cves/nuclei.txt'
```

A template hit is a detection, not an exploitation proof. Record the template id with the result. No
hit does not clear the host — templates are coverage, not assurance.

### Phase 5 — Report exposure, with the patch line

The deliverable is a version-versus-fixed comparison plus the precondition result, phrased so a
sysadmin can act:

- product and observed version (or "hidden")
- the record's `fixed` values and the shortest upgrade path
- the precondition state: HTTP/2 on or off, HTTP/3 advertised, handler inferred or unknown
- the `kev` flag from the record, and `as_of` so the reader knows how stale this is

### Phase 6 — Only in a lab: validation

Where the engagement includes a non-production replica and the client wants the finding proven, the
sequence is: snapshot, exploit, capture the marker, restore the snapshot. This is a destructive
action and carries a blast radius and rollback note like any other.

Do not run a public PoC against production. `CVE-2026-123007` has a public PoC and a documented
container-escape chain; `-123633` does not have a public PoC. Treat both statements as current only
as of the intel file's `as_of` date.

## Expected output

- Observed product and version, or an explicit statement that it is hidden
- Precondition results: HTTP/2, HTTP/3, handler type where inferable
- Version-versus-fixed comparison per family, citing the intel record
- Template detections with their ids, and the absence of detections stated as coverage only
- Whether the host is exposed, and the shortest remediation

## Evidence

Save under `.pentest/engagement/<target>/evidence/vuln-shell-cves/`:

- `headers.txt`, `version-hints.txt`, `http-version.txt`, `alt-svc.txt`
- `php-records.txt`, `nginx-records.txt`, `nuclei.txt`
- `README.md` — version, preconditions, records consulted, and the exposure conclusion

Append findings with class `vuln-shell-cves`. Put the CVE ids in the title and the `as_of` date in
the body.

## PoC

**Exposure is the finding, not a crash.**

- Version below the record's `fixed` value, with the record quoted
- The precondition that makes it reachable (HTTP/2 negotiated, HTTP/3 advertised)
- Template detection where one exists

Exploitation runs on a lab replica by default. On the client's target it requires an authorized
window, a snapshot, and the irreversible preflight — a worker crash inside that window is recorded
as availability impact, not treated as a reason to withhold the finding.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Lab validation on a replica | `vuln-rce` | non-production host; snapshot taken; blast radius and rollback recorded |
| Post-exploitation after a lab proof | `privesc-linux` / `post-exploit` | lab only; scope covers the replica |
| Patch verification after the client remediates | re-run Phases 1–3 | same host, new version |
| Intel record is stale for this engagement | refresh `intel/cve-families.json` | advisory published after `as_of` |

## Next phase

- → `vuln-api-spec` or `recon-web` when the runtime is current and the surface deserves real testing
- → `report-generation` when exposure is recorded
- → `vuln-rce` only in a lab

## Definition of done

- [ ] Runtime version/exposure preconditions fingerprinted against dated intel; crash-detection proof only on a lab replica.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- No live exploitation on client production (crash-only proof); lab replica required; banners may be wrong or backported.

## References

- nginx security advisories: https://nginx.org/en/security_advisories.html
- CVE record, F5 CNA: https://www.cve.org/CVERecord?id=CVE-2026-123007
- PHP security advisories: https://github.com/php/php-src/security/advisories
- CISA KEV catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CERT-EU advisories 2026-018 and 2026-022: https://cert.europa.eu/publications/security-advisories
