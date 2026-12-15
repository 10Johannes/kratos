---
name: code-review
description: "Whitebox source-code review: snapshot and inventory a repository, run Semgrep SAST with local rules and gitleaks secret scanning, trace attacker-controlled sources to reachable sinks with exact file:line evidence, review authorization and control flow, and assess third-party/supply-chain risk from manifests, lockfiles, CI workflows and vendored code. Triggers: 'code review', 'whitebox', 'whitebox review', 'sast', 'source code review', 'semgrep', 'gitleaks', 'supply chain', 'dependency review', 'reachable sink', 'file and line', 'code-review'."
attack: [T1592, T1595]
wstg: [WSTG-INFO-06, WSTG-CONF-01]
cwe: [CWE-1104]
last_reviewed: 2026-12-16
risk: high
intensity: [stealth, balanced, aggressive]
---

# Whitebox Code Review — SAST, Taint Trace & Supply Chain

Whitebox review starts from code, not the perimeter: snapshot and inventory the repo, run SAST and
secret scanning, trace each candidate from an attacker-controlled **source** to a **reachable
sink**, and review third-party/supply-chain risk. Every finding ties to a **file:line** and a
reachable sink; a pattern match with no reachable path is a hypothesis. Not covered: dynamic
exploitation (owning `vuln-*` playbook after the trace), binary-only targets (`vuln-patch-diff`),
credential use (report secrets, never use them).

## Preconditions

- Engagement initialized (`engagement-start`); source code authorized for review in the contract;
  `engagement-conventions` read
- Repository snapshot available inside `/workspace/repo/` on the host (copy into the engagement,
  read-only, or operator-provided path) with its commit hash/branch recorded; do not edit the repo
- `kratos-tools` running; source analysis happens **inside the container** (never read a whole
  repo or minified bundle into model context — batch with scripts, `| head -20`, verify with `wc -l`)
- Tools in the image: `semgrep`, `gitleaks`, `osv-scanner` (core profile); `grep`/`find`/`jq`/`python3`
- Scope boundary: only the named repository/paths; client secrets and PII found in source are
  redacted in evidence and **never used** to authenticate anywhere

## Phases

### Phase 1 — Snapshot and repository inventory

Record the exact revision first; a review without a commit hash cannot be retested. Copy the
snapshot into the engagement (or confirm it is already there) and inventory languages, entry
points, manifests, lockfiles, IaC and CI files. Exclude vendored/generated dirs from scans and
record exclusions.

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/code-review && (git -C /workspace/repo rev-parse HEAD 2>/dev/null || echo no-git-metadata) | tee /workspace/logs/code-review/revision.txt'
docker exec kratos-tools bash -lc 'find /workspace/repo -type f -not -path "*/node_modules/*" -not -path "*/.git/*" -not -path "*/vendor/*" | sed "s/.*\.//" | sort | uniq -c | sort -rn | head -30 | tee /workspace/logs/code-review/extensions.txt'
docker exec kratos-tools bash -lc 'find /workspace/repo -maxdepth 4 \( -name package.json -o -name "package-lock.json" -o -name "yarn.lock" -o -name "pnpm-lock.yaml" -o -name "requirements*.txt" -o -name "poetry.lock" -o -name "pyproject.toml" -o -name "go.mod" -o -name "go.sum" -o -name "pom.xml" -o -name "build.gradle" -o -name "Gemfile.lock" -o -name "Dockerfile*" -o -name "*.tf" -o -path "*.github/workflows/*" \) | sort | tee /workspace/logs/code-review/manifests.txt'
docker exec kratos-tools bash -lc 'wc -l /workspace/logs/code-review/manifests.txt; head -30 /workspace/logs/code-review/manifests.txt'
```

Map entry points and trust boundaries into `inventory.md`: route files, controllers, GraphQL
resolvers, message consumers, CLI entry points, auth middleware, file parsers, and IaC/CI files.
Record excluded paths (`vendor/`, `node_modules/`, generated code) so coverage limits are explicit.

### Phase 2 — Secrets and credential exposure

Run `gitleaks` over the snapshot (no git history unless a full clone is provided; redact values in
everything you save to evidence). Confirm whether a hit is a live key only by shape/ownership
metadata — never by using it.

```bash
docker exec kratos-tools bash -lc 'gitleaks detect --no-git --source /workspace/repo --report-format json --report-path /workspace/logs/code-review/gitleaks.json --redact 2>&1 | tail -20'
docker exec kratos-tools bash -lc 'jq -r ".[]? | \"\(.RuleID) \(.File):\(.StartLine) \(.Fingerprint)\"" /workspace/logs/code-review/gitleaks.json 2>/dev/null | sort -u | head -40 | tee /workspace/logs/code-review/gitleaks-index.txt; wc -l /workspace/logs/code-review/gitleaks-index.txt'
```

Record each hit as `File:line`, rule id, fingerprint and whether it is in committed history or the
current tree. Never paste a secret into `findings.md` or chat; use a redacted excerpt and route it.

### Phase 3 — Static analysis with Semgrep (offline local rules)

Egress is scoped to the engagement, so do not rely on `--config auto` fetching registry rules.
Write a review ruleset into `/workspace/scripts/code-review-rules.yml` and validate it before the
scan; add rules for the languages in Phase 1. Keep the rules conservative and triage every hit.

```yaml
rules:
  - id: kratos-dangerous-exec
    languages: [generic]
    severity: ERROR
    message: Dangerous execution sink (eval/exec/shell) - trace attacker input to this call
    pattern-regex: '\b(eval|exec|os\.system|subprocess\.(call|run|Popen)|child_process\.exec|execSync)\s*\('
  - id: kratos-weak-tls
    languages: [generic]
    severity: WARNING
    message: TLS verification disabled - check whether traffic can be intercepted or spoofed
    pattern-regex: '(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)'
  - id: kratos-sql-concat
    languages: [generic]
    severity: WARNING
    message: Possible SQL string construction - verify parameterization and reachable input
    pattern-regex: '(?i)(select|insert|update|delete)[^\n]{0,120}(["'\''`]\s*\+|\$\{|%s|\+[[:space:]]*\$?[a-z_])'
  - id: kratos-deser-sink
    languages: [generic]
    severity: ERROR
    message: Deserialization sink - check whether untrusted bytes can reach this call
    pattern-regex: '\b(pickle\.loads?|yaml\.load\s*\(|ObjectInputStream|readObject\s*\(|Marshal\.load|node-serialize|serialize\.unserialize)\b'
```

```bash
docker exec kratos-tools bash -lc 'semgrep --validate --config /workspace/scripts/code-review-rules.yml | tail -5'
docker exec kratos-tools bash -lc 'semgrep --config /workspace/scripts/code-review-rules.yml --json --metrics=off --output /workspace/logs/code-review/semgrep.json /workspace/repo 2>/workspace/logs/code-review/semgrep.err; jq -r ".results[]? | \"\(.check_id) \(.path):\(.start.line)\"" /workspace/logs/code-review/semgrep.json | sort -u | head -60 | tee /workspace/logs/code-review/semgrep-index.txt; wc -l /workspace/logs/code-review/semgrep-index.txt'
```

Also inventory framework routes, auth middleware, query builders and file/network sinks (pipe
through `head -40`, write the full list to a file):

```bash
docker exec kratos-tools bash -lc 'grep -rnE "(app\.(get|post|put|delete|use)|router\.|@app.route|@router\.|RequestMapping|HandleFunc|query\(|execute\(|requests\.(get|post)|fetch\(|open\(|send_file|render_template)" /workspace/repo --include="*.py" --include="*.js" --include="*.ts" --include="*.java" --include="*.go" --include="*.rb" 2>/dev/null | head -40 > /workspace/logs/code-review/sinks-head.txt'
```

### Phase 4 — Trace source → reachable sink (the core artifact)

For every candidate (Semgrep, secrets, manual lead), build a taint chain with exact lines:

1. **Source** — route/querystring/body/header/cookie parameter, uploaded file, webhook/queue
   message, or attacker-influenced config.
2. **Propagation** — framework bindings, transformations, validation/sanitisation, ORM layers;
   note whether a guard blocks or sanitises the value.
3. **Sink** — SQL/NoSQL query, shell/exec, eval/deserialization/template, file open/write, outbound
   HTTP fetch, redirect, log write, or authorization decision.
4. **Reachability** — is the route/handler registered, is the auth middleware required or skipped,
   is the feature flag on, and can an unauthenticated or low-privilege caller reach the same path?

Use `grep -n`/`awk` to read only the relevant lines (never dump whole files into context), or a
Semgrep dataflow trace when a rule has `taint` mode. Record the chain in `taint-chains.md`:

```text
C-01  src/orders/routes.py:71  (source: GET /orders?sort= querystring)
  -> src/orders/routes.py:84  (no allow-list; concatenated into SQL)
  -> src/orders/routes.py:88  (sink: cursor.execute("... ORDER BY " + sort))
  Reachability: router mounted at /api, auth not required for GET? (see app.py:42)
```

A candidate with **no reachable source or a blocking guard** is `E0-negative`: record the closed
path and the guard line, do not file it. A finding without `File: path:line` and a reachable sink
is not ready for `findings.md`.

### Phase 5 — Authorization, logic and configuration review

Static analysis misses missing checks; review the hand-written control flow against the same
source→sink standard:

- route requires auth/authz middleware, role/tenant checks happen **after** object load, object IDs
  are derived from the session (IDOR/BOLA), mass assignment of role/tenant/owner fields
- JWT/session verification: algorithm pinned, signature checked, expiry/audience validated,
  cookie flags; OAuth `state`/redirect checks
- dangerous defaults: debug mode, default credentials, permissive CORS, directory listing, SSRF
  fetch URL validation, file upload path/type/name handling
- CI/IaC: secrets in workflows, `pull_request_target` + checkout of untrusted code, unpinned actions,
  public storage buckets, over-broad IAM roles, container running as root

Record candidates with `File:line`, the missing/weak check and the reachable entry point; route to
the owning dynamic playbook when network-reachable.

### Phase 6 — Third-party and supply-chain review

Enumerate dependencies and transitive supply-chain exposure from the manifests from Phase 1:

```bash
docker exec kratos-tools bash -lc 'osv-scanner scan source -r /workspace/repo --format json --output /workspace/logs/code-review/osv.json 2>/workspace/logs/code-review/osv.err || osv-scanner -r /workspace/repo --format json > /workspace/logs/code-review/osv.json 2>>/workspace/logs/code-review/osv.err; tail -10 /workspace/logs/code-review/osv.err'
docker exec kratos-tools bash -lc 'jq -r ".. | objects | select(.id? and .affected?) | .id" /workspace/logs/code-review/osv.json 2>/dev/null | sort -u | head -40 > /workspace/logs/code-review/osv-ids.txt; wc -l /workspace/logs/code-review/osv-ids.txt'
```

If OSV advisory lookup is blocked by egress policy, keep the dependency inventory and record
"advisory lookup unavailable" as a limitation — do not invent CVE ids. Then review:

- install-time hooks (`preinstall`/`postinstall`, `setup.py`, build scripts) in direct/transitive
  packages; internal package names in lockfiles that a public registry could hijack (dependency
  confusion / typosquat)
- unpinned or unverified CI actions/images, world-writable artifacts, CI secrets exposed to forks
- vendored libraries and copied snippets vs upstream version, known-vulnerable versions and
  binary-only components
- license/ownership anomalies and abandoned/malicious packages (manifest + lockfile lines as
  evidence); hand confirmed exploitable items to `cloud-cicd` when CI credentials are involved

### Phase 7 — Verify, classify and file

For network-reachable sinks, confirm dynamically with the owning playbook through `kx` (marker
values only; e.g. banner/names for SQLi, marker output for RCE/XSS, two-account read for IDOR).
Static-only findings are allowed only when the reachable source→sink chain is exact and no dynamic
path exists (library/internal code); mark confidence and route the rest. Each `findings.md` entry
keeps the conventions fields and adds the whitebox evidence lines:

```markdown
## F-01 SQL injection in orders sort parameter — High
- Class: code-review  ·  CVSS: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N — 8.1  ·  Tags: WSTG-INPV-05
- File: src/orders/routes.py:71 (source) -> src/orders/routes.py:88 (sink)
- Target: https://TARGET/api/orders   Evidence: evidence/code-review-orders-sort/
- Summary: `sort` flows from GET querystring to the unparameterized ORDER BY clause; router mounted without validation.
- PoC: static trace above + marker request response in evidence
```

Use the tags declared in this playbook for `Class: code-review` entries; route exploitation details
to the owning `vuln-*` playbook. Retest against a new commit/snapshot and record the verdict.

### Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| secret scan | `gitleaks --redact` current tree | + full history if clone supplied | + vendored/large-file patterns |
| SAST | targeted grep + Semgrep local rules on changed paths | Semgrep local rules on full repo | expanded local rules + dataflow/taint passes |
| dependency review | manifests summary | `osv-scanner` recursive | + transitive graph, CI/vendor/hook review |
| dynamic confirmation | none (static report only) | marker probe of top findings | marker PoCs for all network-reachable findings |

## Expected output

- `inventory.md` — snapshot revision, languages, entry points, excluded paths
- `gitleaks.json` + `gitleaks-index.txt` — redacted secret findings with file:line
- `semgrep.json` + `semgrep-index.txt` — validated local-rule SAST results with file:line
- `taint-chains.md` — source→sink chains, reachability and closed (`E0-negative`) candidates
- `osv.json` / `osv-ids.txt` + supply-chain review notes (or explicit advisory-lookup limitation)
- Findings in `findings.md` tied to `File: path:line` and a reachable sink, with evidence packages
- Common failure modes: `--config auto` unusable offline (use local rules); minified/vendored
  noise (exclude and record); Semgrep hit with no route/handler reaching it (E0-negative); OSV
  lookup blocked by egress (record limitation); source snapshot lacks commit metadata (ask for it)

## Evidence

Save under `.pentest/engagement/<slug>/evidence/code-review-<slug>/`:

- `file-line.txt` — exact source and sink line excerpts (redact secrets)
- `taint-chain.txt` — the propagation steps and reachability check with line numbers
- `semgrep.json`/`gitleaks.json`/`osv.json` excerpts for the finding
- `request.txt`/`response.txt` if dynamically confirmed through `kx`
- `README.md` — snapshot revision, commands used, interpretation, static vs dynamic confidence

## PoC

**Default proof: exact file:line source→sink trace; dynamic marker when network-reachable.**

- Static trace naming the source line, every propagation step, the sink line and why a caller
  reaches it (route/middleware/config line included)
- Dynamic confirmation uses the owning playbook's benign marker through `kx` (SQLi
  banner/names, RCE `echo pwned-<id>`, XSS marker, IDOR second-account object read)
- Never use a secret found in code; never paste unredacted client data/secrets into evidence;
  destructive payloads from a static review require the same blast-radius/rollback preflight

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Confirmed network-reachable injection/RCE | `vuln-sqli`, `vuln-rce`, `vuln-ssti`, `vuln-lfi`, `vuln-deserialization`, `vuln-xxe` | in scope; marker proof first; blast radius/rollback for state changes |
| Missing authz / object access | `vuln-idor`, `vuln-bfla`, `vuln-mass-assignment` | two controlled accounts or approved test objects |
| SSRF / file upload / client-side sink | `vuln-ssrf`, `vuln-file-upload`, `vuln-xss`, `vuln-client-side` | in scope; marker payload |
| Secret/credential exposure in source | `recon-secrets-osint` / report exposure | report and redact; **never use** the credential without approval |
| CI/CD credential or pipeline weakness | `cloud-cicd` | repo scope; cloud account approved |
| Binary-only target / N-day patch gap | `vuln-patch-diff` | both builds available; sidecar built |

## Next phase

- → the owning `vuln-*` playbook for dynamic proof of each network-reachable sink
- → `report-generation` when the review and verification are complete

## Definition of done

- [ ] Snapshot revision and inventory recorded (languages, entry points, excluded paths, manifests).
- [ ] gitleaks, Semgrep local rules and OSV/dependency review artifacts saved; secrets redacted and never used.
- [ ] Every finding ties to `File: path:line` with a traced reachable sink, or is recorded as `E0-negative` with the guard/reachability reason.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Static review is evidence of code structure, not proof of exploitability: dynamic confirmation is still required where a target is reachable and in scope.
- Custom frameworks, reflection, generated code and runtime configuration can hide or add reachability; Semgrep local rules cover only their patterns and default to false positives/negatives.
- OSV advisory lookup needs network/allowed egress; without it, dependency versions are inventoried but CVE verification is explicitly unverified.
- Binary-only components, closed-source dependencies and secrets in external systems are outside this playbook (`vuln-patch-diff` / `recon-secrets-osint`).

## References

- Semgrep documentation: https://semgrep.dev/docs/
- gitleaks (secret scanning): https://github.com/gitleaks/gitleaks
- OSV-Scanner: https://google.github.io/osv-scanner/
- OWASP Code Review Guide: https://owasp.org/www-project-code-review-guide/
- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
- MITRE ATT&CK T1592 (Gather Victim Host Information): https://attack.mitre.org/techniques/T1592/
