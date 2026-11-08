# Engagement Report — acme-staging.example (SYNTHETIC SAMPLE)

> **This is a synthetic sample** showing the Kratos report format. The target,
> findings, and evidence are fictional; no client data is included here.
> Real reports are generated under `.pentest/engagement/<slug>/report/`.

- **Engagement:** ENG-20261108-SAMP
- **Scope:** `staging.acme.example`, `203.0.113.0/28` (exclusions: `mail.acme.example`)
- **Window:** 2026-11-08 · Intensity: balanced
- **Egress:** WireGuard tunnel, exit `198.51.100.24` (recorded at start)
- **Toolkit:** Kratos 0.1 (48→56 playbooks)

---

## Executive summary

Three findings were confirmed during the engagement window, one of them critical.
The application is well hardened at the edge (WAF with managed rules), but two
authorization flaws and an injection point bypass the edge entirely.

| Severity | Count | Headline |
|---|---|---|
| Critical | 1 | SQL injection in the reporting endpoint |
| High | 1 | IDOR exposes other tenants' invoices |
| Medium | 1 | WAF bypass enables the injection finding |

**Top risk:** the SQL injection is reachable without authentication once the WAF
is bypassed, and the database account is over-privileged.

---

## Technical findings

### F-01 SQL injection — Critical (CVSS 9.8)

- **Asset:** `https://staging.acme.example/api/reports?sort=`
- **Description:** the `sort` parameter is concatenated into a SQL query. A
  boolean probe changed the response; `sqlmap --banner` returned the DBMS banner.
- **Evidence:** `evidence/vuln-sqli-api-reports/` (request, response, sqlmap log)
- **Reproduction:**
  1. `curl 'https://staging.acme.example/api/reports?sort=id%20DESC'` → 200
  2. substitute `(CASE WHEN 1=1 THEN id ELSE name END)` → ordering changes
  3. `sqlmap -u '<url>' --batch --banner` → `MySQL 8.0.x`
- **Remediation:** parameterize the query; restrict the DB account to SELECT on
  the reports view; add regression tests for sortable fields.
- **References:** CWE-89 · WSTG-INPV-03 · ATT&CK T1190

### F-02 IDOR — High (CVSS 7.5)

- **Asset:** `GET /api/invoices/{id}`
- **Description:** sequential IDs and no ownership check. A second controlled
  account retrieved the first account's invoice metadata (read-only proof).
- **Evidence:** `evidence/vuln-idor-invoices/` (two controlled-account requests)
- **Reproduction:** authenticate as account B; request account A's invoice ID;
  response 200 with A's invoice metadata.
- **Remediation:** enforce tenant scoping server-side; use unguessable IDs in
  addition to authorization checks; add automated cross-tenant tests.
- **References:** CWE-639 · WSTG-ATHZ-04 · ATT&CK T1190

### F-03 WAF bypass — Medium (CVSS 5.3)

- **Asset:** the managed WAF in front of the API
- **Description:** a case/comment mutation of the injection payload passed the
  managed rule set, enabling F-01 from an unauthenticated context.
- **Evidence:** `evidence/waf-bypass-api-reports/` (blocked vs bypassed pair)
- **Remediation:** enable request normalization, add a virtual patch for the
  endpoint's parameters, and alert on the bypass signature.
- **References:** CWE-693 · ATT&CK T1190

---

## Observations

- `Authorization` responses include a `Server` version string (low).
- Session cookies lacked `HttpOnly` on one legacy path (informational).

## Coverage notes

Tested: recon, web (SQLi, IDOR, XSS, SSRF, auth/session, file upload), WAF
bypass, reporting. **Not tested:** mobile apps, wireless, and destructive
techniques (excluded by contract). No DoS testing was performed.

## Appendix

- **Evidence index:** `evidence/vuln-sqli-api-reports/`, `evidence/vuln-idor-invoices/`,
  `evidence/waf-bypass-api-reports/`
- **Tooling:** nmap, httpx, whatweb, ffuf, sqlmap, nuclei, custom probes (versions in the engagement log)
- **ATT&CK coverage:** T1190 · **WSTG:** INPV-03, ATHZ-04
