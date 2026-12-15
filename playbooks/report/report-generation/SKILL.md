---
name: report-generation
description: "Assemble the client deliverable from findings.md and the evidence tree: evidence completeness check, CVSS/severity assignment, executive summary, technical findings with PoC references, remediation, and QA. Use at the end of every engagement. Triggers: 'report', 'generate report', 'engagement report', 'findings report', 'write-up', 'deliverable', 'cvss', 'remediation'."
cwe: [CWE-1059]
last_reviewed: 2026-12-15
risk: low
intensity: [stealth, balanced, aggressive]
---

# Report Generation

Turns raw engagement artifacts into a client-ready Markdown report. The
`pentest_report` tool scaffolds it; this playbook defines what must be in it
and how to verify quality before delivery.

## Preconditions

- Engagement initialized; `findings.md` has at least one entry (or an explicit "no findings" note)
- Evidence packages exist under `evidence/<finding-slug>/`
- The `pentest_report` tool is available (or assemble manually from the same inputs)
- Operator has confirmed the engagement is complete (no phases still running)

## Phases

### Phase 1 — Evidence completeness check

For every finding in `findings.md`, verify:

- `evidence/<slug>/request.txt` and `response.txt` exist (exploitation findings)
- `<tool>.log` is present and unedited
- `README.md` states the exact commands used and their interpretation
- The PoC marker output is captured verbatim (e.g. `pwned-<engagement_id>`, `--banner`, metadata `instance-id`)

Findings without evidence are downgraded to "observation — unverified" or
removed. Never ship a finding the client could dispute for lack of proof.

### Phase 2 — Severity and CVSS

Assign per finding:

- **CVSS v3.1 vector + score** for technical findings (calculate from the vector, not by feel)
- **Business impact** override for logic/business findings — document the money,
  inventory, or entitlement math explicitly (a "Low" CVSS with real financial
  impact is still a headline risk)
- **Confidence** — confirmed / likely / unverified, stated per finding
- Map each finding to ATT&CK and/or WSTG IDs (playbook frontmatter already has them)

### Phase 3 — Report structure

```markdown
# Engagement Report - <target>
## Executive summary
- Scope, window, intensity, egress origin (from metadata.json)
- Findings by severity + the top 3 risks in business language
## Engagement details
- Scope and exclusions, methodology (phases run, playbooks used), tooling
## Technical findings
### F-<n> <title> - <severity> (CVSS <score>)
- Affected asset / endpoint
- Description (what and why it matters)
- Evidence: evidence/<slug>/ (request, response, marker output)
- Reproduction steps (numbered, exact)
- Remediation (specific, testable)
- References (CWE/CVE/WSTG/ATT&CK)
## Observations (unverified / informational)
## Appendix
- Evidence index, tool inventory + versions, coverage notes (what was NOT tested)
```

The "what was NOT tested" note matters for client expectations — it is a
professional deliverable, not a completeness claim.

### Phase 4 — Generate

```bash
# host-level: the plugin tool is preferred
# pentest_report { title: "Engagement Report - <target>" }
```

Or via the CLI wrapper from the toolkit root:

```bash
.\kratos.ps1 status
```

Then edit the generated `.pentest/engagement/<slug>/report/report-<ts>.md`
in place: write the executive summary, tighten finding prose, insert CVSS
vectors, and confirm every evidence path resolves.

### Phase 5 — QA checklist before delivery

- [ ] Every finding has a resolvable evidence path
- [ ] Every PoC shows a marker, not client data
- [ ] No credentials, tokens, or PII in the report or its evidence
- [ ] Scope/exclusions match `scope.txt`
- [ ] CVSS vectors compute to the stated scores — automated: the report prints a **CVSS consistency**
      section and `scripts/test-cvss.py` holds the published-score table
- [ ] Remediation is actionable by the client's team (no "fix the bug")
- [ ] Coverage gaps stated honestly
- [ ] Report stored under `.pentest/` only (gitignored) — never in the repo

## Expected output

- `.pentest/engagement/<slug>/report/report-<timestamp>.md`
- Findings count by severity matches `findings.md`
- Every evidence reference resolves to an existing file

## Evidence

The report itself plus the evidence tree are the deliverable. Keep
`findings.md` as the working log; the report is the curated output.

## Next phase

- → deliver to the client (outside the toolkit)
- → `engagement-start` for the next engagement

## Definition of done

- [ ] findings.md + evidence tree completeness checked, CVSS recomputed, missing sections stated, report QA passed.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Report completeness is bounded by engagement artifacts; missing evidence/verification is stated not invented; observations are not verified proof.

## References

- CVSS v3.1 specification: https://www.first.org/cvss/v3-1/specification-document
- OWASP WSTG - Reporting: https://owasp.org/www-project-web-security-testing-guide/
- MITRE ATT&CK: https://attack.mitre.org/
- red-book (further reading, not copied): https://red.infiltr8.io/redbook/
