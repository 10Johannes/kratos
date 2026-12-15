---
name: phishing-detection-aid
description: "Turn a phishing simulation into defensive value: susceptibility metrics, mail-gateway detection checks (SPF/DKIM/DMARC, quarantine), reporting-rate analysis, and concrete awareness recommendations. Triggers: 'phishing metrics', 'susceptibility', 'awareness', 'mail gateway', 'quarantine', 'report rate', 'phishing-detection'."
attack: [T1566]
cwe: [CWE-451]
last_reviewed: 2026-12-15
risk: low
intensity: [stealth, balanced, aggressive]
---

# Phishing Detection Aid

The blue-team half of a phishing simulation: quantify susceptibility, test
whether the mail gateway catches the infrastructure, and produce
recommendations the client can act on.

## Preconditions

- A completed authorized campaign (`phishing-campaign`) or a gateway-only test
- Mail-gateway logs/headers available to the operator
- `engagement-conventions` read

## Phases

### Phase 1 — Susceptibility metrics

| Metric | Meaning |
|---|---|
| Delivery rate | reached inbox vs spam vs blocked |
| Open rate | message opened |
| Click rate | link clicked (susceptibility) |
| Credential-entry rate | entered data (test accounts only) |
| Report rate | reported to security |
| Time to report | median minutes from delivery to report |

Segment by team/department (aggregate only; no individual naming in reports
unless the client explicitly asks and law permits).

### Phase 2 — Gateway detection check

From the campaign headers/logs, record for each batch:

- SPF/DKIM/DMARC results
- Gateway verdict (delivered/quarantined/blocked) and the reason
- URL-reputation or sandbox verdict on the landing domain

```bash
# host level: inspect authentication results from a captured sample
docker exec kratos-tools bash -lc 'grep -iE "Authentication-Results|X-Spam|X-MS-Exchange" /workspace/logs/phishing-campaign/*.eml 2>/dev/null | head -20'
```

### Phase 3 — Gap analysis

| Gap | Impact | Recommendation |
|---|---|---|
| No DMARC enforcement on lookalikes | spoofing possible | p=reject + monitoring |
| Gateway let the domain through | delivery risk | domain reputation feed |
| Low report rate | slow response | one-click report button + training |
| High click rate in a team | targeted risk | role-specific awareness |

### Phase 4 — Defensive recommendations

- Technical: DMARC/SPF/DKIM enforcement, external-sender banners, link
  isolation, attachment sandboxing
- Process: reporting workflow, response SLAs, simulation cadence
- People: targeted training for high-click segments (no shaming)

## Expected output

- Metrics table (aggregate)
- Gateway verdict table
- Gap analysis + recommendations

## Evidence

`evidence/phishing-detection-aid-<campaign>/`: metrics, gateway excerpts
(redacted), recommendations.

## PoC

**Defensive evidence only:**

- Aggregate metrics and gateway verdicts
- No individual-level shaming data unless explicitly required

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Individual performance reporting | **refused by default** | explicit written client request + legal review |
| Further simulations | `phishing-campaign` | in scope + blast radius noted |
| Credential reuse from a simulation | permitted | in scope; rotated at teardown |

## Next phase

- → `report-generation` (this feeds the executive summary)
- → next awareness cycle per the client's schedule

## Definition of done

- [ ] Susceptibility metrics, mail-gateway checks (SPF/DKIM/DMARC/quarantine) and reporting-rate analysis recorded with recommendations.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Observational/defensive only; metrics are limited to simulation data; gateway behaviour depends on the provider.

## References

- DMARC: https://dmarc.org/overview/
- NCSC phishing guidance: https://www.ncsc.gov.uk/collection/phishing
- red-book Initial Access (further reading, not copied): https://red.infiltr8.io/redbook/redteam/delivery/
