---
name: phishing-campaign
description: "Run an authorized phishing simulation: validate a named recipient list, send a benign pretext in batches, track opens/clicks, stop on any complaint, and report susceptibility metrics. Real credential capture and malware are refused. Triggers: 'phishing campaign', 'simulation', 'pretext', 'click tracking', 'susceptibility', 'phishing test', 'phishing-campaign'."
attack: [T1566.002]
cwe: [CWE-451]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Phishing Campaign

Executes a **named, authorized** simulation. The recipient list is explicit
individuals who consented (or the client's designated test group) — never an
open domain, never a harvested list.

## Preconditions

- Infrastructure tested (`phishing-infrastructure` PoC passed)
- **Named authorized recipient list** (explicit individuals/test group)
- Written approval naming the campaign, window, and stop conditions
- A handling plan for captured credentials: usable in scope, rotated at teardown, deleted after
- A stop contact reachable during the window

## Phases

### Phase 1 — Validate the recipients

- Confirm every address is on the approved list; reject wildcards/domains
- Remove anyone who opted out or is on leave
- Define the stop conditions: complaint, abuse report, security-team request,
  or any sign the campaign is causing harm

### Phase 2 — Pretext design

- Benign, non-destructive, and relevant to the authorized scenario
- No malware attachments, no credential prompts to real accounts
- Include a clear contact/unsubscribe path appropriate to the simulation

### Phase 3 — Batched send

- Small batches (e.g., 10–20 recipients), spaced per intensity
- Monitor bounces and complaints between batches
- Stop immediately on any stop condition

### Phase 4 — Tracking

- Opens/clicks tracked by the platform
- Credential capture: real recipients permitted in scope; usable to prove impact, hashed in the report, rotated at teardown
- Session capture (evilginx3): permitted in scope; sessions purged after evidence capture

### Phase 5 — Metrics and teardown

- Delivery, open, click, and report rates per batch
- Time-to-first-click and time-to-security-report
- Teardown infrastructure and purge captured test data

## Expected output

- Delivery/click/report metrics table
- Stop-condition log (none triggered, or what stopped it)
- Teardown confirmation

## Evidence

`evidence/phishing-campaign-<campaign>/`: recipient count (no addresses in the
report body), metrics, stop log, teardown.

## PoC

**Delivery + tracking to authorized recipients:**

- One delivered email and one tracked click from a consenting participant
- Credentials handled under the retention rule: usable in scope to prove impact, hashed in the report, rotated at teardown, deleted after

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Real user credentials | permitted | usable in scope to prove impact; hashed in the report, rotated at teardown, deleted after |
| Malware/payload attachments | **refused** | never |
| Sending beyond the named list | **refused** | never |
| Persistence via mail rules | permitted | rule removed and removal verified at teardown |

## Next phase

- → `phishing-detection-aid` for the blue-team view
- → `report-generation`

## Definition of done

- [ ] Named recipient list validated, benign pretext batched, opens/clicks tracked, stop on complaint; metrics saved.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Real credential capture and malware are refused; named agreed recipients only; provider limits/consent constrain timing.

## References

- gophish: https://getgophish.com/
- MITRE ATT&CK phishing: https://attack.mitre.org/techniques/T1566/
- red-book Initial Access (further reading, not copied): https://red.infiltr8.io/redbook/redteam/delivery/
