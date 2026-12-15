---
name: playbook-name               # MUST equal the directory name, kebab-case
description: "One sentence: what this playbook does and when to use it. MUST end with a Triggers list. Triggers: 'keyword1', 'keyword2', 'keyword3'."
attack: [T1190]                   # MITRE ATT&CK IDs (T#### or T####.###) — at least one tag of attack/wstg
wstg: [WSTG-INPV-03]              # OWASP WSTG IDs (WSTG-XXXX-##) — backfilled on web/recon playbooks
cwe: [CWE-79]                     # CWE IDs (CWE-###) — required, lint-enforced
last_reviewed: 2026-12-15         # YYYY-MM-DD — required, lint-enforced; check-intel flags stale
risk: medium                      # low | medium | high — required for exploitation playbooks
intensity: [stealth, balanced, aggressive]   # profiles this playbook parameterizes
---

# Playbook Title

One paragraph: what this playbook covers, where it sits in the engagement
lifecycle, and what it does NOT cover (link the playbook that does).

## Preconditions

- Engagement initialized via `engagement-start` — `.pentest/engagement/<target>/` exists, scope declared
- Requires the `kratos-tools` container and a healthy gateway — every target-touching command runs
  through `kx` or `docker exec kratos-tools`
- Playbook-specific: authenticated access? Second controlled account? Wordlists present?

## Phases

### Phase 1 — Name

Purpose sentence.

```bash
# host level: ONE PowerShell-safe line; outer quotes always single
docker exec kratos-tools bash -lc 'subfinder -d example.com -silent'
```

How to interpret the output. Save raw output:

```bash
docker exec kratos-tools bash -lc 'subfinder -d example.com -silent > /workspace/logs/<name>/phase1.txt'
```

### Phase 2 — Name

Continue per phase. Parameterize by intensity:

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| `<tool flag>` | `-T2` | `-T4` | `-T5` |

## Expected output

What success looks like — example snippets, common failure modes and what they mean.

## Evidence

Save to `.pentest/engagement/<target>/evidence/<finding-slug>/`:

- `request.txt` / `response.txt` — full HTTP pair (exploitation playbooks)
- `<tool>.log` — full tool output
- `README.md` — exact command lines used + interpretation

Record the finding in `findings.md` per the conventions playbook.

## PoC

**Proof-first policy — default to a benign marker, then continue as the finding and scope require.**

- Default proof: `<the exact benign marker payload for this class>`
- The marker is the cheapest unambiguous evidence, not a ceiling.

## Continuation

Required for exploitation playbooks.

- `<action>` → route to `<playbook>`; condition: target in `scope.txt`, blast radius recorded,
  rollback noted where the action is reversible
- Continuation is authorized by the engagement record, not by a chat message.

## Next phase

- → `<playbook>` (when condition X)
- → `report-generation` (when testing is complete)

## Definition of done

- [ ] `<specific deliverable or artifact that proves this playbook finished>`
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative
  probe); coverage state updated.

## Limitations

- `<what this playbook does NOT prove or cover; route the rest to its owning playbook>`
- `<method or environment limit the client should know>`

## References

Further reading — links only, never copied content:

- Tool docs: <link>
- PortSwigger / OWASP WSTG: <link>
- red-book page: <link>
