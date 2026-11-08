---
name: playbook-name               # MUST equal the directory name, kebab-case
description: "One sentence: what this playbook does and when to use it. MUST end with a Triggers list. Triggers: 'keyword1', 'keyword2', 'keyword3'."
attack: [T1190]                   # MITRE ATT&CK IDs (T#### or T####.###) — at least one tag of attack/wstg
wstg: [WSTG-INPV-03]              # OWASP WSTG IDs (WSTG-XXXX-##) — optional, web playbooks
risk: medium                      # low | medium | high — required for exploitation playbooks
intensity: [stealth, balanced, aggressive]   # profiles this playbook parameterizes
---

# Playbook Title

One paragraph: what this playbook covers, where it sits in the engagement
lifecycle, and what it does NOT cover (link the playbook that does).

## Preconditions

- Engagement initialized via `engagement-start` — `.pentest/engagement/<target>/` exists, scope declared
- Requires the `kratos-tools` container (M2 — until then: plan and document, do not execute)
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

**PoC-first policy — marker payloads only by default.**

- Default PoC: `<the exact benign marker payload for this class>`
- Demonstrate, document, stop.

## Escalation gate

Required for exploitation playbooks.

- `<action>` → route to `<playbook>` **and** require explicit operator instruction in chat
- Never chain automatically beyond the marker PoC.

## Next phase

- → `<playbook>` (when condition X)
- → `report-generation` (when testing is complete)

## References

Further reading — links only, never copied content:

- Tool docs: <link>
- PortSwigger / OWASP WSTG: <link>
- red-book page: <link>
