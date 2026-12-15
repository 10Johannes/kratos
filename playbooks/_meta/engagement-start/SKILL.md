---
name: engagement-start
description: "Initialize a new pentest engagement: collect the in-scope target list, create the engagement workspace, record engagement metadata and intensity profile, and route to the first recon playbook. Run this BEFORE any other playbook in an engagement. Triggers: 'start engagement', 'new engagement', 'begin pentest', 'new target', 'scope declaration', 'initialize engagement'."
cwe: [CWE-1059]
last_reviewed: 2026-12-15
risk: low
intensity: [stealth, balanced, aggressive]
---

# Engagement Start

Every engagement begins here. This playbook creates the workspace, records scope
and settings, and hands off to recon. It touches no targets — it is pure setup.

## Preconditions

- The operator has named what they want tested
- No engagement workspace exists yet for this target (check `.pentest/engagement/`)

## Phases

### Phase 1 — Collect the engagement declaration

Ask the operator explicitly and record the answers verbatim:

1. **In-scope targets** — domains, hostnames, IPs, CIDR ranges
2. **Explicit exclusions** — anything inside those ranges that must NOT be touched
3. **Testing window** — dates/times the client expects traffic (affects scheduling)
4. **Intensity profile** — `stealth` | `balanced` | `aggressive` (default `balanced`)
5. **Known context** — technologies, credentials/test accounts available, client contacts
6. **Impact appetite** — ask the client directly whether they want the assessment to show how
   devastating an attack could be, or to stay within a conservative envelope. Most do not; some
   explicitly do, and the answer must be recorded rather than assumed.
   - A conservative answer (or no answer) is the default: nothing beyond the intensity profile.
   - A request for maximum impact is an **authorisation the client issues**, not an operator
     preference. Record it with `kratos impact grant` — a named authority (RoE clause, signed
     email, ticket id), a profile (`elevated` | `maximum`), and an end time (`--until`). It can be
     revoked in one call with `kratos impact revoke`.
   - It never covers what the Refusals forbid: unbounded denial of service against production,
     real users, or third parties. Say that back to the client so the envelope is understood.

If the operator gives vague scope ("the whole company"), narrow it down before
proceeding. Everything later keys off this list.

### Phase 2 — Create the workspace

Create the engagement directory using your file tools (not shell — host shells
differ between PowerShell and bash):

```
.pentest/engagement/<target-slug>/
├── metadata.json
├── scope.txt
├── findings.md
├── evidence/
├── logs/
└── report/
```

`<target-slug>`: lowercase primary domain or IP with dots replaced by `-`
(e.g. `example-com`). If two engagements target the same host, suffix `-2`.

### Phase 3 — Record metadata

Write `metadata.json`:

```json
{
  "engagement_id": "ENG-<YYYYMMDD>-<4 random alphanumerics>",
  "target": "<display name from operator>",
  "slug": "<target-slug>",
  "intensity": "balanced",
  "scope": [
    { "type": "host", "value": "example.com", "notes": "primary web app" },
    { "type": "cidr", "value": "203.0.113.0/24", "notes": "app subnet" }
  ],
  "exclusions": [],
  "egress": { "profile": "pending", "verified_ip": null },
  "created": "<ISO timestamp>"
}
```

The `engagement_id` is the marker seed: every PoC payload in this engagement
uses `pwned-<engagement_id>` (see engagement-conventions).

Write `scope.txt` — machine-readable, one entry per line:

```
# in-scope (type:value)
host:example.com
cidr:203.0.113.0/24
# per-engagement infrastructure: reachable in the tunnel, never a target
# (a callback host for OOB testing, for example)
service:callback.example.com
# exclusions
!host:mail.example.com
```

Write an empty `findings.md` with just a header line: `# Findings — <target>`.

### Phase 4 — Egress verification

Egress is live and fail-closed: `kx` exits 3 when the tunnel is unhealthy, and the gateway holds the
scope allowlist. Verify once per engagement and stamp the result into `metadata.json`:

```bash
# egress identity - allowlisted service, never a target
docker exec kratos-tools bash -lc 'curl -s --max-time 10 https://ifconfig.me'
```

Record the returned address as `egress.verified_ip`, replacing the `null` placeholder. If the call
fails, stop: do not test from the bare IP. Diagnose with `scripts/egress-check.sh` / `.ps1` first.

Record the agreed testing window as `window.start` / `window.end` (ISO-8601 UTC) in
`metadata.json`. `kx` enforces it: outside the window every command is refused with exit 8, and a
window it cannot parse is refused with exit 1. Omit the field only when the engagement has no
window at all.

### Phase 5 — Route to recon

Summarize the engagement back to the operator (scope, exclusions, intensity,
engagement_id), then suggest the first playbooks in order:

1. `recon-domain` (external enumeration)
2. `recon-web` (fingerprinting — most targets sit behind a WAF/CDN)
3. `recon-network` (if IP ranges are in scope)

## Expected output

- `.pentest/engagement/<slug>/` exists with all files above
- `metadata.json` parses and contains the full scope and intensity
- The operator has confirmed the scope summary in chat

## Evidence

This playbook's artifacts ARE its evidence: `metadata.json` and `scope.txt`
are the engagement's source of truth. Later phases compare every command's
target against `scope.txt`.

## Next phase

- → `recon-domain` / `recon-web` / `recon-network` (first recon phase)
- → `engagement-conventions` (read before executing any phase playbook)

## Definition of done

- [ ] metadata.json created, scope approved in the guard store, findings.md scaffolded, egress record checked.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Scope entries are declarations until approved; contract terms beyond scope.txt (RoE clauses) are operator-checked.

## References

- Internal: `playbooks/_meta/engagement-conventions/SKILL.md` — artifact layout, proof-first policy, intensity profiles
