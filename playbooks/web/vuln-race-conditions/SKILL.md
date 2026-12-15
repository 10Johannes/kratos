---
name: vuln-race-conditions
description: "Test for race conditions and time-of-check/time-of-use flaws with controlled parallel bursts: single-use token replay, duplicate redemption, and limit-bypass probes on your own disposable objects. Availability-aware pacing is mandatory. Triggers: 'race condition', 'toctou', 'parallel requests', 'duplicate submission', 'coupon double spend', 'limit bypass', 'concurrent', 'race-conditions'."
attack: [T1190]
cwe: [CWE-362, CWE-367]
wstg: [WSTG-BUSL-04, WSTG-BUSL-05]
last_reviewed: 2026-12-15
risk: high
intensity: [balanced, aggressive]
---

# Race Conditions & TOCTOU

Races are proven by firing requests that are *simultaneous enough* to beat a
check-then-act gap. That property makes this the most availability-sensitive
web playbook: bursts are bounded, paced, and only ever aimed at your own
disposable objects.

## Preconditions

- Engagement initialized; target in `scope.txt`
- `engagement-conventions` read — marker is `pwned-<engagement_id>`
- Operator confirmation of a **disposable object** (own cart, own coupon, own trial)
- Aggression guard active; target's capacity expectations understood
- `kratos-tools` sandbox up

## Phases

### Phase 1 — Identify check-then-act candidates

- Single-use tokens (coupon redemption, invite codes, password reset)
- Balance/limit checks (withdraw, transfer, free-tier limits)
- Uniqueness constraints (register username, claim handle)
- Inventory decrements (last item in stock)
- Vote/like counters

For each: what is checked, what is changed, and where the gap sits.

### Phase 2 — Baseline sequential behavior

First prove the control works sequentially: two requests, second must be
rejected. If it is not, you have a logic bug (route to `vuln-business-logic`),
not a race.

### Phase 3 — Controlled parallel burst

```bash
# host level: 10 simultaneous identical requests (own disposable object only)
docker exec kratos-tools bash -lc 'seq 1 10 | xargs -P10 -I{} curl -s -o /workspace/logs/vuln-race-conditions/run-{}.txt -w "%{http_code} " -X POST https://TARGET/api/coupon/redeem -b "COOKIE" --data "code=PWNED-ENGID"'
```

Notes:

- 10–20 parallel requests is the default; higher concurrency is bounded by the aggression guard's ceiling
- Never target login, payment settlement, or shared infrastructure endpoints
- Pause between bursts (30s+) and watch for 5xx/timeout spikes — stop on either
- Use the marker as the value so any persisted state is visible and disposable

### Phase 4 — Analyze

Count successful responses vs expected. A race is confirmed when more requests
succeed than the control permits (e.g., 3× `200` on a single-use coupon).
Capture the response set and any resulting state difference on your own object.

### Phase 5 — Intensity and guard

| Setting | balanced | aggressive |
|---|---|---|
| parallelism | 10 | 20 (operator-approved) |
| bursts | 1–2 | 3–5, spaced 60s |
| stop condition | any 5xx spike | any 5xx spike |

`stealth` is not listed: races are inherently concurrent; use `balanced` as the
minimum. The aggression guard's auto-backoff overrides any playbook setting.

## Expected output

- Sequential control confirmed (second request rejected)
- Burst results: N successes where 1 was expected
- State proof on the disposable object (marker value applied multiple times)

## Evidence

`evidence/vuln-race-conditions-<flow>/`: all response files, a README with
parallelism, timestamps, observed successes vs expectation, and the cleanup
state of the disposable object.

## PoC

**Duplicate application on your own object only:**

- N accepted requests on a single-use action, with the marker persisted
- No real money, inventory, or other users involved

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Race affecting money/inventory/other users | `report-generation` as critical finding | in scope + blast radius noted |
| Sustained high-concurrency testing | **excluded by design** | availability risk |
| Chaining the duplicate state into further abuse | `vuln-business-logic` | in scope + blast radius noted |

## Next phase

- → `vuln-business-logic` for the logic gap behind the race
- → `report-generation`

## Definition of done

- [ ] Controlled parallel bursts test single-use token/limit/double-spend on own objects with timing evidence and stop conditions.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Availability-aware pacing is mandatory; unbounded bursts can affect production; non-deterministic races need repeated sampling.

## References

- PortSwigger — Race conditions: https://portswigger.net/web-security/race-conditions
- OWASP WSTG (Business Logic): https://owasp.org/www-project-web-security-testing-guide/
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
