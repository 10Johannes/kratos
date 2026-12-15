---
name: vuln-business-logic
description: "Model a business flow, build its assumption table, and probe logic flaws with safe mutations on your own disposable objects: quantity/price tampering, step skipping, parameter and flag abuse, and duplicate submission. Every probe is marker-valued and operator-scoped. Triggers: 'business logic', 'logic flaw', 'price tampering', 'quantity manipulation', 'step bypass', 'workflow bypass', 'parameter tampering', 'coupon abuse', 'vuln-business-logic'."
cwe: [CWE-840, CWE-20]
wstg: [WSTG-BUSL-01]
last_reviewed: 2026-12-15
risk: medium
intensity: [stealth, balanced, aggressive]
---

# Business Logic Flaws

Scanners cannot find these — logic flaws are found by understanding what the
application *assumes* and testing where those assumptions are enforced only on
the client. The discipline here is restraint: every probe touches only your own
disposable objects, every write is the marker, and anything affecting money,
inventory, or other users is in scope.

Not covered: race conditions (`vuln-race-conditions`, M5), authorization flaws
(`vuln-idor`), input-injection classes (their own playbooks).

## Preconditions

- Engagement initialized (`engagement-start`); target in `scope.txt`
- `engagement-conventions` read — marker is `pwned-<engagement_id>`
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)
- A test account with a **disposable workflow object** (cart, draft, trial)
- Operator has confirmed which objects are disposable before any write

## Phases

### Phase 1 — Model the flow

Document the business process as states and transitions before touching it:

```
Register → verify → trial → cart → checkout → pay → fulfill
```

For each step record: inputs the client controls, values the server is expected
to recompute (price, totals, limits), and side effects. Sources: `recon-web`
content map, `recon-secrets-osint` endpoints, and manual browsing of your test
account.

### Phase 2 — Build the assumption table

| Assumption the app makes | Where it should be enforced | Where to test |
|---|---|---|
| quantity is a positive integer | server, on add/update | cart update API |
| price comes from the catalog | server, on checkout | cart line item payload |
| steps run in order | server, per-step state machine | jump to step N directly |
| coupon applies once | server, per account | re-submit redemption |
| trial length fixed | server, by account | start/restart trial |
| user role fixed | server, on every request | flag fields in profile payload |

Each row becomes one probe in Phase 3.

### Phase 3 — Safe mutations (own objects only)

```bash
# host level: ONE PowerShell-safe line per command; outer quotes always single
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/vuln-business-logic && curl -s -i -X POST "https://TARGET/api/cart/line" -b "COOKIE" -H "Content-Type: application/json" --data "{\"item\":\"SKU-1\",\"qty\":-1}" | tee /workspace/logs/vuln-business-logic/qty-negative.txt'
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/cart/line" -b "COOKIE" -H "Content-Type: application/json" --data "{\"item\":\"SKU-1\",\"qty\":0,\"price\":0.01}" | tee /workspace/logs/vuln-business-logic/price-override.txt'
docker exec kratos-tools bash -lc 'curl -s -i "https://TARGET/checkout/step3" -b "COOKIE" | tee /workspace/logs/vuln-business-logic/step-skip.txt'
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/coupon/redeem" -b "COOKIE" --data "code=PWNED-ENGID" | tee /workspace/logs/vuln-business-logic/coupon-marker.txt'
```

Rules for every probe:

1. Disposable object only — never a real order, never another user's object
2. Marker value for any stored string field (`pwned-<engagement_id>`)
3. No financial settlement step: stop before payment confirmation even on your own cart
4. Pace mutations under the aggression guard; duplicate-submission races route to `vuln-race-conditions`

### Phase 4 — Diff and rate by business impact

Compare responses (`jq`-normalized JSON) and the resulting object state. A
logic flaw is confirmed when the server accepted a state that its own rules
forbid. Rate by **business impact math**, not CVSS defaults: a negative
quantity accepted in a cart is High if checkout honors it; a step-skip that
changes a UI-only wizard is Low.

Document the money/inventory/entitlement impact explicitly in the finding —
this is what the client's risk owner needs.

### Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| probe pacing | manual one-at-a-time | ~10 rps | batched matrix, still one object |
| mutation set | assumption table only | + edge values (max int, decimals) | + encoding/type confusion (string vs int) |

## Expected output

- Per-row probe results in `logs/vuln-business-logic/`
- Confirmed logic flaws with before/after state and impact math
- Common failure modes: every mutation rejected (well-implemented server — record as positive control); the workflow refuses state jumps (good); price recomputation at checkout neutralizes cart tampering (note the defense)

## Evidence

`evidence/vuln-business-logic-<flow-slug>/`:

- `request.txt` / `response.txt` per confirmed probe
- `README.md` — flow model, assumption row tested, before/after state, impact math
- Explicit note that only disposable objects were used, with the marker value

`findings.md` entry per conventions.

## PoC

**Marker payloads only, by default:**

- A state the app forbids, reached on your own disposable object (e.g. negative quantity accepted, step skipped, coupon marker stored)
- A marker-valued write (`pwned-<engagement_id>`) proving the unintended state persisted

Prove the flow without settlement unless the engagement authorizes a real transaction.

**E3 artifact for a value delta:** on a disposable account, capture the before state, perform the
manipulation, capture the after state, and record the **delta** with the two requests that produced
it. That is what the Critical gate's "demonstrated value change" requires — the delta, not the
ledger.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Any probe affecting money, inventory, or another user's data | impact documented before the probe | permitted in scope; blast radius and rollback recorded; marker values on disposable objects |
| Completing a checkout/payment flow to prove impact | `report-generation` as critical finding (impact extrapolated) | in scope + blast radius noted |
| Race-condition duplication | `vuln-race-conditions` (M5) | in scope + blast radius noted |

## Next phase

- → `vuln-idor` when the flow exposes object references
- → `report-generation` when testing wraps

## Definition of done

- [ ] Assumption table, marker-valued mutation probes on own disposable objects and workflow/price/step evidence saved.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Logic assumptions are product-specific; testing uses disposable objects; race bursts are bounded; cannot exhaust every business rule.

## References

- PortSwigger — Business logic vulnerabilities: https://portswigger.net/web-security/logic-flaws
- OWASP WSTG (Business Logic Testing): https://owasp.org/www-project-web-security-testing-guide/
- OWASP — Business Logic Vulnerabilities: https://owasp.org/www-community/vulnerabilities/Business_logic_vulnerability
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
