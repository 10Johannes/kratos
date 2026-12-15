---
name: vuln-deserialization
description: "Detect insecure deserialization: identify serialized object formats (Java, .NET, PHP, Python pickle, Ruby Marshal, YAML, node-serialize), fingerprint the parser behavior, and prove deserialization without executing gadget chains. Triggers: 'deserialization', 'insecure deserialization', 'serialized object', 'java serialization', 'php object injection', 'pickle', 'yaml deserialization', 'viewstate', 'gadget chain'."
attack: [T1190]
cwe: [CWE-502]
wstg: [WSTG-INPV-11]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Insecure Deserialization

Finds endpoints that deserialize attacker-controlled objects and proves the
parser is reachable — **without running a gadget chain**. PoC is a format
fingerprint plus a parser-behavior signature; RCE via gadgets is in scope.

## Preconditions

- Engagement initialized; target in `scope.txt`
- `engagement-conventions` read
- `kratos-tools` sandbox up
- Sources of serialized input: cookies, view state, hidden fields, import features, queue payloads, API params accepting base64 blobs

## Phases

### Phase 1 — Identify serialized formats

| Format | Fingerprint |
|---|---|
| Java | base64 starting `rO0AB`, or raw `AC ED 00 05` |
| .NET | base64 `AAEAAAD`, ViewState `__VIEWSTATE` field |
| PHP | `O:<len>:"Class":` or `a:<len>:{` |
| Python | pickle protocol bytes `\x80\x04`, base64 `gASV` |
| Ruby | `\x04\x08` Marshal header |
| YAML | `!!python/object`, `!ruby/object`, custom tags |
| node-serialize | `{"rce":"_$$ND_FUNC$$_function(){...}"}` |

Record which inputs carry a hit (cookie, hidden field, API body).

### Phase 2 — Prove the parser is reachable (no gadgets)

Send a *structurally valid but inert* object of the same format and compare
behavior against a deliberately malformed one:

```bash
# host level: malformed Java stream should produce a deserialization error if parsed
docker exec kratos-tools bash -lc 'curl -s -i -X POST https://TARGET/api/import -H "Content-Type: application/octet-stream" --data-binary "rO0ABXNyAA==" | tee /workspace/logs/vuln-deserialization/java-error.txt'
```

A stack trace, class-loading error, or format-specific rejection proves the
parser runs. A generic 400 proves input validation earlier in the chain.
Repeat for the detected format; the goal is the **signature difference**, not
payload execution.

### Phase 3 — Check the format-specific surface

- **PHP**: object injection into magic methods (`__wakeup`, `__destruct`) —
  confirm class availability through error messages only
- **YAML**: tag handling (`!!python/object/apply:os.system`) — do not execute;
  probe whether unsafe tags are loaded
- **Java/.NET ViewState**: MAC enforcement (is ViewState validated?) — a
  tampered-but-inert ViewState rejection/acceptance signature is the proof
- **node-serialize**: function wrapper presence in input handling

### Phase 4 — Classify and route

- Parser reachable + no MAC/validation → High finding (RCE potential via gadgets)
- MAC enforced / safe deserialization → record as positive control
- WAF filtering the payload → `waf-bypass`

## Expected output

- Format identified per input
- Parser-behavior signature captured (error or acceptance difference)
- A finding stating "deserializes attacker input; gadget chain would be required for code execution"

## Evidence

`evidence/vuln-deserialization-<input>/`: the inert payload, the response pair,
a README with format, parser signature, and why no gadget was executed.

## PoC

**Inert-object fingerprint only:**

- A valid/malformed pair demonstrating parser reachability
- No gadget chain, no command execution, no file read

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Gadget-chain generation and execution (ysoserial-style) | `vuln-rce` | in scope + blast radius noted |
| File read/write via deserialization | `vuln-rce` file-operations path | in scope + blast radius noted |
| Queue/broker payload injection | `net-pivoting-tunnels` scope | in scope + blast radius noted |

## Next phase

- → `vuln-rce` when gadget execution is approved
- → `waf-bypass` when payloads are filtered
- → `report-generation`

## Definition of done

- [ ] Serialized format/parser behaviour fingerprinted and harmless parser-probe evidence saved; gadget execution only under its condition.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Proof avoids gadget-chain execution; safe probes may not surface the parser in every container; codecs differ by stack.

## References

- PortSwigger — Insecure deserialization: https://portswigger.net/web-security/deserialization
- OWASP — Deserialization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
