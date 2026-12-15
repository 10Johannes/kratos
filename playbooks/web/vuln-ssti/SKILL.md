---
name: vuln-ssti
description: "Detect server-side template injection and fingerprint the engine: arithmetic probes across template syntaxes, an output-based engine decision tree, and a marker-render PoC. OS-command payloads are documented for the report and executed only in scope. Triggers: 'ssti', 'template injection', 'server-side template injection', 'jinja', 'twig', 'freemarker', 'velocity', 'thymeleaf', 'smarty', 'template engine', 'vuln-ssti'."
attack: [T1190, T1059]
cwe: [CWE-1336, CWE-94]
wstg: [WSTG-INPV-18]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Server-Side Template Injection

User input reaching a template engine is code evaluation. Detection is
arithmetic: feed each engine family its multiplication syntax and look for
`49`. The PoC renders the marker string through the engine — proving
evaluation without touching the OS. Engine-specific OS-execution payloads are
recorded for the report only.

Not covered: command injection outside template contexts (`vuln-rce`),
client-side template injection in browsers (out of scope for server testing).

## Preconditions

- Engagement initialized (`engagement-start`); target in `scope.txt`
- `engagement-conventions` read — marker is `pwned-<engagement_id>`
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)
- Injection candidates identified: reflected inputs that plausibly reach server-side rendering (email templates, invoices, previews, CMS fields, report generators)

## Phases

### Phase 1 — Arithmetic probes (one syntax per family)

Send each probe URL/body-encoded in the same parameter, one at a time:

| Probe | Engine families signalled by `49` |
|---|---|
| `{{7*7}}` | Jinja2 (Python), Twig (PHP), Nunjucks (JS), Pebble (Java) |
| `${7*7}` | FreeMarker, JSP EL, Thymeleaf inline, Velocity-adjacent |
| `<%= 7*7 %>` | ERB (Ruby), EJS (JS) |
| `#{7*7}` | Ruby string interpolation, some Thymeleaf dialects |
| `{7*7}` | Smarty (PHP), some custom engines |
| `@(7*7)` | Razor (.NET) |
| `*{7*7}` | Thymeleaf (unth: expressions) |

```bash
# host level: ONE PowerShell-safe line per command; outer quotes always single
# %7B%7B = {{   %7D%7D = }}   — single quotes in payloads travel as %27
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/vuln-ssti && curl -s "https://TARGET/preview?name=%7B%7B7%2A7%7D%7D" | tee /workspace/logs/vuln-ssti/probe-jinja.txt'
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/preview?name=%24%7B7%2A7%7D" | tee /workspace/logs/vuln-ssti/probe-freemarker.txt'
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/preview?name=%3C%25%3D%207%2A7%20%25%3E" | tee /workspace/logs/vuln-ssti/probe-erb.txt'
```

A literal `49` appearing where the input is echoed = evaluation. Unchanged
probe or a sanitized error = not evaluated (record the negative — coverage
matters).

### Phase 2 — Engine fingerprint decision tree

Once arithmetic lands, narrow the engine with distinguishing probes:

1. `{{7*'7'}}` → `7777777` suggests Jinja2 (string multiply); `49` suggests Twig
2. Error messages or stack traces that leak engine names (`jinja2`, `twig`, `freemarker.template.TemplateException`, `Thymeleaf`)
3. Sanitizer behavior: which delimiters survive encoding, whether `{{ }}` is escaped
4. `{{config}}`-style object dumps only if the first two steps are inconclusive — record output, no traversal

Note the engine + language in the finding; the escalation route depends on it.

### Phase 3 — Marker-render PoC

Render the marker string through the engine — evaluation proof, zero OS risk:

```bash
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/preview?name=%7B%7B%27pwned-ENGID%27%7D%7D" | tee /workspace/logs/vuln-ssti/poc-jinja.txt'
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/preview?name=%24%7B%27pwned-ENGID%27%7D" | tee /workspace/logs/vuln-ssti/poc-freemarker.txt'
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/preview?name=%3C%25%3D%20%27pwned-ENGID%27%20%25%3E" | tee /workspace/logs/vuln-ssti/poc-erb.txt'
```

PoC proven when the rendered page contains `pwned-<engagement_id>` where the
template placeholder was. Cite the exact encoding used.

### Phase 4 — Document the execution path (not executed)

For the report, list the engine-specific OS-execution payload family that
*would* achieve RCE — e.g. Jinja2 object-walk to `os.popen`, FreeMarker
`?new()` gadget chains, ERB Kernel calls. These stay in the "engine reached —
RCE possible" section of the report; executing them routes through the gate.

### Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| probe pacing | manual, one param | sequence per candidate | full syntax matrix per candidate |
| encoding | plain | plain + URL | + double-encoding / unicode variants |

## Expected output

- `probe-*.txt` — per-syntax results, `49` sightings marked
- Engine family identified (Jinja/Twig/FreeMarker/ERB/Smarty/Razor/Thymeleaf)
- `poc-*.txt` — marker render proof
- Common failure modes: all probes sanitized (input not reaching the engine); `49` appears by coincidence in page content (re-test with a second computation, e.g. `8*8`, to disambiguate); error page hides engine but evaluation works (proceed with render PoC anyway)

## Evidence

`evidence/vuln-ssti-<param>/`:

- `request.txt` / `response.txt` — the arithmetic probe and the marker render
- `README.md` — probe matrix, engine conclusion with reasoning, encoding used
- The documented (not executed) RCE payload family for the engine

`findings.md` entry per conventions — SSTI with template-evaluation proof is
High; note RCE potential in the impact statement.

## PoC

**Marker payloads only, by default:**

- Arithmetic: `{{7*7}}` → `49` (and one disambiguating second probe)
- Render: the marker string through the confirmed engine, e.g. `{{'pwned-<engagement_id>'}}`

Marker first: rendering the marker proves execution. OS access continues in scope with blast radius recorded.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| OS command execution via engine gadget payloads | `vuln-rce` | in scope + blast radius noted |
| File read/write via engine objects | `vuln-rce` file-operations path | in scope + blast radius noted |
| Deserialization gadget chains discovered alongside SSTI | `vuln-deserialization` (M5) | in scope + blast radius noted |

## Next phase

- → `vuln-rce` when the operator approves the RCE chain (gate above)
- → `report-generation` when testing wraps

## Definition of done

- [ ] Template syntax arithmetic probes, engine fingerprint and marker-render PoC evidence saved.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Sandboxed templates may block builtin access; fingerprint heuristics can misidentify; OS command payloads execute only in scope.

## References

- PortSwigger — Server-side template injection: https://portswigger.net/web-security/server-side-template-injection
- OWASP WSTG (Input Validation): https://owasp.org/www-project-web-security-testing-guide/
- OWASP — Server-Side Template Injection: https://owasp.org/www-community/attacks/Server_Side_Template_Injection
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
