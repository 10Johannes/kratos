# Contributing to Kratos

## The non-negotiable rule: original content, cited sources

Kratos playbooks are **100% original content**. Two of our knowledge sources have
restrictive or absent licenses and **must never be copied**:

- [red-book / infiltr8](https://red.infiltr8.io/) — custom "educational use only" license
- [THC tips & tricks](https://github.com/hackerschoice/thc-tips-tricks-hacks-cheat-sheet) — no license (all rights reserved)

Rules:

1. **Write from knowledge, not from the source.** Facts and techniques are fine to cover; expression must be yours.
2. **Never paste** content from red-book, THC, or any other third-party site into a playbook.
3. **Cite as further reading** in the `## References` section — a link with a one-line description is the correct way to honor a source.
4. Preferred citations: official tool docs, [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/), [PortSwigger Web Security Academy](https://portswigger.net/web-security), MITRE ATT&CK.

If a PR contains copied text, it will be rejected regardless of quality.

## Playbook authoring rules

1. **Host-shell-agnostic commands.** All complexity lives inside the container:
   `docker exec kratos-tools bash -lc '<commands>'`. Host-level lines are one-liners
   that must be safe in **both** PowerShell and bash (Cline on Windows executes via
   PowerShell). Outer quotes are always single quotes; payloads that themselves
   contain single quotes go in via `base64 -d`.
2. **Pacing for availability-adjacent techniques.** Race conditions, request
   smuggling, and high-concurrency fuzzing carry explicit pacing notes and run
   under the aggression guard's auto-backoff.
3. **Explicit execution host.** Windows-target techniques (Rubeus, SharpHound,
   PowerView) execute *on targets* via wmiexec/WinRM, not from the Linux container.
   Each playbook states where its commands run.
4. **Lint conformance.** Every playbook must pass `python scripts/lint-playbooks.py`.

## Format

Copy `templates/playbook-template.md`, then fill in:

- Frontmatter: `name` (must equal the directory name, kebab-case), `description`
  (must end with `Triggers: '…'` keyword list), `attack` (ATT&CK IDs), `wstg`
  (WSTG IDs), `risk` (`low|medium|high`, required for exploitation playbooks),
  `intensity` (subset of `stealth|balanced|aggressive`).
- Body sections: Preconditions → Phases → Expected output → Evidence → PoC →
  Continuation → Next phase → References.
- **Budget: under 5k tokens** (~20k characters) in SKILL.md. Deeper detail goes
  in a `docs/` subdirectory inside the playbook folder.

### Tag vocabularies

- `attack`: MITRE ATT&CK Enterprise IDs, `T####` or `T####.###` (e.g. `T1190`, `T1059.004`)
- `wstg`: OWASP WSTG IDs, `WSTG-XXXX-##` (e.g. `WSTG-INPV-03`). Use where a
  confident mapping exists; ATT&CK maps poorly to web vuln classes, WSTG maps
  poorly to red-team techniques — carry at least one valid tag of either kind
  (not required for `_meta/` and `report/`).

## Workflow

```
1. cp -r templates/playbook-template.md playbooks/<domain>/<name>/SKILL.md
2. write the playbook (original content only)
3. python scripts/lint-playbooks.py        # must exit 0
4. PR (private repo, dev branch)
```

PR checklist:

- [ ] Lint passes
- [ ] Under 5k tokens
- [ ] Every target-touching command runs via `docker exec kratos-tools bash -lc '…'` or `kx`
- [ ] PoC is benign-by-default and reproducible; continuation conditions stated (in-scope + blast radius)
- [ ] References are links, not copied content
- [ ] ATT&CK/WSTG tags present and correctly formatted
