---
name: cloud-cicd
description: "Audit CI/CD pipelines and repositories: org/repo discovery, secret metadata, risky workflow patterns (pull_request_target, script injection, unpinned actions), self-hosted runner exposure, and artifact/registry surfaces. Static analysis only. Triggers: 'cicd', 'ci/cd', 'github actions', 'gitlab ci', 'workflow', 'runner', 'secrets', 'supply chain', 'pull_request_target', 'cloud-cicd'."
attack: [T1195]
cwe: [CWE-829, CWE-522]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# CI/CD & Supply Chain Assessment

Static review of pipelines that can build, sign, or deploy. Findings are risky
patterns with concrete impact; modifying workflows or triggering runs is
permitted in scope with a rollback note.

## Preconditions

- Engagement initialized; org/repos in `scope.txt`
- `engagement-conventions` read
- Operator token (for private repos) or confirmation that public repos are in scope
- `kratos-tools` sandbox up

## Phases

### Phase 1 — Surface discovery

```bash
# host level: one PowerShell-safe line (GitHub example; TOKEN from the vault)
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://api.github.com/orgs/ORG/repos?per_page=50" | jq -r ".[] | .full_name" | tee /workspace/logs/cloud-cicd/repos.txt'
```

Note which repos deploy to production, hold infrastructure credentials, or
publish packages.

### Phase 2 — Secret metadata (names only)

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://api.github.com/repos/ORG/REPO/actions/secrets" | jq -r ".secrets[].name" | tee /workspace/logs/cloud-cicd/secret-names.txt'
```

Names reveal what the pipeline trusts (cloud keys, registry tokens, signing
keys). Values are never readable through this API; do not attempt.

### Phase 3 — Workflow pattern review (static)

Fetch workflow files (public or with token) and flag:

| Pattern | Risk |
|---|---|
| `pull_request_target` + checkout of PR head | code execution with repo secrets |
| `${{ github.event.* }}` interpolated into `run:` | script injection from issue/PR titles |
| Unpinned third-party actions (`@main`, `@v1`) | supply-chain takeover |
| `workflow_run` chaining | privilege escalation between workflows |
| Self-hosted runners on public repos | untrusted code on trusted hosts |
| Secrets in `env:` at workflow level | over-exposure to every step |

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://api.github.com/repos/ORG/REPO/contents/.github/workflows" | jq -r ".[].name" > /workspace/logs/cloud-cicd/workflows.txt'
```

### Phase 4 — Runner and artifact exposure

- Self-hosted runner labels visible in workflow files
- Public artifact/package registries scoped to the org
- Container registry pull permissions

### Phase 5 — Report the chain

For each risky workflow: trigger condition → what an attacker controls → what
secrets/runners they reach. That narrative is the finding.

## Expected output

- Repo and workflow inventory
- Secret-name list (names only)
- Risky-pattern table with impact narrative
- Runner/registry exposure notes

## Evidence

`evidence/cloud-cicd-<org>/`: repo list, workflow excerpts, pattern table, and
README. No secret values, no workflow modifications.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Triggering a workflow run | permitted in scope | blast radius recorded |
| Modifying workflows / adding runners | permitted in scope | rollback recorded |
| Using a leaked token found elsewhere | `report-generation` as finding | in scope + blast radius noted |

## Next phase

- → `report-generation`
- → `cloud-aws` / `cloud-kubernetes` when the pipeline deploys there

## Definition of done

- [ ] Org/repo/workflow/runner/secret metadata inventory saved with risky-pattern evidence; static analysis only.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Static analysis does not prove exploitability; secret values are never printed; third-party GitHub/GitLab infrastructure is out of scope.

## References

- GitHub Actions security hardening: https://docs.github.com/actions/security-guides
- GitLab CI security: https://docs.gitlab.com/ee/ci/
- red-book Cloud & CI/CD (further reading, not copied): https://red.infiltr8.io/redbook/cloud-cicd-pentesting/
