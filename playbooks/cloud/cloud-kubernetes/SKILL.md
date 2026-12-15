---
name: cloud-kubernetes
description: "Assess Kubernetes clusters: API discovery, anonymous-auth checks, kubelet and etcd exposure, dashboard reachability, and read-only enumeration with an approved token. Pod creation and exec are in scope. Triggers: 'kubernetes', 'k8s', 'kubelet', 'etcd', 'kube-apiserver', 'dashboard', 'service account token', 'rbac', 'cloud-kubernetes'."
attack: [T1610]
cwe: [CWE-284, CWE-306]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Kubernetes Assessment

Maps the cluster control plane and its exposure. Everything is read-only:
discovery endpoints, anonymous auth checks, and listing with an approved token.
Workload creation/execution is in scope.

## Preconditions

- Engagement initialized; cluster endpoints in `scope.txt`
- `engagement-conventions` read
- Operator-provided token (or confirmation that anonymous probing is in scope)
- `kratos-tools` sandbox up

## Phases

### Phase 1 — API discovery (no auth)

```bash
# host level: one PowerShell-safe line
docker exec kratos-tools bash -lc 'curl -sk https://API:6443/version | tee /workspace/logs/cloud-kubernetes/version.json; curl -sk https://API:6443/api | head -c 800 > /workspace/logs/cloud-kubernetes/api.json'
```

Record version and whether `/api`, `/apis` are reachable without auth.

### Phase 2 — Anonymous authorization check

```bash
docker exec kratos-tools bash -lc 'curl -sk -o /dev/null -w "namespaces=%{http_code}\n" https://API:6443/api/v1/namespaces; curl -sk -o /dev/null -w "pods=%{http_code}\n" https://API:6443/api/v1/pods'
```

401/403 = anonymous denied (expected). 200 = anonymous access (critical finding).

### Phase 3 — Kubelet and etcd exposure

```bash
docker exec kratos-tools bash -lc 'for p in 10250 10255 2379 2380 8080; do echo -n "$p "; curl -sk -o /dev/null -w "%{http_code}\n" --max-time 5 "https://NODE:$p/"; done | tee /workspace/logs/cloud-kubernetes/component-probe.txt'
```

10250 read-only endpoints (`/pods`, `/healthz`) are the safe checks; 2379
without auth is a critical exposure. Key writes are permitted in scope with a
snapshot taken first.

### Phase 4 — Token-based enumeration (approved)

```bash
docker exec kratos-tools bash -lc 'curl -sk -H "Authorization: Bearer TOKEN" https://API:6443/api/v1/namespaces | jq ".items[].metadata.name" | head -20 > /workspace/logs/cloud-kubernetes/namespaces.txt'
```

List namespaces, pods, serviceaccounts (names only). Secret listing is in scope.

### Phase 5 — Dashboard and ingress exposure

- Check `/dashboard` on ingress hosts discovered by `recon-web`
- Note unauthenticated dashboards and default service accounts

## Expected output

- Version + anonymous-auth verdict
- Component exposure table (kubelet/etcd/dashboard)
- Namespace/RBAC sample with the approved token

## Evidence

`evidence/cloud-kubernetes-<cluster>/`: probe outputs, auth verdicts, and README.

## PoC

**Exposure + listing only:**

- `/version`, anonymous statuses, component probe codes, namespace listing
- No pod creation, no exec, no secret reads

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Reading secrets / service-account tokens | this playbook (secret read) | in scope + blast radius noted |
| Creating pods / exec into workloads | this playbook (kubectl exec) | blast radius and rollback (delete pod) recorded |
| etcd key writes | permitted in scope | snapshot and rollback recorded (highest risk) |

## Next phase

- → `cloud-cicd` when deployment pipelines are in scope
- → `report-generation`

## Definition of done

- [ ] API/kubelet/etcd/dashboard/RBAC exposure recorded read-only; anonymous-auth checks evidenced; no pod exec unless the condition holds.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Requires an approved API endpoint/token; pod creation/exec needs continuation; managed control planes and shared clusters excluded.

## References

- Kubernetes API reference: https://kubernetes.io/docs/reference/kubernetes-api/
- kubelet authentication: https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/
- red-book Cloud & CI/CD (further reading, not copied): https://red.infiltr8.io/redbook/cloud-cicd-pentesting/kubernetes/
