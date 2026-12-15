---
name: recon-api-surface
description: "Credential-free API surface discovery for single-page apps: bootstrap the client shell with mocked auth/permission/menu responses (client-side only), record outbound API calls without sending them, harvest static bundles, enumerate runtime routes and restore the permission tree. Produces api_merged.txt and route_map.json without using any real credential or OTP. Triggers: 'api surface', 'spa recon', 'spa routes', 'route map', 'api enumeration', 'client-side routes', 'permission tree', 'recon-api-surface'."
attack: [T1595, T1592]
risk: low
intensity: [stealth, balanced, aggressive]
---

# API Surface from the SPA Shell (Credential-Free)

Single-page apps ship menu, route tables and permission names to the browser, calling the API only
after a bootstrap exchange (`/me`, `/permissions`, `/menus`, `/config`). This playbook maps that
surface from the client alone. **Credential-free and 2FA-free by construction:** the mocked identity
is a synthetic `mock-pwned-<engagement_id>` object that exists only inside the browser and is never
sent to the server. That is client-side mocking, **not** a backend auth bypass — proving an
authorization gap still needs `vuln-bfla` / `vuln-idor` with the engagement's test accounts.

Not covered: secret hunting (`recon-secrets-osint`), authenticated authz testing (`vuln-bfla`,
`vuln-idor`), GraphQL schema mapping (`vuln-graphql`).

## Preconditions

- Engagement initialized (`engagement-start`); SPA host in `scope.txt`
- `recon-web` ran — `js-inventory.txt` exists (or supply `bundle-urls.txt`, one URL per line)
- `kratos-tools` healthy; Playwright with Chromium is in the image
- **Credential rule:** no real username/password/cookie/OTP/MFA code is used, typed, read or
  injected. If the shell cannot render without a server session, stop at the static harvest.
- `engagement-conventions` read — target traffic via `kx` or `docker exec kratos-tools`

## Phases

### Phase 1 — Preconditions and output directory

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/recon-api-surface /workspace/scripts && test -f /workspace/logs/recon-web/js-inventory.txt && echo js-inventory-ready || echo js-inventory-missing'
```

`js-inventory-missing` is not fatal: run `recon-web` Phase 5 or supply `bundle-urls.txt` manually.

### Phase 2 — Static bundle harvest

Fetch each bundle once (no cookies, no auth header) and extract endpoint shapes, route table
entries and framework data blobs. Deduplicate by content hash so vendor bundles are not scanned
twice.

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/recon-api-surface/js && i=0; while read -r u; do i=$((i+1)); curl -s --max-time 20 "$u" -o "/workspace/logs/recon-api-surface/js/bundle-$i.js"; done < /workspace/logs/recon-web/js-inventory.txt'
docker exec kratos-tools bash -lc 'cd /workspace/logs/recon-api-surface/js && md5sum *.js 2>/dev/null | sort -u -w32 | awk "{print \$2}" | xargs -r cat > /workspace/logs/recon-api-surface/js-corpus.txt; wc -c /workspace/logs/recon-api-surface/js-corpus.txt'
docker exec kratos-tools bash -lc 'grep -Eo "(/api/[A-Za-z0-9_./-]+|/v[0-9]+/[A-Za-z0-9_./-]+|/graphql[A-Za-z0-9_./-]*)" /workspace/logs/recon-api-surface/js-corpus.txt | sed "s/[?].*$//" | sort -u > /workspace/logs/recon-api-surface/static-paths.txt'
docker exec kratos-tools bash -lc 'grep -Eo "path[[:space:]]*:[[:space:]]*[\"'\''][^\"'\'']+[\"'\'']|\"route\"[[:space:]]*:[[:space:]]*[\"'\''][^\"'\'']+[\"'\'']|to[[:space:]]*:[[:space:]]*[\"'\''][^\"'\'']+[\"'\'']" /workspace/logs/recon-api-surface/js-corpus.txt | sed -E "s/.*[\"'\'']([^\"'\'']+)[\"'\'']/\1/" | sort -u > /workspace/logs/recon-api-surface/bundle-routes.txt'
docker exec kratos-tools bash -lc 'grep -Eo "(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"[[:space:]]*[,:]?[[:space:]]*[\"'\''](/[A-Za-z0-9_./{}-]+)[\"'\'']" /workspace/logs/recon-api-surface/js-corpus.txt | sed -E "s/[\"'\'',]//g; s/[[:space:]]+/ /g" | sort -u > /workspace/logs/recon-api-surface/bundle-endpoints.txt'
```

Check for source maps (`*.js.map` at the end of each bundle): if one answers 200, save it under
`logs/recon-api-surface/maps/` and re-run extraction against it. Hand the corpus to
`recon-secrets-osint` for secrets.

Normalise `bundle-routes.txt` to leading-slash client routes (`/admin/users`, `/settings`), drop
static asset paths (`*.js`, `*.css`, `*.png`), and keep the rest as route candidates.

### Phase 3 — Headless shell with mocked bootstraps

The shell asks the server who the user is and what menus they may see before it mounts routes.
Answer those bootstrap calls **inside the browser** with synthetic JSON so the client renders its
navigation and lazy chunks, while **recording every outbound call and fulfilling it locally**.
Nothing from the mock identity reaches the backend.

Write to `/workspace/scripts/api-surface-shell.py` (target as first argument): it seeds common
storage keys, mocks auth/permission/menu/config calls, aborts off-scope requests, walks routes and
writes `route_map.json` + `runtime-calls.jsonl`.

```python
import json, os, sys
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright

TARGET = (sys.argv[1] if len(sys.argv) > 1 else "https://TARGET").rstrip("/")
ENG = os.environ.get("ENGAGEMENT_ID", "ENGID")
OUT = "/workspace/logs/recon-api-surface"
TARGET_HOST = urlparse(TARGET).netloc
MOCK_ID = f"mock-pwned-{ENG}"
MOCK_AUTH = {"token": MOCK_ID, "authenticated": True, "permissions": ["*"],
             "user": {"id": 0, "name": MOCK_ID, "roles": ["admin"], "permissions": ["*"]}}
MOCK_MENU = {"items": [{"path": "/", "label": "Home", "children": []},
                       {"path": "/admin", "label": "Admin", "children": [
                           {"path": "/admin/users", "label": "Users"}]}]}
AUTH_HINTS = ("login", "auth", "session", "token", "me", "profile", "user", "whoami")
MENU_HINTS = ("menu", "nav", "permission", "role", "config", "bootstrap", "init")
routes = ["/", "/login", "/admin", "/settings"]
rf = f"{OUT}/bundle-routes.txt"
if os.path.isfile(rf):
    extra = [ln.strip() for ln in open(rf, encoding="utf-8", errors="ignore")
             if ln.strip().startswith("/")]
    routes = list(dict.fromkeys(routes + extra))[:40]
seen, per_route = [], []

def record(req, note=""):
    rec = {"method": req.method, "url": req.url, "path": urlparse(req.url).path, "note": note}
    if req.post_data:
        try:
            rec["post_keys"] = sorted(json.loads(req.post_data).keys())
        except Exception:
            rec["post_keys"] = []
    seen.append(rec)

with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(ignore_https_errors=True)
    ctx.add_init_script(
        "try{localStorage.setItem('token','" + MOCK_ID + "');"
        "localStorage.setItem('access_token','" + MOCK_ID + "');"
        "localStorage.setItem('user',JSON.stringify({name:'" + MOCK_ID + "',roles:['admin']}));"
        "}catch(e){}")

    def handle(route):
        req, u = route.request, urlparse(route.request.url)
        if u.netloc != TARGET_HOST:
            record(req, "out-of-scope-aborted"); route.abort(); return
        if req.resource_type in ("document", "script", "stylesheet", "image", "font", "media"):
            route.continue_(); return
        record(req, "mocked-local")
        path = (u.path or "/").lower()
        body = MOCK_AUTH if any(k in path for k in AUTH_HINTS) else (
            MOCK_MENU if any(k in path for k in MENU_HINTS) else
            {"data": [], "items": [], "total": 0})
        route.fulfill(status=200, content_type="application/json", body=json.dumps(body))

    ctx.route("**/*", handle)
    page = ctx.new_page()
    for r in routes:
        before = len(seen)
        try:
            page.goto(TARGET + r, wait_until="networkidle", timeout=20000)
            page.wait_for_timeout(500)
        except Exception as exc:
            per_route.append({"route": r, "error": str(exc)[:160], "api_calls": []}); continue
        chunks = page.evaluate("() => performance.getEntriesByType('resource')"
                               ".map(e => e.name).filter(n => /\\.js(\\?|$)/.test(n))")
        links = page.evaluate("() => Array.from(document.querySelectorAll('a[href]'))"
                              ".map(a => a.getAttribute('href')).filter(h => h && h.startsWith('/'))")
        calls = [dict(c, source_route=r) for c in seen[before:]]
        per_route.append({"route": r, "final_url": page.url,
                          "links": sorted(set(links))[:80],
                          "chunks": sorted(set(chunks)), "api_calls": calls})
    storage = page.evaluate("() => Object.keys(localStorage)") if per_route else []
    browser.close()

with open(f"{OUT}/route_map.json", "w", encoding="utf-8") as fh:
    json.dump({"target": TARGET, "mock_identity": MOCK_ID + " (client-side only)",
               "last_route": routes[-1], "storage_keys": storage,
               "routes": per_route,
               "api_calls": [{"method": c["method"], "path": c["path"], "url": c["url"]}
                             for c in seen]}, fh, indent=2)
with open(f"{OUT}/runtime-calls.jsonl", "w", encoding="utf-8") as fh:
    for c in seen:
        fh.write(json.dumps(c) + "\n")
print(json.dumps({"routes": len(per_route), "api_calls": len(seen), "mock_identity": MOCK_ID}))
```

```bash
docker exec kratos-tools bash -lc 'python3 /workspace/scripts/api-surface-shell.py https://TARGET | tee /workspace/logs/recon-api-surface/shell-summary.txt'
```

Rules for the mocked bootstrap:

- The handler **never forwards** a mocked API call: it records the request and fulfils locally.
  The synthetic token never reaches the server, so the target makes no authorization decision.
- Out-of-scope hosts are aborted. Same-host documents/scripts continue so the shell loads, with
  no real cookies or session attached.
- Different bootstrap path or storage key? Read it from the bundle (`localStorage`,
  `sessionStorage`, `Authorization`, `/me`, `/permissions`) and adjust `AUTH_HINTS`/init script —
  synthetic value only.
- Login redirect on documents? Stop at the static harvest and public routes; never log in or
  attempt OTP.

### Phase 4 — Runtime route enumeration

Lazy chunks carry additional route definitions and menu trees. Extract them from the rendered
shell and downloaded chunks.

```bash
docker exec kratos-tools bash -lc 'jq -r ".routes[].links[]?" /workspace/logs/recon-api-surface/route_map.json | sort -u > /workspace/logs/recon-api-surface/runtime-routes.txt'
docker exec kratos-tools bash -lc 'jq -r ".routes[].chunks[]?" /workspace/logs/recon-api-surface/route_map.json | sort -u > /workspace/logs/recon-api-surface/runtime-chunks.txt'
docker exec kratos-tools bash -lc 'grep -Eo "(/admin[A-Za-z0-9_./-]*|/settings[A-Za-z0-9_./-]*|/internal[A-Za-z0-9_./-]*)" /workspace/logs/recon-api-surface/runtime-chunks.txt /workspace/logs/recon-api-surface/js-corpus.txt 2>/dev/null | sed "s/^[^:]*://" | sort -u > /workspace/logs/recon-api-surface/chunk-routes.txt'
docker exec kratos-tools bash -lc 'cat /workspace/logs/recon-api-surface/bundle-routes.txt /workspace/logs/recon-api-surface/runtime-routes.txt /workspace/logs/recon-api-surface/chunk-routes.txt 2>/dev/null | grep "^/" | sort -u > /workspace/logs/recon-api-surface/routes-all.txt'
```

Re-run the shell walk with the expanded list when `routes-all.txt` has new entries. Record which
routes rendered, which chunks loaded, and which API calls each route emitted.

### Phase 5 — Permission-tree restoration

The menu and bundle route metadata leak the permission vocabulary (`users.read`, `can('...')`,
route `meta.permission`, `requiredPermissions`). Restore a roles → permissions → routes/API hint
tree; treat it as client hints, not proof of server authorization.

```bash
docker exec kratos-tools bash -lc 'grep -Eo "(permission[s]?|role[s]?|scope[s]?)[\"'\'']?[[:space:]]*[:=][[:space:]]*[\"'\''][^\"'\'']{1,60}[\"'\'']|can\([\"'\''][^\"'\'']+[\"'\'']\)|hasPermission\([\"'\''][^\"'\'']+[\"'\'']\)" /workspace/logs/recon-api-surface/js-corpus.txt | sort -u > /workspace/logs/recon-api-surface/permission-keys.txt'
docker exec kratos-tools bash -lc 'grep -Eo "(meta|permissions|roles|requiredPermissions)[\"'\'']?[[:space:]]*:[[:space:]]*\{[^}]{0,200}\}" /workspace/logs/recon-api-surface/js-corpus.txt | sort -u | head -100 > /workspace/logs/recon-api-surface/route-meta.txt'
```

Build `permission_tree.json` with this shape:

```json
{
  "roles": {"admin": ["users.read", "users.write"], "user": ["users.read"]},
  "permissions": {
    "users.read": {"routes": ["/admin/users"], "api": ["GET /api/v1/users"], "confidence": "medium", "source": ["route-meta", "menu"]}
  },
  "unmapped_routes": ["/settings"],
  "notes": "Client routing vocabulary only; server authorization still requires vuln-bfla/vuln-idor."
}
```

Confidence per permission: `high` when route meta names the key next to a route and the menu
exposes it; `medium` when inferred from `can()`/`hasPermission()` near the route; `low` when only
the key string matched.

### Phase 6 — Merge and probe (credential-free)

Merge static bundle endpoints and runtime calls into the contract file consumed by the API family:

```bash
docker exec kratos-tools bash -lc 'jq -r ".api_calls[] | \"\(.method) \(.path)\"" /workspace/logs/recon-api-surface/route_map.json | sort -u > /workspace/logs/recon-api-surface/runtime-endpoints.txt'
docker exec kratos-tools bash -lc 'cat /workspace/logs/recon-api-surface/bundle-endpoints.txt /workspace/logs/recon-api-surface/runtime-endpoints.txt 2>/dev/null | sed "/^$/d" | sort -u > /workspace/logs/recon-api-surface/api_merged.txt'
docker exec kratos-tools bash -lc 'wc -l /workspace/logs/recon-api-surface/api_merged.txt && head -40 /workspace/logs/recon-api-surface/api_merged.txt'
```

Optionally send **credential-free** `GET`/`HEAD`/`OPTIONS` to in-scope endpoints for status and
`Allow` headers. Never attach the mock token, cookies or an auth header; stop on 429/5xx.

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/recon-api-surface/probes && while read -r m p; do case "$m" in GET|HEAD|OPTIONS) ;; *) continue ;; esac; code=$(curl -s -o /dev/null -w "%{http_code}" -X "$m" --max-time 10 "https://TARGET$p"); echo "$code $m $p"; done < /workspace/logs/recon-api-surface/api_merged.txt | sort | tee /workspace/logs/recon-api-surface/aggregate-status.txt'
```

An anonymous `2xx` here is **not** an authorization finding by itself — record it and route to
`vuln-bfla` / `vuln-idor`; the artifact there is an authenticated vs unauthenticated or
cross-account comparison.

### Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| routes walked | 3 (start + login + first menu path) | all in `bundle-routes.txt` (cap 25) | all + click menu items + lazy chunks |
| bundle fetch | first 15 assets | all assets | all + source maps |
| anonymous probe | skip | `GET` only, one pass | `GET`/`HEAD`/`OPTIONS`, one pass |
| pacing | 1 rps | 5 rps | 20 rps, stop on 429 |

## Expected output

- `api_merged.txt` — deduplicated `METHOD /path` inventory (static bundle + runtime), the input
  for `vuln-api-spec`, `vuln-api-inventory` and parameter reverse engineering
- `route_map.json` — per-route shell map: links, chunks, API calls, mock identity marker,
  storage keys (`runtime-calls.jsonl` has the raw call stream)
- `permission_tree.json` — roles → permissions → routes/API hints with confidence
- `routes-all.txt`, `permission-keys.txt` — constants and uncertainties recorded
- Common failure modes: shell redirects to server login (stop at static harvest, never log in);
  CORS blocks API calls before the route handler (register on the context, not the page); mocked
  bootstrap shape mismatches (iterate from bundle strings, synthetic values only); every route
  empty (auth-gated server-side — document it, route to `vuln-api-spec`)
- Never uses a real credential, cookie or OTP. If an operator offers one, decline it for this
  phase: the deliverable is a credential-free surface map.

## Evidence

Save under `.pentest/engagement/<target>/logs/recon-api-surface/` and capture shell screenshots
under `evidence/recon-api-surface-shell/shell.png` plus a `README.md` with the exact command lines,
mock identity marker, routes rendered and interpretation. Confirmed authorization gaps found later
get their own evidence under `vuln-bfla` / `vuln-idor`, not here.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| API endpoint inventory ready for testing | `vuln-api-spec` / `vuln-api-inventory` | in scope; inventory from `api_merged.txt` |
| Undocumented/conditional fields need classification | `recon-web` parameter reverse engineering (Phase 6) | in scope; safe marker values only |
| Authorization gap suspected from anonymous/probe matrix | `vuln-bfla` / `vuln-idor` | in scope; controlled accounts supplied by client |
| Token/secret found in bundle | `recon-secrets-osint` | report exposure; never use it |
| Client-side sinks or postMessage handlers surfaced | `vuln-client-side` | in scope; marker PoC only |

## Next phase

- → `vuln-api-spec` using `api_merged.txt` as the starting inventory (or `vuln-api-inventory` when
  version/host sprawl appears)
- → `recon-web` Phase 6 for parameter reverse engineering on the discovered endpoints
- → `report-generation` when the surface map is complete

## References

- Playwright - Python API: https://playwright.dev/python/docs/api/class-playwright
- Playwright - network routing (`page.route` / `context.route`): https://playwright.dev/python/docs/network
- OWASP WSTG - Identify application entry points: https://owasp.org/www-project-web-security-testing-guide/
- OWASP API Security Top 10: https://owasp.org/API-Security/editions/2023/en/0x00-header/
- MITRE ATT&CK T1595 (Active Scanning): https://attack.mitre.org/techniques/T1595/
