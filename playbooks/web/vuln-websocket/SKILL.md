---
name: vuln-websocket
description: "Test the WebSocket transport: upgrade handshake and token placement, origin validation for cross-site hijacking, per-message authentication, and subscription channel authorization. Handshake and read-only frame proof; no frame flooding. Triggers: 'websocket', 'ws', 'wss', 'socket.io', 'cswsh', 'cross-site websocket hijacking', 'ws handshake', 'origin check', 'subscription channel', 'ws upgrade', 'vuln-websocket'."
attack: [T1190]
cwe: [CWE-346, CWE-284]
wstg: [WSTG-CLNT-10]
last_reviewed: 2026-12-15
risk: medium
intensity: [stealth, balanced, aggressive]
---

# WebSocket Testing

WebSocket authorization is decided at the handshake and then, too often, never again. This playbook
tests the upgrade, the origin policy, and whether individual messages and subscriptions are
authorized after the socket is open.

The GraphQL schema and resolver surface is `vuln-graphql`; this playbook owns the transport, even
when the transport carries GraphQL (`graphql-ws`) or socket.io frames.

## Preconditions

- Engagement initialized; endpoint in `scope.txt`
- `kratos-tools` running through the healthy gateway — every command via `kx`
- Endpoint known from `recon-web` or the client application (`/ws`, `/socket.io`, `/graphql-ws`)
- A session token for the application, and a second role where the engagement supplies one
- `engagement-conventions` read — marker is `pwned-<engagement_id>`

## Phases

### Phase 1 — Handshake and token placement

The upgrade request tells you how authentication works before a single frame is sent.

```bash
docker exec kratos-tools bash -lc 'curl -s -i -N --max-time 5 "https://TARGET/ws" -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Cookie: SESSION=COOKIE" | tee /workspace/logs/vuln-websocket/handshake.txt'
```

Record:

- `101 Switching Protocols` with a `Sec-WebSocket-Accept` value → socket accepted
- `401/403` → authentication is enforced at upgrade, which is the correct design
- token in the query string (`?token=`) → it lands in logs and referrers; report it

```bash
# same request without credentials: does the upgrade still succeed?
docker exec kratos-tools bash -lc 'curl -s -o /dev/null -w "%{http_code}\n" -N --max-time 5 "https://TARGET/ws" -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" | tee /workspace/logs/vuln-websocket/handshake-anon.txt'
```

An unauthenticated `101` means the socket is open and authorization happens per message, if at all.

### Phase 2 — Origin validation

Browsers send `Origin` on the upgrade; servers are supposed to check it. If they do not, any page a
logged-in user visits can open a socket to this host with their cookies attached.

```bash
docker exec kratos-tools bash -lc 'for o in "https://pwned-ENGID.example" "null" "https://TARGET.evil.example"; do code=$(curl -s -o /dev/null -w "%{http_code}" -N --max-time 5 "https://TARGET/ws" -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Cookie: SESSION=COOKIE" -H "Origin: $o"); echo "$o -> $code"; done | tee /workspace/logs/vuln-websocket/origins.txt'
```

A foreign origin accepted **with** credentials is cross-site WebSocket hijacking (CSWSH). That is the
headline finding for this playbook.

### Phase 3 — Per-message authentication

With the socket open, check whether messages are authorized. Use a Python client because raw frames
cannot be produced with curl.

Write this to the engagement directory (create `/workspace/scripts/` if it does not exist) and run it. It opens one socket, sends one frame, and closes:

```python
import json
import ssl
from websocket import create_connection

URL = "wss://TARGET/ws"
HEADERS = {"Cookie": "SESSION=COOKIE", "Origin": "https://pwned-ENGID.example"}

ws = create_connection(URL, header=HEADERS, sslopt={"cert_reqs": ssl.CERT_REQUIRED}, timeout=8)
ws.send(json.dumps({"action": "ping", "marker": "pwned-ENGID"}))
print("recv:", ws.recv()[:400])
ws.close()
```

```bash
docker exec kratos-tools bash -lc 'python3 /workspace/scripts/ws-probe.py | tee /workspace/logs/vuln-websocket/message-auth.txt'
```

If the server acts on a frame that carries no valid session claim, message-level authorization is
absent. One frame is enough to prove it — do not send more.

### Phase 4 — Subscription channels

Subscriptions are the read path of a socket. Test whether a channel is scoped to the authenticated
user or to whatever identifier the client sends.

- Subscribe to your own channel, confirm frames arrive
- Subscribe to a channel identifier belonging to a second controlled account
- Compare: identical framing means channel authorization is missing

Use the second account only. A subscription to a real user's channel is out of scope and belongs in
the report as an observation, not a probe.

### Phase 5 — socket.io specifics

socket.io has its own handshake (`/socket.io/?EIO=4&transport=polling`) before the WebSocket upgrade.
Check the engine.io session id and namespace authorization there too.

```bash
docker exec kratos-tools bash -lc 'curl -s "https://TARGET/socket.io/?EIO=4&transport=polling" | head -c 300 | tee /workspace/logs/vuln-websocket/socketio-handshake.txt'
```

A polling handshake that issues a session id without credentials is the same finding as an
unauthenticated upgrade, one layer down.

### Phase 6 — Classify

- Unauthenticated upgrade accepted → transport-level auth gap
- Foreign origin accepted with credentials → CSWSH
- Frame acted on without a valid session → message-level auth gap
- Channel readable across accounts → subscription authorization gap

## Expected output

- Handshake result with and without credentials, and token placement
- Origin matrix: which origins were accepted, and whether credentials were attached
- Whether a frame was acted on without valid session state
- Whether a subscription crossed account boundaries
- The socket.io handshake result where applicable

## Evidence

`evidence/vuln-websocket-<surface>/`:

- `handshake.txt`, `handshake-anon.txt`, `origins.txt`, `message-auth.txt`, `socketio-handshake.txt`
- `README.md` — the origin verdict, the credential state, and the exact frame sent
- The probe script itself, so the frame is reproducible

Append findings with class `vuln-websocket`. State whether credentials were attached — a foreign
origin accepted *without* cookies is not CSWSH.

## PoC

**Handshake and one frame.**

- `101` with a foreign `Origin` **and** a valid session cookie → CSWSH
- One frame acted on with no valid session → message-auth gap
- Cross-account subscription delivering a frame → channel-auth gap

No frame flooding, no sustained connections, no real users' channels.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| CSWSH with a state-changing action | `vuln-cors-csrf` / `vuln-business-logic` | in scope; own account as victim |
| Frame handler reaching privileged data | `vuln-graphql` / `vuln-idor` | in scope |
| Token in the query string | `report-generation` as finding | in scope; quote the URL shape, redact the token |
| Message-frame flooding | **excluded by design** | availability impact |

## Next phase

- → `vuln-graphql` when the transport carries a GraphQL schema
- → `vuln-cors-csrf` when the origin gap enables a cross-site action
- → `report-generation`

## Definition of done

- [ ] Upgrade handshake/token placement/origin validation/per-message auth and channel authorization evidenced.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Handshake/read-only frame proof; no frame flooding; client origin checks may differ from server enforcement; environment parameters vary.

## References

- OWASP WSTG — Test WebSockets: https://owasp.org/www-project-web-security-testing-guide/
- OWASP WebSocket Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html
- PortSwigger — WebSocket vulnerabilities: https://portswigger.net/web-security/websockets
- websocket-client (Python): https://pypi.org/project/websocket-client/
