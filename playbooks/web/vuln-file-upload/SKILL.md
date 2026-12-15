---
name: vuln-file-upload
description: "Inventory upload surfaces and prove unrestricted file upload: probe extension, content-type, and magic-byte validation with benign marker files, check filename traversal handling, then upload a marker .txt and prove URL retrieval. Executable uploads are in scope. Triggers: 'file upload', 'unrestricted file upload', 'upload bypass', 'avatar upload', 'webshell upload', 'file upload rce', 'extension validation', 'content-type validation', 'magic bytes', 'mime validation', 'filename traversal', 'upload path traversal'."
attack: [T1190]
cwe: [CWE-434, CWE-22]
wstg: [WSTG-CONF-04, WSTG-INPV-11]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Unrestricted File Upload

Covers the file-upload attack surface: finding every path a file can enter,
proving which server-side validation actually exists (extension, declared
content-type, magic bytes), and checking how uploaded filenames are handled.
The default PoC is a `.txt` whose **content** is the marker, proven retrievable
at a URL — end-to-end proof with zero execution risk. Uploading executable
content or performing traversal writes is in scope.

Not covered here: post-upload code execution (`vuln-rce`), SSTI (`vuln-ssti`),
deserialization via uploaded objects (`vuln-deserialization`, M5).

## Preconditions

- Engagement initialized (`engagement-start`); target in `scope.txt`
- `engagement-conventions` read — marker is `pwned-<engagement_id>` from `metadata.json`
- Requires the `kratos-tools` container (M2+ - start it with `.\kratos.ps1 up`)
- Authenticated access noted where relevant: uploads usually require an account — record which account and session are in use (`COOKIE` below)
- Upload surface roughly mapped by `recon-web` (forms, API docs, JS-referenced endpoints)

## Phases

### Phase 1 — Upload surface inventory

Every place a file can enter: profile/avatar forms, message and ticket
attachments, import/export features (CSV, XML, backup restore), media
libraries, plugin/theme uploaders. Start from recon output; confirm with a
path fuzz where a 405 on GET marks a POST-only endpoint:

```bash
# host: one PowerShell-safe line; outer quotes always single
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/vuln-file-upload && printf "%s\n" upload file-upload uploads media/upload api/upload api/v1/upload attachments avatar > /tmp/upload-paths.txt'
docker exec kratos-tools bash -lc 'ffuf -u https://TARGET/FUZZ -w /tmp/upload-paths.txt -mc 200,201,405 -t 10 -o /workspace/logs/vuln-file-upload/ffuf-surface.json -of json'
```

Raise ffuf threads per the engagement's intensity profile (10/50/200). For
each surface found, record in `logs/vuln-file-upload/surface.md`: endpoint,
method, multipart field name, accepted types observed in normal use, whether a
retrieval URL comes back, and where uploads are served from.

### Phase 2 — Client-side controls are not controls

The `accept` attribute, JavaScript MIME checks, and client filename filters
are UX, not security. Never report "bypassed the client check" as a finding —
the only question is what the **server** enforces. Capture the app's own
upload request as the baseline, then test server behavior by replaying
multipart requests directly with curl, skipping the page entirely:

```bash
docker exec kratos-tools bash -lc 'printf "pwned-ENGID" > /tmp/probe.txt'
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/upload" -b "COOKIE" -F "file=@/tmp/probe.txt" | tee /workspace/logs/vuln-file-upload/baseline.txt'
```

Every file uploaded in every later phase contains only the marker text —
benign content, always, under every filename.

### Phase 3 — Server-side probing (benign files only)

Same marker content, varied packaging — each probe isolates one control:

| Check | Probe | Gap signal |
|---|---|---|
| Extension handling | same content named `probe.php` / `probe.phtml` / `probe.jsp` / `probe.aspx` / `probe.html` / `probe.svg` (`.txt` is the control) | script or markup extensions accepted |
| Content-type validation | declared type spoofed (`;type=image/png`) | server trusts the declared type over content |
| Magic-byte check | plain marker text (no image magic) named `probe.png`; PNG-magic file named `probe.txt` | content never inspected |

```bash
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/upload" -b "COOKIE" -F "file=@/tmp/probe.txt;filename=probe.php" | tee /workspace/logs/vuln-file-upload/probe-ext-php.txt'
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/upload" -b "COOKIE" -F "file=@/tmp/probe.txt;type=image/png" | tee /workspace/logs/vuln-file-upload/probe-ctype.txt'
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/upload" -b "COOKIE" -F "file=@/tmp/probe.txt;filename=probe.png" | tee /workspace/logs/vuln-file-upload/probe-magic.txt'
docker exec kratos-tools bash -lc 'printf "\211PNG\015\012\032\012pwned-ENGID" > /tmp/probe-magic.txt'
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/upload" -b "COOKIE" -F "file=@/tmp/probe-magic.txt;filename=probe.txt" | tee /workspace/logs/vuln-file-upload/probe-magic-2.txt'
```

An accepted `probe.php` containing only marker text proves the extension gap
without proving execution — do NOT follow it with executable content; that is
the gate. Accepted `.html`/`.svg` is a stored-XSS route — record it and route
at the gate.

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| extension probe set | `.txt` control + `.php` + `.html` | full matrix per table | + double ext (`a.jpg.php`), case (`a.PHP`), null byte (`a.php%00.txt`) |
| request pacing | 1 rps + jitter | ~10 rps | ceiling per aggression guard |

### Phase 4 — Filename handling (check-only)

Traversal sequences in the `filename` part of the multipart field:

```bash
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/upload" -b "COOKIE" -F "file=@/tmp/probe.txt;filename=../pwned-ENGID.txt" | tee /workspace/logs/vuln-file-upload/probe-traversal.txt'
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/upload" -b "COOKIE" -F "file=@/tmp/probe.txt;filename=..%2fpwned-ENGID.txt" | tee /workspace/logs/vuln-file-upload/probe-traversal-enc.txt'
```

Observe only: does the response echo a stored path containing the sequence;
is the marker file retrievable at a path outside the upload root (for example
one directory up); do errors leak absolute paths. Check-only means: never
choose a destination, never overwrite an existing file. If the marker lands
outside the upload root, that retrieval URL is the finding.

### Phase 5 — PoC: marker upload + retrieval

```bash
docker exec kratos-tools bash -lc 'curl -s -i -X POST "https://TARGET/api/upload" -b "COOKIE" -F "file=@/tmp/probe.txt" | tee /workspace/logs/vuln-file-upload/poc-upload.txt'
docker exec kratos-tools bash -lc 'curl -s -i "https://TARGET/UPLOADED_PATH" | tee /workspace/logs/vuln-file-upload/poc-retrieval.txt'
```

`UPLOADED_PATH` = the URL the app returns or serves for the upload. PoC proven
when the GET response body contains `pwned-<engagement_id>`.

## Expected output

- Baseline: `200/201` plus a retrieval URL — surface confirmed
- Gap signals: script extension accepted; spoofed content-type accepted; a no-magic "png" accepted; traversal echoed in a stored path
- Safe behaviors (not findings): server-side 403/415 rejection; file renamed to a random name; storage on object storage/CDN off the web root (execution unlikely — severity shifts to stored-content abuse)
- Failure modes: 401 (missing/incorrect `COOKIE`), 413 (size cap — note it), wrong multipart field name (cross-check `surface.md`)

## Evidence

`evidence/vuln-file-upload-<endpoint-or-field>/`:

- `request.txt` / `response.txt` — the confirming gap probe and the PoC pair
- `curl.log` — raw output from `logs/vuln-file-upload/`
- `README.md` — which control failed (extension / content-type / magic bytes / filename), where the file landed, retrieval URL

`findings.md` entry per conventions. Severity: Critical only when a script
extension is accepted AND stored in a web-executable path; upload+retrieval
without execution is High (stored attacker content); traversal write is High.

## PoC

**Marker payloads only, by default:**

- Upload a `.txt` whose content is `pwned-<engagement_id>`
- Confirm it is retrievable at a URL — marker visible in the GET response

Zero execution risk: text content, text extension. Demonstrate, document,
stop.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Uploading executable webshell content (php/jsp/aspx/phtml with code) | `vuln-rce` | in scope + blast radius noted |
| Path-traversal write targeting chosen locations or overwriting files | `post-exploit` (M5) | in scope + blast radius noted |
| Stored XSS via `.html`/`.svg` upload | `vuln-xss` (M5) | in scope + blast radius noted |
| Uploaded file consumed as a serialized object (phar, etc.) | `vuln-deserialization` (M5) | in scope + blast radius noted |

Never upload executable content automatically — an accepted extension with
marker content already proves the gap.

## Next phase

- → `vuln-rce` when the operator approves the webshell-to-execution chain (gate above)
- → `report-generation` when testing wraps

## Definition of done

- [ ] Upload surfaces inventoried; benign marker .txt uploaded and retrieval URL proven; executable path only under its condition.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Executable uploads are state-changing and need scope/blast radius; AV/sandbox may drop files; clean up marker files where reversible.

## References

- PortSwigger — File upload attacks: https://portswigger.net/web-security/file-upload
- OWASP — Unrestricted File Upload: https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload
- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
- MITRE ATT&CK T1190: https://attack.mitre.org/techniques/T1190/
- red-book Web Pentesting (further reading, not copied): https://red.infiltr8.io/redbook/web-pentesting/
