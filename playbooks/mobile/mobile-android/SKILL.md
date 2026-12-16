---
name: mobile-android
description: "Android APK static and lab-only dynamic review: APK recon (hashes, manifest, permissions, signer, native libs), exported component inventory (activities/services/receivers/providers, deep links), decompiled source sink review, and intent-redirection / confused-deputy checks against a lab emulator or device using adb. Every finding ties to a manifest or source file:line and lab-only marker evidence. Triggers: 'android', 'apk', 'android recon', 'mobile android', 'exported components', 'intent redirection', 'deep link', 'content provider', 'mobile-android'."
attack: [T1592, T1407]
wstg: [WSTG-INFO-06]
cwe: [CWE-926, CWE-927]
last_reviewed: 2026-12-16
risk: high
intensity: [stealth, balanced, aggressive]
---

# Android APK Review — APK Recon, Exported Components & Intent Redirection (Lab-Only)

Reviews an Android app from its APK or decompiled tree: recon, manifest/exported components, deep
links, source sinks, then **lab-only** dynamic checks for exported-component abuse and intent
redirection. Every finding ties to a manifest/source `file:line` plus lab-only marker evidence.
Never test a real user device, customer data or production account — dynamic work runs on an
engagement-owned lab emulator/device only. Not covered: native binary exploitation
(`vuln-patch-diff`), endpoint testing (`vuln-*`), supply-chain review (`code-review`).

## Preconditions

- Engagement initialized (`engagement-start`); APK authorized for review; `engagement-conventions` read
- APK and/or decompiled tree in the engagement, typically `.pentest/engagement/<slug>/logs/apk/`:
  `app.apk`, `x/AndroidManifest.xml`, `x/classes*.dex` (the tree already contains this shape on the
  active engagement); if only the APK exists, decompile inside the container with `apktool`/`jadx`
  (`apktool d -f -o x app.apk`, `jadx -d jadx app.apk`)
- Tools in core image: `apktool`, `jadx`, `adb`, `python3`, `unzip`, `grep`, `jq`, `strings`
- **Lab-only rule:** dynamic tests use a dedicated lab emulator/device (`adb` target owned by the
  engagement, disposable snapshot) with test accounts and marker data only. Never a customer's
  device, real OTP, or production data. Stop if any real user/account is affected
- Context hygiene: never read APK/dex/whole source files into context; use the scripts below with
  `| head -20` and `wc -l`; decompiled output can be huge

## Phases

### Phase 1 — APK reconnaissance

Identify the exact artifact first: hash, package, version, SDK bounds, permissions, signer,
native libraries and deep-link schemes. Record the APK sha256 so a finding can be retested.

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/mobile-android /workspace/scripts && cd /workspace/logs/apk && sha256sum app.apk | tee /workspace/logs/mobile-android/apk.sha256; ls -lh app.apk x/AndroidManifest.xml 2>/dev/null; wc -l x/AndroidManifest.xml 2>/dev/null'
docker exec kratos-tools bash -lc 'grep -Eo "(package|android:versionName|android:versionCode|android:minSdkVersion|android:targetSdkVersion|android:debuggable|android:allowBackup|android:usesCleartextTraffic|android:networkSecurityConfig)" /workspace/logs/apk/x/AndroidManifest.xml | head -30 | tee /workspace/logs/mobile-android/manifest-head.txt'
docker exec kratos-tools bash -lc 'unzip -l /workspace/logs/apk/app.apk | grep -E "lib/|assets/|res/xml|META-INF" | head -30 | tee /workspace/logs/mobile-android/apk-contents.txt'
```

If a decompiled tree is missing, decompile with the installed tools (fallback: use the
client-provided decompiled output or ask for it):

```bash
docker exec kratos-tools bash -lc 'command -v apktool >/dev/null && apktool d -f -o /workspace/logs/apk/x /workspace/logs/apk/app.apk >/workspace/logs/mobile-android/apktool.log 2>&1 || echo apktool-unavailable'
docker exec kratos-tools bash -lc 'command -v jadx >/dev/null && jadx -d /workspace/logs/apk/jadx /workspace/logs/apk/app.apk >/workspace/logs/mobile-android/jadx.log 2>&1 || echo jadx-unavailable'
```

Write `apk-recon.md`: package, versions, signer certificate hash (`apksigner`/`jarsigner` if present;
otherwise record unavailable), permissions split normal/dangerous/signature, `debuggable`,
`allowBackup`, `usesCleartextTraffic`, `networkSecurityConfig`, native libs and embedded assets.

### Phase 2 — Exported components inventory

Decompiled `AndroidManifest.xml` is plaintext XML; parse it with this standard-library script
(write to `/workspace/scripts/apk-manifest.py`) so no APK tooling is required. It prints one TSV
row per component with explicit/implicit export state, permission and intent filters.

```python
import sys
import xml.etree.ElementTree as ET

A = "{http://schemas.android.com/apk/res/android}"
root = ET.parse(sys.argv[1]).getroot()
print("PACKAGE\t" + (root.get("package") or ""))
print("TYPE\tNAME\tEXPORTED\tPERMISSION\tRW\tFILTERS")
for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
    for el in root.iter(tag):
        name = el.get(A + "name") or el.get("name") or ""
        filters = el.findall("intent-filter")
        exported = el.get(A + "exported")
        if not exported:
            exported = "true*" if filters else "false*"  # implicit pre-API31 heuristic
        fr = []
        for f in filters:
            acts = " ".join(a.get(A + "name") or "" for a in f.findall("action"))
            cats = ",".join(c.get(A + "name") or "" for c in f.findall("category"))
            datas = []
            for d in f.findall("data"):
                bits = [k + "=" + d.get(A + k) for k in
                        ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType")
                        if d.get(A + k)]
                if bits:
                    datas.append(";".join(bits))
            fr.append(acts + (" [" + cats + "]" if cats else "") + (" " + ",".join(datas) if datas else ""))
        extra = ""
        if tag == "provider":
            extra = (" authorities=" + (el.get(A + "authorities") or "")
                     + " grantUriPermissions=" + (el.get(A + "grantUriPermissions") or "false"))
        rw = ((el.get(A + "readPermission") or "") + "/" + (el.get(A + "writePermission") or "")).strip("/")
        print("\t".join([tag, name, exported, el.get(A + "permission") or "", rw,
                         " | ".join(fr) or "-"]) + extra)
```

```bash
docker exec kratos-tools bash -lc 'python3 /workspace/scripts/apk-manifest.py /workspace/logs/apk/x/AndroidManifest.xml > /workspace/logs/mobile-android/components.tsv; head -25 /workspace/logs/mobile-android/components.tsv; wc -l /workspace/logs/mobile-android/components.tsv'
docker exec kratos-tools bash -lc 'awk -F"\t" "NR==1 || \$3 ~ /^true/ {print}" /workspace/logs/mobile-android/components.tsv > /workspace/logs/mobile-android/exported.tsv; cat /workspace/logs/mobile-android/exported.tsv | head -40; wc -l /workspace/logs/mobile-android/exported.tsv'
docker exec kratos-tools bash -lc 'grep -nE "android:exported=\"true\"|android:name=\"[^\"]+\"|<data[^>]+(scheme|host|pathPrefix|pathPattern)" /workspace/logs/apk/x/AndroidManifest.xml | head -50 > /workspace/logs/mobile-android/manifest-lines.txt; wc -l /workspace/logs/mobile-android/manifest-lines.txt'
```

`exported.tsv` is the attack surface: activities (launch), services (bind/start), receivers
(broadcast), providers (content:// query/read/write), implicit-exported components with intent
filters, deep-link `scheme://host/path`, authorities, `grantUriPermissions`, provider read/write
permissions and `exported` values. Record each component's manifest line from `manifest-lines.txt`.

### Phase 3 — Decompiled source sink review

If `jadx` output or smali exists, grep it for the patterns that matter for exported-component
bugs; keep output bounded and inspect only candidate lines. Dex-only trees can use `strings` on
`classes*.dex` as a fallback, but decompiled Java/Kotlin gives `file:line` evidence.

```bash
docker exec kratos-tools bash -lc 'SRC=/workspace/logs/apk/jadx; [ -d "$SRC" ] || SRC=/workspace/logs/apk/x; grep -rnE "(getIntent\(|getStringExtra|getParcelableExtra|getSerializableExtra|getData\(|startActivity|startService|bindService|sendBroadcast|setResult|PendingIntent|getParcelableArrayListExtra|addJavascriptInterface|loadUrl|setWebContentsDebuggingEnabled|openFileInput|openFileOutput|getSharedPreferences|FileProvider|content://)" "$SRC" --include="*.java" --include="*.kt" 2>/dev/null | head -60 > /workspace/logs/mobile-android/sinks-head.txt; wc -l /workspace/logs/mobile-android/sinks-head.txt'
docker exec kratos-tools bash -lc 'SRC=/workspace/logs/apk/jadx; [ -d "$SRC" ] || SRC=/workspace/logs/apk/x; grep -rniE "(api[_-]?key|secret|password|token|bearer|firebase|aws_|BEGIN (RSA |EC )?PRIVATE KEY)" "$SRC" --include="*.java" --include="*.kt" --include="*.xml" 2>/dev/null | grep -viE "(R\.|@string|R\.id|placeholder|example)" | head -30 > /workspace/logs/mobile-android/secret-candidates.txt; wc -l /workspace/logs/mobile-android/secret-candidates.txt'
```

Map each exported component to its handler (extras read, deep-link `getData()`, provider
`query`/`openFile`, receiver `onReceive`, service `onStartCommand`/`onBind`) and downstream sink
(WebView URL, file read/write, SQL, network, log, result). Record exact `File: path:line` pairs in
`sink-map.md`; a component with no dangerous flow is a note, not a finding. Also check
`network_security_config` and WebView hardening (`setAllowFileAccess`, `addJavascriptInterface`,
exported WebView activity with deep link).

### Phase 4 — Lab-only dynamic checks (exported components)

Run only on the engagement's **lab emulator/device** with a fresh snapshot, marker data and test
accounts; never a customer device or production account. Confirm the lab device before each session:

```bash
docker exec kratos-tools bash -lc 'adb devices | head -5; adb shell getprop ro.product.model; adb shell getprop ro.build.version.sdk | tee /workspace/logs/mobile-android/lab-device.txt'
```

Install the lab APK if needed and probe each exported component with marker-only extras. Use a
unique marker (`pwned-<engagement_id>`) as the test value and record the command and output.

```bash
docker exec kratos-tools bash -lc 'adb install -r /workspace/logs/apk/app.apk 2>&1 | tail -3 | tee /workspace/logs/mobile-android/install.log'
docker exec kratos-tools bash -lc 'adb shell am start -W -n PKG/.ExportedActivity --es key pwned-ENGID 2>&1 | tee /workspace/logs/mobile-android/activity-exported.txt'
docker exec kratos-tools bash -lc 'adb shell am broadcast -a com.example.ACTION --es key pwned-ENGID -n PKG/.ExportedReceiver 2>&1 | tee /workspace/logs/mobile-android/receiver-exported.txt'
docker exec kratos-tools bash -lc 'adb shell am start-foreground-service -n PKG/.ExportedService --es key pwned-ENGID 2>&1 | tee /workspace/logs/mobile-android/service-exported.txt'
docker exec kratos-tools bash -lc 'adb shell content query --uri content://AUTHORITY/PATH 2>&1 | head -20 | tee /workspace/logs/mobile-android/provider-query.txt'
```

For deep links and WebView routes:

```bash
docker exec kratos-tools bash -lc 'adb shell am start -W -a android.intent.action.VIEW -d "SCHEME://HOST/PATH?q=pwned-ENGID" 2>&1 | tee /workspace/logs/mobile-android/deeplink.txt'
```

Proof: the exported component is reachable without permission (`exported=true` or implicit), the
lab command reaches it, and the marker has a security effect (data returned, protected component
launched, file written, WebView navigation, result leaked). A crash/log alone is an observation.

### Phase 5 — Intent redirection / confused deputy check (lab-only)

Intent redirection is a confused-deputy bug where an exported component takes an intent/pending
intent from an extra and launches or returns it with its own identity, or returns sensitive results
to a caller. Look for these in `sink-map.md` and prove them in the lab:

- `getParcelableExtra` / `getSerializableExtra` cast to `Intent`, then `startActivity`,
  `startService`, `sendBroadcast` or `setResult(..., intent)`
- `PendingIntent` with `FLAG_MUTABLE` / `FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT`, or wrapper intents
  around `android.intent.extra.INTENT`
- provider/activity granting URI permissions or returning file descriptors for an unvalidated path
- exported activity using `getIntent().getData()` directly as a WebView URL or file path

String extras can be tested with `am start`; nested `Parcelable` extras need a tiny engagement-owned
lab harness APK (or `am` on the string path). Proof is **lab-only marker evidence**: the entry
launches a non-exported internal component or returns a protected result containing the marker;
capture command, target component, intent/result dump and screenshot. Never redirect to a real app
on a user's device or read real account data.

### Phase 6 — Classify, file and retest

Each `findings.md` entry carries the conventions fields plus mobile evidence lines:

```markdown
## F-01 Exported provider allows arbitrary read — High
- Class: mobile-android  ·  CVSS: CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N — 6.2  ·  Tags: WSTG-INFO-06
- File: logs/apk/x/AndroidManifest.xml:142 (provider) -> logs/apk/jadx/.../DataProvider.java:77 (sink)
- Target: lab emulator APK sha256 <hash>   Evidence: evidence/mobile-android-provider/
- Summary: provider exported without readPermission; query returns marker rows seeded for the lab.
- PoC: `adb shell content query --uri content://AUTHORITY/PATH` output containing marker rows.
```

Record impact honestly (local vs server); redact secrets/real data; route server-side findings to
the owning `vuln-*` playbook. Retest on a new APK sha256/version and record the verdict.

### Intensity parameterization

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| static review | manifest + exports + targeted grep | + jadx source sink trace | + full sink/secret scan, all components |
| lab dynamic | none (static-only report) | top exported components in lab | all exported components + deep links + lab harness |
| device use | lab emulator only | lab emulator snapshot | lab emulator/device owned by engagement, resettable |

## Expected output

- `apk.sha256`, `apk-recon.md`, `apk-contents.txt` — identity and recon
- `components.tsv`, `exported.tsv`, `manifest-lines.txt` — component inventory with lines
- `sink-map.md` — component → source → sink with exact file:line entries; lab logs
- `findings.md` entries with `File: line` and lab-only marker proof
- Common failures: no decompiled tree (`apktool`/`jadx`/request it); obfuscated app; no lab device
  (`adb devices` empty — stay static and say so); signature-protected export (not a finding)

## Evidence

Save under `.pentest/engagement/<slug>/evidence/mobile-android-<component>/`:

- `manifest-excerpt.txt` / `manifest-line.txt` — component declaration with line number
- `sink-excerpt.txt` — source→sink lines (redact secrets/client data)
- `lab-command.txt` + `lab-output.txt` — adb command and marker result (+ screenshot)
- `apk.sha256` — exact artifact tested; `README.md` — commands, lab device id, interpretation

## PoC

**Default proof: manifest/source file:line chain + lab-only marker effect.**

- Static: exported declaration line, weak/missing permission, source handler and sink line
- Dynamic (lab device only): adb reaches the component and the marker appears in the result/effect
- Never use a real device, customer account, OTP or production data; never paste secrets into
  evidence/chat; stop on any visible client impact

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Exported component calls an in-scope server API with a proven bug | owning `vuln-*` playbook | server in scope; marker-first dynamic proof |
| Hardcoded API key/secret in the APK | `recon-secrets-osint` / report exposure | report and redact; never use without approval |
| Native library or bundled binary needs patch diff | `vuln-patch-diff` | both builds available; sidecar built |
| Third-party SDK/dependency supply-chain issue | `code-review` | repo/source authorized |
| Lab-only crash with no demonstrated effect | record as observation / `E0-negative` | no finding from a crash alone |

## Next phase

- → the owning `vuln-*` playbook for server-side impact confirmed from the APK
- → `report-generation` when components and lab checks are recorded

## Definition of done

- [ ] APK sha256/recon recorded; decompiled tree or manifest parsed; components/exported/deep-link inventory saved with manifest lines.
- [ ] Exported components traced to source sinks with exact file:line, or closed with permission/reachability reason.
- [ ] Any dynamic test was lab-only with marker evidence and a reset/disposable device; no real user/device data touched.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Static analysis cannot prove runtime reachability; obfuscation, packing, ProGuard and dynamic feature loading can hide components/sinks.
- Dynamic checks need a lab emulator/device with `adb`; without one, findings stay static (stated confidence, no effect proof).
- Only the provided APK/tree is reviewed; backend APIs, native libraries and SDK internals route to their owning playbooks.
- Never tested on customer devices or with real accounts/data; a missing decompiled tree or unavailable `apktool`/`jadx` limits evidence.

## References

- Android security: app security best practices / exported components: https://developer.android.com/privacy-and-security/security-tips
- Android `adb` and `am` commands: https://developer.android.com/tools/adb
- OWASP MASTG (Mobile Application Security Testing Guide): https://mas.owasp.org/MASTG/
- apktool: https://apktool.org/
- jadx: https://github.com/skylot/jadx
- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
