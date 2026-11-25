#!/usr/bin/env python3
"""kratos-retest -- replay a recorded finding and record the verdict.

A finding is only closed when someone re-runs it. This reconstructs the request from the evidence
package the finding already carries (`evidence/<slug>/request.txt`), re-issues it through `kx` so
scope and egress enforcement still apply, and records the verdict against the finding.

Usage:
  python scripts/kratos-retest.py list   [--engagement <slug>]
  python scripts/kratos-retest.py replay --finding F-01 [--engagement <slug>] [--scheme https] [--dry-run]
  python scripts/kratos-retest.py record --finding F-01 --verdict reproduced|fixed|inconclusive
                                         [--evidence <path>] [--note "..."] [--engagement <slug>]

Verdicts: `reproduced` keeps the finding open, `fixed` closes it, `inconclusive` leaves the status
alone. Nothing here decides whether a finding is real -- the operator does.
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGAGEMENTS = ROOT / ".pentest" / "engagement"
VERDICTS = {"reproduced": "open", "fixed": "fixed", "inconclusive": None}
REQUEST_LINE = re.compile(r"^([A-Z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp():
    return now().replace(":", "").replace("-", "")


def engagement_slug(explicit=None):
    slug = explicit or os.environ.get("KRATOS_ENGAGEMENT")
    if slug:
        return slug
    dirs = [p for p in ENGAGEMENTS.iterdir() if p.is_dir()] if ENGAGEMENTS.is_dir() else []
    if len(dirs) == 1:
        return dirs[0].name
    raise SystemExit("pass --engagement <slug> (or set KRATOS_ENGAGEMENT)")


def load_findings(eng):
    path = eng / "findings.json"
    if not path.is_file():
        raise SystemExit(f"no findings.json in {eng} - run `kratos-state.py build` first")
    try:
        return path, json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"findings.json is not valid JSON: {exc}")


def find_entry(data, fid):
    for entry in data.get("findings", []):
        if str(entry.get("id", "")).upper() == fid.upper():
            return entry
    known = ", ".join(str(f.get("id")) for f in data.get("findings", [])) or "none"
    raise SystemExit(f"finding {fid} not recorded (known: {known})")


def parse_request(text):
    """(method, path, headers, body) from a saved request.txt, or SystemExit."""
    lines = text.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise SystemExit("request.txt is empty")
    m = REQUEST_LINE.match(lines[0].strip())
    if not m:
        raise SystemExit(f"first line is not an HTTP request line: {lines[0][:80]!r}")
    method, path = m.group(1), m.group(2)
    headers, body_lines, in_body = [], [], False
    for line in lines[1:]:
        if line.strip().startswith("---"):      # several probes concatenated in one file
            break
        if not in_body and not line.strip():
            in_body = True
            continue
        if in_body:
            body_lines.append(line)
        elif ":" in line:
            headers.append(line.strip())
    return method, path, headers, "\n".join(body_lines).strip()


def build_curl(eng, method, path, headers, body, scheme):
    """The curl line for a replayed request, or SystemExit when the evidence is incomplete."""
    host = next((h.split(":", 1)[1].strip() for h in headers if h.lower().startswith("host:")), "")
    # Proxy-style evidence carries an absolute-form target (`GET https://host/path`); using it
    # verbatim avoids producing `https://hosthttps://host/path`.
    if path.lower().startswith(("http://", "https://")):
        url = path
    else:
        if not host:
            raise SystemExit("request.txt has no Host header - cannot reconstruct the URL")
        url = f"{scheme}://{host}{path}"
    parts = ["curl", "-sS", "-i", "-X", method, "--max-time", "30"]
    for header in headers:
        if header.lower().startswith("content-length:"):
            continue                            # curl recomputes it
        parts += ["-H", shlex.quote(header)]
    if body:
        parts += ["--data-binary", shlex.quote(body)]
    parts.append(shlex.quote(url))
    return " ".join(parts)


def display_command(curl):
    """How the replay would be invoked, for --dry-run and the evidence README."""
    if os.name == "nt":
        return ("powershell -NoProfile -ExecutionPolicy Bypass -File scripts\\kx.ps1 "
                + json.dumps(curl))
    return f"scripts/kx.sh {shlex.quote(curl)}"


def kx_invocation(curl, slug=None):
    """argv that runs the curl line through the wrapper (never straight to the target)."""
    if os.name == "nt":
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(ROOT / "scripts" / "kx.ps1"), curl]
    return ["bash", str(ROOT / "scripts" / "kx.sh"), curl]


def kx_env(slug):
    """kx resolves the engagement itself; with more than one on disk it needs the slug."""
    env = dict(os.environ)
    env["KRATOS_ENGAGEMENT"] = slug
    return env


def cmd_list(eng):
    _, data = load_findings(eng)
    rows = data.get("findings", [])
    if not rows:
        print("no findings recorded")
        return 0
    print(f"{'id':6} {'status':8} {'severity':13} {'last verdict':14} title")
    for entry in rows:
        retests = entry.get("retests") or []
        last = retests[-1].get("verdict") if retests else "-"
        print(f"{str(entry.get('id')):6} {str(entry.get('status') or '-'):8} "
              f"{str(entry.get('severity') or '-'):13} {str(last):14} {entry.get('title')}")
    return 0


def cmd_replay(eng, args):
    _, data = load_findings(eng)
    entry = find_entry(data, args.finding)
    evidence = entry.get("evidence") or ""
    if not evidence:
        raise SystemExit(f"{entry.get('id')} has no evidence package recorded - cannot replay")
    req_path = (eng / evidence / "request.txt").resolve()
    if not req_path.is_file():
        raise SystemExit(f"missing {req_path.relative_to(eng)} - replay needs a saved request")

    method, path, headers, body = parse_request(req_path.read_text(encoding="utf-8", errors="replace"))
    curl = build_curl(eng, method, path, headers, body, args.scheme)

    if args.dry_run:
        print(display_command(curl))
        return 0

    print(f"replaying {entry.get('id')}: {method} {path}")
    proc = subprocess.run(kx_invocation(curl), cwd=str(ROOT), capture_output=True, text=True,
                          env=kx_env(eng.name))
    if proc.returncode not in (0,):
        # kx refusals (scope/egress/budget) are not retest results
        print(f"kx exit={proc.returncode}")
        print((proc.stdout or "").strip()[:800])
        print((proc.stderr or "").strip()[:800])
        return proc.returncode

    out = (proc.stdout or "") + (proc.stderr or "")
    dest = req_path.parent / f"retest-{stamp()}.txt"
    dest.write_text(out, encoding="utf-8", newline="\n")
    print(f"response saved: {dest.relative_to(eng)}")
    print("record a verdict with: record --finding %s --verdict reproduced|fixed|inconclusive"
          % entry.get("id"))
    return 0


def cmd_record(eng, args):
    path, data = load_findings(eng)
    entry = find_entry(data, args.finding)
    verdict = args.verdict.lower()
    if verdict not in VERDICTS:
        raise SystemExit("verdict must be reproduced|fixed|inconclusive")
    evidence = args.evidence or entry.get("evidence") or ""
    if evidence and not (eng / evidence).exists():
        raise SystemExit(f"evidence path does not exist: {evidence}")

    entry.setdefault("retests", [])
    if not isinstance(entry.get("retests"), list):
        # a hand-edited findings.json may carry `"retests": null`
        entry["retests"] = []
    entry["retests"].append({
        "ts": now(), "verdict": verdict, "evidence": evidence, "note": args.note or "",
    })
    new_status = VERDICTS[verdict]
    if new_status:
        entry["status"] = new_status

    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    log = eng / "retests.md"
    line = (f"- {now()} `{entry.get('id')}` **{verdict}** -> status `{entry.get('status')}`"
            f"{' — ' + args.note if args.note else ''}"
            f"{' (' + evidence + ')' if evidence else ''}\n")
    if not log.is_file():
        log.write_text("# Retest log\n\n", encoding="utf-8")
    with log.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)
    print(f"recorded {entry.get('id')} {verdict}; status={entry.get('status')}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Replay a finding and record the verdict")
    ap.add_argument("command", choices=["list", "replay", "record"])
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--finding", default=None)
    ap.add_argument("--verdict", default=None)
    ap.add_argument("--evidence", default=None)
    ap.add_argument("--note", default=None)
    ap.add_argument("--scheme", default="https")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    eng = ENGAGEMENTS / engagement_slug(args.engagement)
    if not eng.is_dir():
        raise SystemExit(f"engagement not found: {eng}")

    if args.command == "list":
        return cmd_list(eng)
    if not args.finding:
        raise SystemExit(f"{args.command} requires --finding")
    if args.command == "replay":
        return cmd_replay(eng, args)
    if not args.verdict:
        raise SystemExit("record requires --verdict")
    return cmd_record(eng, args)


if __name__ == "__main__":
    sys.exit(main())
