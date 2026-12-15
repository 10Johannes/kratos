#!/usr/bin/env python3
"""kratos-browser -- browser capture-session records (HAR + trace evidence).

The MCP `kratos_browser` tool runs Playwright inside kratos-tools (through kx, so scope and egress
apply), writing traffic.har, trace.zip and screenshot.png under evidence/browser-<id>/. This script
owns the explicit open -> capture -> close lifecycle record in .pentest/engagement/<slug>/browser.json:

  open     create B-01 and its evidence directory; refuse a second open while one is open (exit 2)
  current  print the open session id (for the capture step)
  close    verify a non-empty HAR and trace exist, record capture_verified true/false, warn if not
  list     table of sessions and capture status

Usage:
  python scripts/kratos-browser.py open [--label NAME] [--target URL] [--engagement SLUG]
  python scripts/kratos-browser.py current [--engagement SLUG]
  python scripts/kratos-browser.py close B-01 [--note "..."]
  python scripts/kratos-browser.py list [--engagement SLUG]
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGAGEMENTS = ROOT / ".pentest" / "engagement"


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def engagement_slug(explicit=None):
    slug = explicit or os.environ.get("KRATOS_ENGAGEMENT")
    if slug:
        return slug
    if not ENGAGEMENTS.is_dir():
        return None
    dirs = []
    for p in ENGAGEMENTS.iterdir():
        try:
            if p.is_dir():
                dirs.append(p.name)
        except OSError:
            continue
    return dirs[0] if len(dirs) == 1 else None


def paths(slug):
    eng = ENGAGEMENTS / slug
    if not eng.is_dir():
        raise SystemExit(f"engagement not found: {slug}")
    return eng, eng / "browser.json", eng / "ledger.jsonl"


def load(path):
    if not path.is_file():
        return {"sessions": []}
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError:
        raise SystemExit(f"{path} is not valid JSON")


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")


def ledger(path, obj):
    try:
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(obj) + "\n")
    except OSError:
        pass


def sha256(path):
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def cmd_open(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    eng, state_path, ledger_path = paths(slug)
    data = load(state_path)
    open_now = [s for s in data.get("sessions", []) if s.get("status") == "open"]
    if open_now:
        ids = ", ".join(s["id"] for s in open_now)
        print(f"refused: browser session(s) still open ({ids}). Close them first.", file=sys.stderr)
        return 2
    seq = len(data.get("sessions", [])) + 1
    sid = f"B-{seq:02d}"
    evidence_dir = f"evidence/browser-{sid}"
    (eng / evidence_dir).mkdir(parents=True, exist_ok=True)
    session = {
        "id": sid,
        "label": args.label or "browser-capture",
        "target": args.target or "",
        "status": "open",
        "opened": now(),
        "closed": None,
        "evidence_dir": evidence_dir,
        "capture": None,
        "capture_verified": False,
        "capture_files": [],
        "note": "",
    }
    data.setdefault("sessions", []).append(session)
    data["engagement"] = slug
    save(state_path, data)
    ledger(ledger_path, {"ts": session["opened"], "event": "browser-open", "session": sid,
                         "target": session["target"], "label": session["label"]})
    print(f"opened {sid} ({session['label']} -> {session['target'] or 'unspecified'}); "
          f"evidence: {evidence_dir}/")
    print(f"  capture with: kratos_browser action=capture url=<in-scope URL>")
    return 0


def cmd_current(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    _eng, state_path, _ledger = paths(slug)
    data = load(state_path)
    open_now = [s for s in data.get("sessions", []) if s.get("status") == "open"]
    if not open_now:
        print("no open browser session", file=sys.stderr)
        return 2
    print(open_now[-1]["id"])
    return 0


def cmd_close(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    eng, state_path, ledger_path = paths(slug)
    data = load(state_path)
    session = next((s for s in data.get("sessions", []) if s.get("id") == args.id), None)
    if not session:
        print(f"no such browser session: {args.id}", file=sys.stderr)
        return 1
    if session.get("status") != "open":
        print(f"refused: browser session {args.id} is already {session.get('status')}",
              file=sys.stderr)
        return 2
    base = eng / (session.get("evidence_dir") or f"evidence/browser-{args.id}")
    hars, traces, others = [], [], []
    if base.is_dir():
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.stat().st_size <= 0:
                continue
            entry = [p.relative_to(eng).as_posix(), p.stat().st_size, sha256(p)]
            low = p.name.lower()
            if low.endswith(".har"):
                hars.append(entry)
            elif low.endswith(".zip") or "trace" in low:
                traces.append(entry)
            else:
                others.append(entry)
    found = hars + traces + others
    session["status"] = "closed"
    session["closed"] = now()
    session["capture_files"] = found
    session["capture"] = hars[0][0] if hars else (found[0][0] if found else None)
    session["capture_verified"] = bool(hars and traces)
    session["note"] = args.note or ""
    save(state_path, data)
    ledger(ledger_path, {"ts": session["closed"], "event": "browser-close", "session": args.id,
                         "capture_verified": session["capture_verified"],
                         "capture": session["capture"]})
    print(f"closed {args.id}")
    if session["capture_verified"]:
        print(f"capture verified: {hars[0][0]} ({hars[0][1]} bytes) + "
              f"{traces[0][0]} ({traces[0][1]} bytes)")
    else:
        missing = []
        if not hars:
            missing.append("HAR (.har)")
        if not traces:
            missing.append("trace (.zip)")
        print(f"WARNING: teardown incomplete - missing non-empty {', '.join(missing)} under "
              f"{session.get('evidence_dir')}/")
    return 0


def cmd_list(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    _eng, state_path, _ledger = paths(slug)
    data = load(state_path)
    sessions = data.get("sessions", [])
    if not sessions:
        print("no browser sessions recorded")
        return 0
    print(f"{'id':<6}{'status':<9}{'capture':<10}{'label':<20}{'target':<26}capture_file")
    for s in sessions:
        status = "verified" if s.get("capture_verified") else ("missing" if s.get("status") == "closed" else "-")
        print(f"{s.get('id', ''):<6}{s.get('status', ''):<9}{status:<10}"
              f"{s.get('label', ''):<20}{s.get('target', ''):<26}{s.get('capture') or '-'}")
    open_count = sum(1 for s in sessions if s.get("status") == "open")
    print(f"\n{len(sessions)} browser session(s), {open_count} open")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Kratos browser capture session records")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("open", "current", "close", "list"):
        p = sub.add_parser(name)
        p.add_argument("--engagement", "-e")
        if name == "open":
            p.add_argument("--label", default="browser-capture")
            p.add_argument("--target", default="")
        if name == "close":
            p.add_argument("id")
            p.add_argument("--note", default="")
    args = ap.parse_args()
    if args.command == "open":
        return cmd_open(args)
    if args.command == "current":
        return cmd_current(args)
    if args.command == "close":
        return cmd_close(args)
    return cmd_list(args)


if __name__ == "__main__":
    sys.exit(main())
