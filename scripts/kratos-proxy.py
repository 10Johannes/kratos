#!/usr/bin/env python3
"""kratos-proxy -- explicit open/close capture-session records (modelled on c2-session.py).

A capture proxy (mitmdump inside kratos-tools) writes HAR/flows into an engagement evidence
directory. This script keeps the lifecycle record the MCP `kratos_proxy` tool and operators share:

  open   creates a session (P-01), refuses a second open while one is open (exit 2)
  close  closes it, verifies a non-empty capture artifact exists on disk, and records
         capture_verified true/false (prints a WARNING when teardown has no capture)
  list   table of sessions and capture status

The record lives at .pentest/engagement/<slug>/proxy.json. Evidence goes under
.evidence/proxy-<id>/ (any .har/.mitm/.flow/.jsonl file written there is the capture).

Usage:
  python scripts/kratos-proxy.py open [--label NAME] [--target URL] [--engagement SLUG]
  python scripts/kratos-proxy.py close P-01 [--capture <relative-or-abs-path>] [--note ...]
  python scripts/kratos-proxy.py list [--engagement SLUG]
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
CAPTURE_SUFFIXES = (".har", ".mitm", ".flows", ".flow", ".jsonl")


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
    return eng, eng / "proxy.json", eng / "ledger.jsonl"


def load(path, key):
    if not path.is_file():
        return {key: []}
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


def find_capture(eng, evidence_dir, explicit=None):
    """Return [(relative_path, size, sha256)] for capture artifact(s) on disk."""
    candidates = []
    if explicit:
        p = Path(explicit)
        if not p.is_absolute():
            p = eng / p
        if p.is_file():
            candidates.append(p)
    else:
        base = eng / evidence_dir
        if base.is_dir():
            for p in sorted(base.rglob("*")):
                if p.is_file() and (p.suffix.lower() in CAPTURE_SUFFIXES
                                    or "har" in p.name.lower()):
                    candidates.append(p)
    found = []
    for p in candidates:
        try:
            size = p.stat().st_size
        except OSError:
            continue
        if size <= 0:
            continue
        rel = p.relative_to(eng).as_posix() if p.is_relative_to(eng) else str(p)
        found.append([rel, size, sha256(p)])
    return found


def cmd_open(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    eng, state_path, ledger_path = paths(slug)
    data = load(state_path, "sessions")
    open_now = [s for s in data.get("sessions", []) if s.get("status") == "open"]
    if open_now:
        ids = ", ".join(s["id"] for s in open_now)
        print(f"refused: proxy session(s) still open ({ids}). Close them first.", file=sys.stderr)
        return 2
    seq = len(data.get("sessions", [])) + 1
    sid = f"P-{seq:02d}"
    evidence_dir = f"evidence/proxy-{sid}"
    (eng / evidence_dir).mkdir(parents=True, exist_ok=True)
    session = {
        "id": sid,
        "label": args.label or "proxy-capture",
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
    ledger(ledger_path, {"ts": session["opened"], "event": "proxy-open", "session": sid,
                         "target": session["target"], "label": session["label"]})
    print(f"opened {sid} ({session['label']} -> {session['target'] or 'unspecified'}); "
          f"evidence: {evidence_dir}/")
    print(f"  capture example: mitmdump --listen-port 8080 -w /workspace/{evidence_dir}/flows.mitm")
    print(f"  close with: kratos_proxy close {sid} (or: python scripts/kratos-proxy.py close {sid})")
    return 0


def cmd_close(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    eng, state_path, ledger_path = paths(slug)
    data = load(state_path, "sessions")
    session = next((s for s in data.get("sessions", []) if s.get("id") == args.id), None)
    if not session:
        print(f"no such proxy session: {args.id}", file=sys.stderr)
        return 1
    if session.get("status") != "open":
        print(f"refused: proxy session {args.id} is already {session.get('status')}",
              file=sys.stderr)
        return 2
    found = find_capture(eng, session.get("evidence_dir") or f"evidence/proxy-{args.id}",
                         args.capture)
    session["status"] = "closed"
    session["closed"] = now()
    session["capture_files"] = found
    session["capture"] = found[0][0] if found else (args.capture or None)
    session["capture_verified"] = bool(found)
    session["note"] = args.note or ""
    save(state_path, data)
    ledger(ledger_path, {"ts": session["closed"], "event": "proxy-close", "session": args.id,
                         "capture_verified": session["capture_verified"],
                         "capture": session["capture"]})
    print(f"closed {args.id}")
    if found:
        print(f"capture verified: {found[0][0]} ({found[0][1]} bytes, sha256 {found[0][2][:16]}...)")
        if len(found) > 1:
            print(f"  plus {len(found) - 1} more capture file(s)")
    else:
        print(f"WARNING: teardown incomplete - no non-empty capture artifact found under "
              f"{session.get('evidence_dir')}/")
    return 0


def cmd_list(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    _eng, state_path, _ledger = paths(slug)
    data = load(state_path, "sessions")
    sessions = data.get("sessions", [])
    if not sessions:
        print("no proxy sessions recorded")
        return 0
    print(f"{'id':<6}{'status':<9}{'capture':<10}{'label':<20}{'target':<26}capture_file")
    for s in sessions:
        status = "verified" if s.get("capture_verified") else ("missing" if s.get("status") == "closed" else "-")
        print(f"{s.get('id', ''):<6}{s.get('status', ''):<9}{status:<10}"
              f"{s.get('label', ''):<20}{s.get('target', ''):<26}{s.get('capture') or '-'}")
    open_count = sum(1 for s in sessions if s.get("status") == "open")
    print(f"\n{len(sessions)} proxy session(s), {open_count} open")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Kratos proxy capture session records")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("open", "close", "list"):
        p = sub.add_parser(name)
        p.add_argument("--engagement", "-e")
        if name == "open":
            p.add_argument("--label", default="proxy-capture")
            p.add_argument("--target", default="")
        if name == "close":
            p.add_argument("id")
            p.add_argument("--capture", default=None)
            p.add_argument("--note", default="")
    args = ap.parse_args()
    if args.command == "open":
        return cmd_open(args)
    if args.command == "close":
        return cmd_close(args)
    return cmd_list(args)


if __name__ == "__main__":
    sys.exit(main())
