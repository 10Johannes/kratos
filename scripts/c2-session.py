#!/usr/bin/env python3
"""c2-session -- session and teardown records for C2 work.

A C2 engagement has one failure mode that matters more than any other: work
continues, the implant stays live, and nobody notices. This script keeps the
record `kx` uses to refuse new C2 actions while a session is open, and that the
state model reports at the end.

`kx` is the enforcement point; this script only writes the record. Keep the
`status` field machine-readable ('open' / 'closed') because the wrappers grep it.

Usage:
  python scripts/c2-session.py open  --label lab-box --target 10.0.0.5 --tool sliver
  python scripts/c2-session.py close S-01 --killed --removed --verified
  python scripts/c2-session.py list
"""
import argparse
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
            continue  # dangling symlink (a stale /engagements/current) must not break discovery
    return dirs[0] if len(dirs) == 1 else None


def paths(slug):
    eng = ENGAGEMENTS / slug
    if not eng.is_dir():
        raise SystemExit(f"engagement not found: {slug}")
    return eng / "sessions.json", eng / "ledger.jsonl"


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


def cmd_open(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    sessions_path, ledger_path = paths(slug)
    data = load(sessions_path)

    open_now = [s for s in data.get("sessions", []) if s.get("status") == "open"]
    if open_now and not args.allow_parallel:
        ids = ", ".join(s["id"] for s in open_now)
        raise SystemExit(
            f"refused: session(s) still open ({ids}). Close them first, or pass --allow-parallel "
            f"if the engagement genuinely needs concurrent sessions."
        )

    seq = len(data.get("sessions", [])) + 1
    session = {
        "id": f"S-{seq:02d}",
        "label": args.label,
        "target": args.target,
        "tool": args.tool,
        "status": "open",
        "opened": now(),
        "closed": None,
        "teardown": {"killed": False, "removed": False, "verified": False},
        "evidence": args.evidence,
    }
    data.setdefault("sessions", []).append(session)
    data["engagement"] = slug
    save(sessions_path, data)
    ledger(ledger_path, {"ts": session["opened"], "event": "c2-open", "session": session["id"],
                         "target": args.target, "tool": args.tool})
    print(f"opened {session['id']} ({args.tool} -> {args.target}); record: {sessions_path}")
    return 0


def cmd_close(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    sessions_path, ledger_path = paths(slug)
    data = load(sessions_path)

    session = next((s for s in data.get("sessions", []) if s.get("id") == args.id), None)
    if not session:
        raise SystemExit(f"no such session: {args.id}")

    session["status"] = "closed"
    session["closed"] = now()
    session["teardown"] = {
        "killed": bool(args.killed),
        "removed": bool(args.removed),
        "verified": bool(args.verified),
    }
    if args.note:
        session["teardown"]["note"] = args.note
    save(sessions_path, data)
    ledger(ledger_path, {"ts": session["closed"], "event": "c2-close", "session": args.id,
                         "killed": session["teardown"]["killed"],
                         "removed": session["teardown"]["removed"],
                         "verified": session["teardown"]["verified"]})

    missing = [k for k, v in session["teardown"].items() if k != "note" and not v]
    print(f"closed {args.id}")
    if missing:
        print(f"WARNING: teardown incomplete - not confirmed: {', '.join(missing)}")
    return 0


def cmd_list(args):
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    sessions_path, _ = paths(slug)
    data = load(sessions_path)
    sessions = data.get("sessions", [])
    if not sessions:
        print("no sessions recorded")
        return 0
    print(f"{'id':<6}{'status':<9}{'tool':<10}{'target':<18}{'label':<20}teardown")
    for s in sessions:
        t = s.get("teardown") or {}
        flags = ",".join(k for k in ("killed", "removed", "verified") if t.get(k)) or "-"
        print(f"{s.get('id',''):<6}{s.get('status',''):<9}{s.get('tool',''):<10}"
              f"{s.get('target',''):<18}{s.get('label',''):<20}{flags}")
    open_count = sum(1 for s in sessions if s.get("status") == "open")
    print(f"\n{len(sessions)} session(s), {open_count} open")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Kratos C2 session records")
    ap.add_argument("command", choices=["open", "close", "list"])
    ap.add_argument("id", nargs="?", help="session id for close")
    ap.add_argument("--label", default="unlabelled")
    ap.add_argument("--target", default="")
    ap.add_argument("--tool", default="unspecified")
    ap.add_argument("--evidence", default="")
    ap.add_argument("--killed", action="store_true")
    ap.add_argument("--removed", action="store_true")
    ap.add_argument("--verified", action="store_true")
    ap.add_argument("--note", default="")
    ap.add_argument("--allow-parallel", action="store_true")
    ap.add_argument("--engagement", default=None)
    args = ap.parse_args()

    if args.command == "open":
        return cmd_open(args)
    if args.command == "close":
        if not args.id:
            raise SystemExit("close requires a session id")
        return cmd_close(args)
    return cmd_list(args)


if __name__ == "__main__":
    sys.exit(main())
