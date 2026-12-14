#!/usr/bin/env python3
"""scope -- the operator's approval of an engagement's allowlist.

The sandbox can write the whole engagement directory, so `scope.txt` cannot be the authority: an
agent that appends one line to it would widen both the wrapper's validation and the gateway's
nftables set. This module keeps the authority in `.pentest/guard/<slug>/`, which is mounted read-only
into the gateway and **not mounted at all** into `kratos-tools`.

Files written on approve:

  scope.approved.txt   normalised allowlist (comments and blank lines stripped) - the enforcement input
  scope.declared.txt   the exact bytes of scope.txt at approval time - the drift detector
  approval.json        metadata: when, by whom, why, the hash, the count, the agreed window

`kx` compares the current `scope.txt` to `scope.declared.txt` byte-for-byte and refuses on any
difference (exit 2). Byte comparison is deliberate: it has no normalisation rules that could drift
between the Python writer and the shell reader, and any edit - even a comment - requires the operator
to re-approve, which is the point.

Usage:
  python scripts/scope.py approve --engagement <slug> [--note "..."]
  python scripts/scope.py add     --engagement <slug> --entry "host:x" [--note "..."]
  python scripts/scope.py show    --engagement <slug>
  python scripts/scope.py check   --engagement <slug>      # exit 0 match, 2 drift, 3 unapproved

Exit codes: 0 ok, 1 usage, 2 drift, 3 not approved, 4 no scope.txt.
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve(root, slug):
    slug = slug or os.environ.get("KRATOS_ENGAGEMENT")
    if not slug:
        base = root / ".pentest" / "engagement"
        dirs = [p.name for p in base.iterdir() if p.is_dir()] if base.is_dir() else []
        if len(dirs) != 1:
            sys.exit("pass --engagement <slug> (found %d engagements)" % len(dirs))
        slug = dirs[0]
    return slug, root / ".pentest" / "engagement" / slug, root / ".pentest" / "guard" / slug


def normalise(text):
    """Strip comments and blank lines, keep order. The gateway and kx both read this form."""
    out = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return "\n".join(out) + ("\n" if out else "")


def read_window(meta):
    try:
        data = json.loads(meta.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return None
    win = data.get("window") or {}
    if not win.get("start") and not win.get("end"):
        return None
    return {"start": win.get("start"), "end": win.get("end")}


def ledger_append(eng, record):
    try:
        with (eng / "ledger.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    except OSError:
        pass


def do_approve(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    declared = eng / "scope.txt"
    if not declared.is_file():
        sys.exit("no scope.txt for '%s' - create the engagement first" % slug)
    raw = declared.read_bytes()
    body = normalise(raw.decode("utf-8-sig", errors="replace"))
    if not body.strip():
        sys.exit("scope.txt for '%s' is empty - nothing to approve" % slug)

    guard.mkdir(parents=True, exist_ok=True)
    (guard / "scope.approved.txt").write_text(body, encoding="utf-8", newline="\n")
    (guard / "scope.declared.txt").write_bytes(raw)

    window = read_window(eng / "metadata.json")
    record = {
        "engagement": slug,
        "approved_at": now(),
        "approved_by": args.by or os.environ.get("KRATOS_OPERATOR") or "operator",
        "note": args.note or "",
        "sha256": hashlib.sha256(body.encode()).hexdigest(),
        "entries": len([l for l in body.splitlines() if l]),
        "window": window,
        "source": "scope.txt",
    }
    (guard / "approval.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    ledger_append(eng, {"ts": record["approved_at"], "event": "scope_approve", "slug": slug,
                        "sha256": record["sha256"], "entries": record["entries"],
                        "note": record["note"], "by": record["approved_by"]})
    print("APPROVED  %s  %d entr%s  sha256 %s" %
          (slug, record["entries"], "y" if record["entries"] == 1 else "ies", record["sha256"][:16]))
    print("  guard: %s  (read-only to the gateway, not mounted into kratos-tools)" % guard)
    return 0


def do_add(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    declared = eng / "scope.txt"
    if not declared.is_file():
        sys.exit("no scope.txt for '%s'" % slug)
    entry = (args.entry or "").strip()
    if not entry or ":" not in entry:
        sys.exit('--entry needs a typed value, e.g. "host:api.example.com"')
    if not entry.startswith("!") and entry.split(":", 1)[0] not in ("host", "ip", "cidr", "service"):
        sys.exit("--entry type must be host, ip, cidr or service (or prefix ! to exclude)")

    before = normalise(declared.read_text(encoding="utf-8-sig", errors="replace"))
    with declared.open("a", encoding="utf-8", newline="\n") as fh:
        if not before.endswith("\n"):
            fh.write("\n")
        fh.write(entry + "\n")

    note = args.note or ("add %s" % entry)
    args.note = note
    rc = do_approve(args)
    if rc == 0:
        ledger_append(eng, {"ts": now(), "event": "scope_add", "slug": slug, "entry": entry,
                            "note": note})
        print("  added: %s" % entry)
    return rc


def do_show(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    approved = guard / "scope.approved.txt"
    declared = eng / "scope.txt"
    if not approved.is_file():
        print("NOT APPROVED  %s  - run: kratos scope approve" % slug)
        return 3
    try:
        record = json.loads((guard / "approval.json").read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        record = {}
    drift = compare(declared, guard)
    print("engagement : %s" % slug)
    print("approved   : %s by %s  (%d entries, sha256 %s)" %
          (record.get("approved_at"), record.get("approved_by"), record.get("entries", 0),
           str(record.get("sha256"))[:16]))
    if record.get("note"):
        print("note       : %s" % record["note"])
    if record.get("window"):
        print("window     : %s .. %s (UTC)" %
              (record["window"].get("start") or "open", record["window"].get("end") or "open"))
    print("drift      : %s" % ("scope.txt CHANGED since approval - re-approve" if drift else "none"))
    print("approved entries:")
    for line in approved.read_text(encoding="utf-8").splitlines():
        print("  " + line)
    return 2 if drift else 0


def compare(declared, guard):
    """True when scope.txt no longer matches what was approved, byte for byte."""
    snapshot = guard / "scope.declared.txt"
    if not declared.is_file() or not snapshot.is_file():
        return True
    try:
        return declared.read_bytes() != snapshot.read_bytes()
    except OSError:
        return True


def do_check(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    if not (guard / "scope.approved.txt").is_file():
        print("unapproved", file=sys.stderr)
        return 3
    if compare(eng / "scope.txt", guard):
        print("drift", file=sys.stderr)
        return 2
    return 0


def main():
    ap = argparse.ArgumentParser(description="Approve an engagement's scope out of the sandbox's reach.")
    ap.add_argument("command", choices=["approve", "add", "show", "check"])
    ap.add_argument("--engagement", "-e")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--note")
    ap.add_argument("--by")
    ap.add_argument("--entry")
    args = ap.parse_args()
    return {"approve": do_approve, "add": do_add,
            "show": do_show, "check": do_check}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
