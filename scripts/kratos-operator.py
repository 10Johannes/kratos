#!/usr/bin/env python3
"""kratos-operator -- the ask_operator handoff for CAPTCHA / 2FA / operator-only steps.

When a phase hits a human-verification challenge (CAPTCHA, MFA prompt, consent screen) the acting
tools must refuse rather than attempt an automated bypass; this command makes that refusal
operable. The agent requests a handoff (`ask`), the operator completes the step in their own
browser/session (`complete`), and the agent resumes. The handoff is time-boxed (`--ttl`, default
600 s, capped at 1 h) and lives in `.pentest/guard/<slug>/handoff.json` next to the approved scope,
outside the sandbox's writable tree. While an unexpired pending handoff exists `kx` refuses target
traffic (exit 10) so the acting tools stay out of the operator's way until completion or expiry.

This never automates a second factor: there is no OTP/MFA input option here, and asking for one is
a refusal (`AGENTS.md` Refusals). Operators complete challenges themselves.

Usage:
  python scripts/kratos-operator.py ask --engagement <slug> --reason captcha|mfa|other \
      --target https://TARGET/ [--note "..."] [--ttl 600]
  python scripts/kratos-operator.py status --engagement <slug>
  python scripts/kratos-operator.py complete H-01 --engagement <slug> [--note "done"] [--by name]
  python scripts/kratos-operator.py cancel H-01 --engagement <slug> [--note "why"]
  python scripts/kratos-operator.py check --engagement <slug>   # 10 while a handoff is pending

Exit codes: 0 ok/clear, 1 usage/unknown id, 2 conflict/not pending, 10 handoff pending (check).
"""
import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TTL = 600
MAX_TTL = 3600
REASONS = ("captcha", "mfa", "other")


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text):
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve(root, slug):
    slug = slug or os.environ.get("KRATOS_ENGAGEMENT")
    if not slug:
        base = root / ".pentest" / "engagement"
        dirs = [p.name for p in base.iterdir() if p.is_dir()] if base.is_dir() else []
        if len(dirs) != 1:
            sys.exit("pass --engagement <slug> (found %d engagements)" % len(dirs))
        slug = dirs[0]
    eng = root / ".pentest" / "engagement" / slug
    if not eng.is_dir():
        sys.exit("engagement not found: %s" % slug)
    guard = root / ".pentest" / "guard" / slug
    return slug, eng, guard


def load(guard):
    path = guard / "handoff.json"
    if not path.is_file():
        return {"engagement": guard.name, "next_id": 1, "handoffs": []}, False
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or not isinstance(data.get("handoffs"), list):
            raise ValueError("bad shape")
        data.setdefault("next_id", len(data["handoffs"]) + 1)
        return data, False
    except (OSError, ValueError, json.JSONDecodeError):
        return {"engagement": guard.name, "next_id": 1, "handoffs": []}, True


def save(guard, data):
    guard.mkdir(parents=True, exist_ok=True)
    tmp = guard / "handoff.json.tmp"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(guard / "handoff.json")


def expire_stale(data):
    """Mark pending handoffs past their expiry as expired; returns True if anything changed."""
    changed = False
    n = now()
    for h in data.get("handoffs", []):
        if h.get("status") != "pending":
            continue
        exp = parse_iso(h.get("expires_at"))
        if exp is None or n >= exp:
            h["status"] = "expired"
            h["expired_at"] = iso(n)
            changed = True
    return changed


def active_pending(data):
    for h in data.get("handoffs", []):
        if h.get("status") == "pending":
            exp = parse_iso(h.get("expires_at"))
            if exp is not None and now() < exp:
                return h
    return None


def ledger_append(eng, record):
    try:
        with (eng / "ledger.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    except OSError:
        pass


def instruction_for(reason, target, note, hid):
    complete_cmd = "kratos operator complete %s --note \"done\"" % hid
    if reason == "captcha":
        base = ("Open %s in your own browser and complete the human-verification challenge. "
                "Do not hand the solved response to the agent." % target)
    elif reason == "mfa":
        base = ("Complete the second factor for %s on the operator's own enrolled device or the "
                "client's approved test number. The agent must never request, enter or receive "
                "an OTP/MFA code." % target)
    else:
        base = "Complete the requested operator step at %s." % target
    if note:
        base += " Note: %s" % note
    return base + " Then run: " + complete_cmd


def do_ask(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    if args.reason not in REASONS:
        sys.exit("--reason must be one of: " + ", ".join(REASONS))
    target = (args.target or "").strip()
    if not target:
        sys.exit("--target is required (the URL/host the operator must act on)")
    ttl = int(args.ttl if args.ttl is not None else DEFAULT_TTL)
    if ttl < 1:
        sys.exit("--ttl must be a positive number of seconds")
    if ttl > MAX_TTL:
        ttl = MAX_TTL
    data, corrupt = load(guard)
    if expire_stale(data):
        pass
    existing = active_pending(data)
    if existing:
        print("handoff %s is already pending (%s at %s, until %s) - complete or cancel it first"
              % (existing.get("id"), existing.get("reason"), existing.get("target"),
                 existing.get("expires_at")), file=sys.stderr)
        save(guard, data)
        return 2
    hid = "H-%02d" % int(data.get("next_id") or (len(data.get("handoffs", [])) + 1))
    data["next_id"] = int(hid.split("-", 1)[1]) + 1
    start = now()
    expires = start + timedelta(seconds=ttl)
    rec = {
        "id": hid,
        "reason": args.reason,
        "target": target,
        "note": args.note or "",
        "instruction": instruction_for(args.reason, target, args.note or "", hid),
        "status": "pending",
        "requested_at": iso(start),
        "requested_by": args.by or os.environ.get("KRATOS_OPERATOR") or "agent",
        "expires_at": iso(expires),
        "ttl_s": ttl,
        "completed_at": None,
        "completed_by": None,
        "completion_note": None,
    }
    data.setdefault("handoffs", []).append(rec)
    data["engagement"] = slug
    save(guard, data)
    ledger_append(eng, {"ts": iso(start), "event": "operator_handoff_ask", "id": hid,
                        "reason": args.reason, "target": target, "expires_at": rec["expires_at"]})
    print("OPERATOR HANDOFF %s  %s  %s  (expires %s UTC)" % (hid, args.reason, target,
                                                             rec["expires_at"]))
    print("  %s" % rec["instruction"])
    print("  while pending, kx refuses target traffic (exit 10); no automated CAPTCHA/2FA attempt")
    if corrupt:
        print("  warning: existing handoff.json was unreadable; started a fresh record",
              file=sys.stderr)
    return 0


def _finish(args, new_status):
    slug, eng, guard = resolve(args.root, args.engagement)
    data, corrupt = load(guard)
    expire_stale(data)
    rec = next((h for h in data.get("handoffs", []) if h.get("id") == args.id), None)
    if rec is None:
        save(guard, data)
        print("no such handoff: %s" % args.id, file=sys.stderr)
        return 1
    if rec.get("status") != "pending":
        save(guard, data)
        print("handoff %s is %s, not pending" % (args.id, rec.get("status")), file=sys.stderr)
        return 2
    rec["status"] = new_status
    key = "completed_at" if new_status == "completed" else "cancelled_at"
    rec[key] = iso(now())
    rec["completed_by" if new_status == "completed" else "cancelled_by"] = (
        args.by or os.environ.get("KRATOS_OPERATOR") or "operator")
    note = getattr(args, "note", None) or ""
    rec["completion_note" if new_status == "completed" else "cancel_note"] = note
    save(guard, data)
    ledger_append(eng, {"ts": iso(now()),
                        "event": "operator_handoff_" + ("complete" if new_status == "completed"
                                                        else "cancel"),
                        "id": rec["id"], "note": note})
    verb = "COMPLETED" if new_status == "completed" else "CANCELLED"
    print("OPERATOR HANDOFF %s %s  %s" % (rec["id"], verb, rec.get("reason")))
    if note:
        print("  note: %s" % note)
    return 0


def do_status(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    data, corrupt = load(guard)
    changed = expire_stale(data)
    if changed:
        save(guard, data)
    rec = active_pending(data)
    if rec:
        print("PENDING  %s  %s  %s  until %s UTC" % (rec["id"], rec["reason"], rec["target"],
                                                      rec["expires_at"]))
        print("  %s" % rec["instruction"])
        return 0
    recent = data.get("handoffs", [])[-5:]
    if not recent:
        print("no operator handoff recorded for %s" % slug)
    else:
        for h in recent:
            print("%-9s %s  %s  %s" % (h.get("status"), h.get("id"), h.get("reason"),
                                       h.get("target")))
    return 0


def do_check(args):
    """Silent + exit 0 when clear; message + exit 10 while an unexpired handoff is pending."""
    slug, eng, guard = resolve(args.root, args.engagement)
    data, corrupt = load(guard)
    if expire_stale(data):
        save(guard, data)
    rec = active_pending(data)
    if not rec:
        return 0
    print("OPERATOR HANDOFF PENDING: %s (%s) for %s until %s UTC"
          % (rec["id"], rec["reason"], rec["target"], rec["expires_at"]), file=sys.stderr)
    print("  complete: kratos operator complete %s --note \"done\"" % rec["id"], file=sys.stderr)
    print("  target traffic stays refused (kx exit 10) until completion or expiry",
          file=sys.stderr)
    return 10


def main():
    ap = argparse.ArgumentParser(description="ask_operator handoff for CAPTCHA / 2FA / operator steps")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("ask", "status", "check"):
        p = sub.add_parser(name)
        p.add_argument("--engagement", "-e")
        p.add_argument("--root", type=Path, default=ROOT)
        if name == "ask":
            p.add_argument("--reason", required=True)
            p.add_argument("--target", required=True)
            p.add_argument("--note")
            p.add_argument("--ttl", type=int, default=DEFAULT_TTL)
            p.add_argument("--by")
    for name in ("complete", "cancel"):
        p = sub.add_parser(name)
        p.add_argument("id")
        p.add_argument("--engagement", "-e")
        p.add_argument("--root", type=Path, default=ROOT)
        p.add_argument("--note")
        p.add_argument("--by")
    args = ap.parse_args()
    if args.command == "ask":
        return do_ask(args)
    if args.command == "status":
        return do_status(args)
    if args.command == "check":
        return do_check(args)
    if args.command == "complete":
        return _finish(args, "completed")
    return _finish(args, "cancelled")


if __name__ == "__main__":
    sys.exit(main())
