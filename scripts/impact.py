#!/usr/bin/env python3
"""impact -- the client's stated appetite for impact, recorded as an authorisation.

`intensity` in pentest.json is the operator's throttle. It cannot answer the question a client
sometimes asks: "we want to know how devastating this could be." An answer needs the *client's*
authorisation recorded somewhere the agent cannot edit, with a ceiling, an end time and a named
authority, so that:
  - the operator cannot raise the envelope unilaterally;
  - the client can revoke it at any moment (one command, off the next call);
  - the report can state which authority permitted the traffic.

The record lives in .pentest/guard/<slug>/impact.json next to the approved scope: mounted read-only
into the gateway, not mounted into kratos-tools. `kx` reads it and raises the aggression ceiling to
the authorised numbers, clamped to an absolute maximum compiled into the wrapper.

No authorisation lifts the Refusals. Unbounded denial of service against client production, real
users and third parties stay refused however this file is written.

Profiles (ceiling is the maximum the wrapper will use while the grant is active):

  elevated  rate 200/s  threads 400  masscan 20000/s  hydra 128   - above the default aggressive
  maximum   rate 400/s  threads 800  masscan 50000/s  hydra 256   - the absolute wrapper maximum

Usage:
  python scripts/impact.py grant  --engagement <slug> --profile elevated|maximum \
                                  --ref "RoE s4.2 / signed email 2026-12-14" --until 2026-12-16T18:00:00Z \
                                  [--stop "5xx >5% for 60s; any client complaint"] [--note "..."]
  python scripts/impact.py show   --engagement <slug>
  python scripts/impact.py revoke --engagement <slug> [--note "client asked to stop"]

Exit codes: 0 ok, 1 usage, 2 not granted/expired, 3 revoked.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PROFILES = {
    "elevated": {"max_rate": 200, "thread_max": 400, "mass_max": 20000, "hydra_max": 128},
    "maximum": {"max_rate": 400, "thread_max": 800, "mass_max": 50000, "hydra_max": 256},
}


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text):
    if not text:
        return None
    t = text.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(t)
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
    return slug, root / ".pentest" / "engagement" / slug, root / ".pentest" / "guard" / slug


def ledger_append(eng, record):
    try:
        with (eng / "ledger.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    except OSError:
        pass


def load(guard):
    try:
        return json.loads((guard / "impact.json").read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return None


def status(rec):
    """Return 'none' | 'revoked' | 'expired' | 'pending' | 'active'."""
    if not rec:
        return "none"
    if rec.get("revoked_at"):
        return "revoked"
    end = parse_iso(rec.get("not_after"))
    start = parse_iso(rec.get("not_before"))
    n = now()
    if end is None:
        return "expired"
    if n > end:
        return "expired"
    if start and n < start:
        return "pending"
    return "active"


def do_grant(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    if args.profile not in PROFILES:
        sys.exit("--profile must be one of: " + ", ".join(sorted(PROFILES)))
    if not (guard / "scope.approved.txt").is_file():
        sys.exit("scope for '%s' is not approved yet - approve the scope first" % slug)
    ref = (args.ref or "").strip()
    if not ref:
        sys.exit('--ref is required: name the authority that authorised this (RoE clause, signed '
                 'email date, ticket id). An envelope with no named authority is not an authorisation.')
    end = parse_iso(args.until)
    if end is None:
        sys.exit("--until is required and must be ISO-8601 UTC (the envelope is always time-boxed)")
    start = parse_iso(args.from_) if args.from_ else None
    if start and start > end:
        sys.exit("--from is after --until")

    guard.mkdir(parents=True, exist_ok=True)
    rec = {
        "engagement": slug,
        "profile": args.profile,
        "ceiling": PROFILES[args.profile],
        "client_authority_ref": ref,
        "stop_conditions": args.stop or "",
        "note": args.note or "",
        "granted_at": iso(now()),
        "granted_by": args.by or os.environ.get("KRATOS_OPERATOR") or "operator",
        "not_before": iso(start) if start else None,
        "not_after": iso(end),
        "revoked_at": None,
        "revoked_note": None,
    }
    (guard / "impact.json").write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    ledger_append(eng, {"ts": iso(now()), "event": "impact_grant", "slug": slug,
                        "profile": args.profile, "ref": ref, "until": iso(end)})
    print("IMPACT GRANTED  %s  profile=%s  until %s" % (slug, args.profile, iso(end)))
    print("  authority: %s" % ref)
    if rec["stop_conditions"]:
        print("  stop conditions: %s" % rec["stop_conditions"])
    print("  what this cannot authorise: unbounded DoS against production, real users, third parties")
    return 0


def do_revoke(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    rec = load(guard)
    if not rec:
        sys.exit("no impact grant for '%s'" % slug)
    rec["revoked_at"] = iso(now())
    rec["revoked_note"] = args.note or ""
    (guard / "impact.json").write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    ledger_append(eng, {"ts": iso(now()), "event": "impact_revoke", "slug": slug,
                        "note": rec["revoked_note"]})
    print("IMPACT REVOKED  %s  - the ceiling falls back to the intensity profile on the next call" % slug)
    return 0


def do_show(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    rec = load(guard)
    st = status(rec)
    if not rec:
        print("no impact grant for %s - intensity profile applies (the default throttle)" % slug)
        return 2
    print("engagement : %s" % slug)
    print("status     : %s" % st)
    print("profile    : %s  %s" % (rec.get("profile"), rec.get("ceiling")))
    print("authority  : %s" % rec.get("client_authority_ref"))
    print("window     : %s .. %s (UTC)" % (rec.get("not_before") or "now", rec.get("not_after")))
    if rec.get("stop_conditions"):
        print("stops      : %s" % rec["stop_conditions"])
    if rec.get("revoked_at"):
        print("revoked    : %s  %s" % (rec["revoked_at"], rec.get("revoked_note") or ""))
    return 0 if st == "active" else 2


def main():
    ap = argparse.ArgumentParser(description="Record a client's authorised impact envelope.")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("grant", "show", "revoke"):
        p = sub.add_parser(name)
        p.add_argument("--engagement", "-e")
        p.add_argument("--root", type=Path, default=ROOT)
        if name == "grant":
            p.add_argument("--profile", required=True)
            p.add_argument("--ref", required=True)
            p.add_argument("--until", required=True)
            p.add_argument("--from", dest="from_")
            p.add_argument("--stop")
            p.add_argument("--note")
            p.add_argument("--by")
        if name == "revoke":
            p.add_argument("--note")
    args = ap.parse_args()
    return {"grant": do_grant, "revoke": do_revoke, "show": do_show}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
