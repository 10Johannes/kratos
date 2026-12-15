#!/usr/bin/env python3
"""guard -- the engagement's interception policy.

Ordered allow / ask / deny rules kept in .pentest/guard/<slug>/guard.json, next to the approved
scope: mounted read-only into the gateway, NOT mounted into kratos-tools, so an agent cannot edit
its own allowlist or delete a deny rule.

  deny   refuses the command before execution (kx exits 9)
  allow  pre-authorizes the command: fills the blast-radius note the destructive gate would
         otherwise demand, and supplies the rule's auth_ref when one is recorded
  ask    refuses unless a per-call blast-radius note is given, naming the rule that asked

Deny-first: any matching deny beats every allow/ask. Rules honour `expires` (ISO-8601 UTC).

Match types:
  argv_prefix   exact leading tokens of the command, one simple command ("sqlmap --banner")
  regex         re.search over the full command string
  string        plain substring

Usage:
  python scripts/guard.py add --engagement S --decision deny --type regex --value 'DROP\\s+TABLE' --reason "..."
  python scripts/guard.py list --engagement S
  python scripts/guard.py remove --engagement S --id r2
  python scripts/guard.py eval --engagement S --command "<command>"
Exit: 0 ok, 1 usage, 9 denied (eval only)
"""
import argparse
import json
import os
import re
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def now():
    return datetime.now(timezone.utc)


def parse_iso(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.strip().replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def resolve(root, slug):
    slug = slug or os.environ.get("KRATOS_ENGAGEMENT")
    if not slug:
        base = root / ".pentest" / "engagement"
        dirs = [p.name for p in base.iterdir() if p.is_dir()] if base.is_dir() else []
        if len(dirs) != 1:
            sys.exit("pass --engagement <slug> (found %d engagements)" % len(dirs))
        slug = dirs[0]
    return slug, root / ".pentest" / "engagement" / slug, root / ".pentest" / "guard" / slug


def load(guard):
    p = guard / "guard.json"
    if not p.is_file():
        return {"engagement": guard.name, "rules": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        sys.exit("guard.json is not valid JSON - refusing to continue with a broken policy")
    data.setdefault("rules", [])
    return data


def save(guard, data):
    guard.mkdir(parents=True, exist_ok=True)
    (guard / "guard.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def ledger_append(eng, rec):
    try:
        with (eng / "ledger.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    except OSError:
        pass


def rule_matches(rule, command):
    m = rule.get("match") or {}
    t, v = m.get("type"), m.get("value") or ""
    if t == "string":
        return v in command
    if t == "regex":
        try:
            return re.search(v, command) is not None
        except re.error:
            return False  # a malformed rule must not become a match
    if t == "argv_prefix":
        try:
            want = shlex.split(v)
            got = shlex.split(command)
        except ValueError:
            return False
        return bool(want) and got[:len(want)] == want
    return False


def evaluate(data, command):
    """Return (decision, rule, class, auth_ref, note, expires). Deny beats allow beats ask."""
    active = []
    for r in data.get("rules", []):
        exp = parse_iso(r.get("expires"))
        if exp and now() > exp:
            continue
        active.append(r)
    deny = [r for r in active if r.get("decision") == "deny" and rule_matches(r, command)]
    if deny:
        r = deny[0]
        return ("deny", r.get("id", ""), "destructive", "", r.get("reason") or "denied by policy",
                r.get("expires") or "")
    allow = [r for r in active if r.get("decision") == "allow" and rule_matches(r, command)]
    if allow:
        r = allow[0]
        return ("allow", r.get("id", ""), r.get("class") or "", r.get("auth_ref") or "",
                r.get("reason") or "allowed by engagement policy", r.get("expires") or "")
    ask = [r for r in active if r.get("decision") == "ask" and rule_matches(r, command)]
    if ask:
        r = ask[0]
        return ("ask", r.get("id", ""), "", "", r.get("reason") or "policy asks for explicit approval",
                r.get("expires") or "")
    return ("none", "", "", "", "", "")


def next_id(data):
    n = 1
    used = {r.get("id") for r in data.get("rules", [])}
    while f"r{n}" in used:
        n += 1
    return f"r{n}"


def do_add(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    if args.decision not in ("allow", "ask", "deny"):
        sys.exit("--decision must be allow, ask or deny")
    if args.type not in ("argv_prefix", "regex", "string"):
        sys.exit("--type must be argv_prefix, regex or string")
    if not (args.value or "").strip():
        sys.exit("--value is required")
    if args.expires and parse_iso(args.expires) is None:
        sys.exit("--expires must be ISO-8601 UTC")
    data = load(guard)
    rid = args.id or next_id(data)
    rule = {
        "id": rid,
        "decision": args.decision,
        "match": {"type": args.type, "value": args.value},
        "reason": args.reason or "",
        "approved_by": args.by or os.environ.get("KRATOS_OPERATOR") or "operator",
        "created": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires": (parse_iso(args.expires).strftime("%Y-%m-%dT%H:%M:%SZ") if args.expires else None),
    }
    if args.klass:
        rule["class"] = args.klass
    if args.auth_ref:
        rule["auth_ref"] = args.auth_ref
    data["rules"] = [r for r in data.get("rules", []) if r.get("id") != rid] + [rule]
    save(guard, data)
    ledger_append(eng, {"ts": now().strftime("%Y-%m-%dT%H:%M:%SZ"), "event": "guard_rule",
                        "id": rid, "decision": args.decision, "type": args.type,
                        "value": args.value})
    print(f"{args.decision.upper():5} {rid}  {args.type}:{args.value}"
          + (f"  (expires {rule['expires']})" if rule["expires"] else ""))
    return 0


def do_list(args):
    slug, _, guard = resolve(args.root, args.engagement)
    data = load(guard)
    rules = data.get("rules", [])
    if not rules:
        print(f"no policy rules for {slug}")
        return 0
    for r in rules:
        m = r.get("match") or {}
        print(f"{r.get('id'):4} {r.get('decision',''):5} {m.get('type','')}:{m.get('value','')}"
              + (f"  expires {r['expires']}" if r.get("expires") else "")
              + (f"  class={r['class']}" if r.get("class") else "")
              + (f"  - {r['reason']}" if r.get("reason") else ""))
    return 0


def do_remove(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    data = load(guard)
    before = len(data.get("rules", []))
    data["rules"] = [r for r in data.get("rules", []) if r.get("id") != args.id]
    if len(data["rules"]) == before:
        sys.exit(f"no rule {args.id}")
    save(guard, data)
    ledger_append(eng, {"ts": now().strftime("%Y-%m-%dT%H:%M:%SZ"), "event": "guard_remove",
                        "id": args.id})
    print(f"removed {args.id}")
    return 0


def do_eval(args):
    slug, _, guard = resolve(args.root, args.engagement)
    if not (guard / "guard.json").is_file():
        print("none|||||")
        return 0
    data = load(guard)
    decision, rid, klass, auth_ref, note, expires = evaluate(data, args.cmd_text)
    # six fields, note fifth (may contain spaces; pipes replaced), expires sixth
    print("|".join([decision, rid, klass, auth_ref, note.replace("|", "/"), expires.replace("|", "/")]))
    return 9 if decision == "deny" else 0


def ledger_event(eng, event, **fields):
    rec = {"ts": now().strftime("%Y-%m-%dT%H:%M:%SZ"), "event": event}
    rec.update(fields)
    ledger_append(eng, rec)


def do_turbo(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    marker = guard / "turbo"
    if args.state == "on":
        guard.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({
            "engagement": slug, "on": True, "since": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "by": args.by or os.environ.get("KRATOS_OPERATOR") or "operator",
            "note": args.note or "",
        }) + "\n", encoding="utf-8")
        ledger_event(eng, "turbo_flip", slug=slug, previous="off", **{"new": "on"},
                     note=args.note or "")
        print(f"TURBO ON  {slug}  destructive-but-reversible commands are auto-accepted (deny still wins; "
              f"irreversible never auto-accepted)")
    else:
        existed = marker.exists()
        if existed:
            marker.unlink()
        ledger_event(eng, "turbo_flip", slug=slug, previous="on" if existed else "off",
                     **{"new": "off"}, note=args.note or "")
        print(f"TURBO OFF {slug}  {'marker removed' if existed else 'was already off'}")
    return 0


def do_target_gate(args):
    slug, eng, guard = resolve(args.root, args.engagement)
    marker = guard / "target_gate_off"
    if args.state == "off":
        guard.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({
            "engagement": slug, "target_gate": False, "at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "by": args.by or os.environ.get("KRATOS_OPERATOR") or "operator",
            "note": args.note or "",
        }) + "\n", encoding="utf-8")
        ledger_event(eng, "target_gate_flip", slug=slug, previous="on", **{"new": "off"},
                     note=args.note or "")
        print(f"TARGET GATE OFF  {slug}  the wrapper's declared-target pre-check is skipped; "
              f"the nftables allowlist still governs")
    else:
        existed = marker.exists()
        if existed:
            marker.unlink()
        ledger_event(eng, "target_gate_flip", slug=slug, previous="off" if existed else "on",
                     **{"new": "on"}, note=args.note or "")
        print(f"TARGET GATE ON   {slug}  declared targets are validated against the approved scope "
              f"({'marker removed' if existed else 'was already on'})")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Engagement interception policy (allow/ask/deny rules).")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("add", "list", "remove", "eval"):
        p = sub.add_parser(name)
        p.add_argument("--engagement", "-e")
        p.add_argument("--root", type=Path, default=ROOT)
        if name == "add":
            p.add_argument("--decision", required=True)
            p.add_argument("--type", required=True)
            p.add_argument("--value", required=True)
            p.add_argument("--reason")
            p.add_argument("--expires")
            p.add_argument("--class", dest="klass")
            p.add_argument("--auth-ref")
            p.add_argument("--id")
            p.add_argument("--by")
        if name == "remove":
            p.add_argument("--id", required=True)
        if name == "eval":
            p.add_argument("--command", dest="cmd_text", required=True)
    for name in ("turbo", "target-gate"):
        p = sub.add_parser(name)
        p.add_argument("state", choices=["on", "off"])
        p.add_argument("--engagement", "-e")
        p.add_argument("--root", type=Path, default=ROOT)
        p.add_argument("--note")
        p.add_argument("--by")
    args = ap.parse_args()
    if args.command == "turbo":
        return do_turbo(args)
    if args.command == "target-gate":
        return do_target_gate(args)
    return {"add": do_add, "list": do_list, "remove": do_remove, "eval": do_eval}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
