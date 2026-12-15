#!/usr/bin/env python3
"""check-intel -- how old is the intel layer?

`intel/cve-families.json` carries an `as_of` date and decays: a probe built on a
six-month-old family list is a claim about the past. The handoff said "refresh monthly"
and nothing checked it.

  python scripts/check-intel.py [--max-age 30] [--fail-age 90] [--quiet]

Prints one line per intel file. Exit 0 when every date is within --fail-age, 1 when one
is past it or unparseable (so the status command can surface it).

Usage in the status path: `python scripts/check-intel.py --quiet` prints only problems.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INTEL = ROOT / "intel"
PLAYBOOKS = ROOT / "playbooks"


def _frontmatter_date(text: str):
    """Read last_reviewed from a playbook frontmatter block."""
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    if end == -1:
        return None
    for line in text[3:end].splitlines():
        m = re.match(r"^last_reviewed:\s*[\"']?(\d{4}-\d{2}-\d{2})[\"']?\s*$", line.strip())
        if m:
            return m.group(1)
    return None


def age(stamp: str) -> int | None:
    try:
        return (date.today() - date.fromisoformat(str(stamp)[:10])).days
    except (ValueError, TypeError):
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Kratos intel freshness")
    ap.add_argument("--max-age", type=int, default=30)
    ap.add_argument("--fail-age", type=int, default=90)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--playbooks", default=str(PLAYBOOKS),
                    help="playbooks directory to check for stale last_reviewed dates")
    args = ap.parse_args()

    if not INTEL.is_dir():
        print("no intel/ directory")
        return 1

    problems = 0
    rows = []
    for path in sorted(INTEL.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            rows.append((path.name, None, f"unreadable ({exc})", "fail"))
            problems += 1
            continue
        meta = data.get("_meta") or {}
        if meta.get("decay") is False:
            # static reference data (e.g. scanner-flags.json) does not age
            rows.append((path.name, 0, "static (no decay)", "ok"))
            continue
        stamp = meta.get("updated")
        days = age(stamp) if stamp else None
        if days is None:
            rows.append((path.name, None, "no _meta.updated date", "fail"))
            problems += 1
        elif days > args.fail_age:
            rows.append((path.name, days, f"past refresh ({days}d > {args.max_age}d)", "fail"))
            problems += 1
        elif days > args.max_age:
            rows.append((path.name, days, f"stale ({days}d > {args.max_age}d) - refresh before use", "warn"))
        else:
            rows.append((path.name, days, "fresh", "ok"))

    # Playbook staleness: last_reviewed older than --max-age warns, older than --fail-age fails.
    pb_dir = Path(args.playbooks)
    if pb_dir.is_dir():
        for skill in sorted(pb_dir.glob("*/*/SKILL.md")):
            try:
                text = skill.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            stamp = _frontmatter_date(text)
            days = age(stamp) if stamp else None
            label = f"playbook/{skill.parent.name}"
            if days is None:
                rows.append((label, None, "no last_reviewed date", "fail"))
                problems += 1
            elif days > args.fail_age:
                rows.append((label, days, f"past review ({days}d > {args.max_age}d) - review playbook", "fail"))
                problems += 1
            elif days > args.max_age:
                rows.append((label, days, f"stale ({days}d > {args.max_age}d) - review playbook", "warn"))
            else:
                rows.append((label, days, "fresh", "ok"))

    if not args.quiet or problems:
        for name, days, note, level in rows:
            shown = f"{days}d" if days is not None else "?"
            print(f"  {level:<4} {name:<36} {shown:<6} {note}")
        if not rows:
            print("  fail no intel files found")
            problems += 1

    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
