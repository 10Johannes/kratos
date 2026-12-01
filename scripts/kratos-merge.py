#!/usr/bin/env python3
"""kratos-merge -- find the same bug filed once per host.

One class on twenty hosts is either twenty findings that swamp the severity table or
one finding with a host list. Nothing decided which, so the report inherited the
operator's copy-paste. This groups findings.json by (class, normalised title, CVSS) and
shows what would merge, with the ids to keep.

It never edits findings.json or findings.md: the operator decides, and the report keeps
rendering what the operator wrote.

  python scripts/kratos-merge.py [--engagement <slug>] [--write] [--min 2]

Exit codes: 0 ok (groups may be empty), 1 error, 2 no findings.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

SITE_SUFFIX_RE = re.compile(r"\s+(?:on|at|in)\s+[\w.-]+$", re.I)


def find_engagement(root: Path, slug: str | None) -> Path:
    base = root / ".pentest" / "engagement"
    slug = slug or os.environ.get("KRATOS_ENGAGEMENT") or None
    if slug:
        d = base / slug
        if not d.is_dir():
            sys.exit(f"engagement not found: {d}")
        return d
    dirs = []
    if base.is_dir():
        for p in base.iterdir():
            try:
                if p.is_dir():
                    dirs.append(p)
            except OSError:
                continue
        dirs.sort()
    if len(dirs) == 1:
        return dirs[0]
    if not dirs:
        sys.exit("no engagement found - run engagement-start first")
    sys.exit("multiple engagements - pass --engagement <slug>")


def normalise(text: str) -> str:
    text = SITE_SUFFIX_RE.sub("", str(text or ""))
    text = re.sub(r"https?://\S+", " ", text)
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def main() -> int:
    ap = argparse.ArgumentParser(description="Kratos duplicate finding grouper")
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--min", type=int, default=2)
    args = ap.parse_args()

    eng = find_engagement(Path(args.root), args.engagement)
    path = eng / "findings.json"
    if not path.is_file():
        print("no findings.json yet - run: kratos-state.py build")
        return 2
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        sys.exit(f"findings.json is not valid JSON: {exc}")
    findings = [f for f in data.get("findings", []) if isinstance(f, dict)]
    if not findings:
        print("no findings recorded")
        return 2

    groups: dict[tuple, list[dict]] = defaultdict(list)
    for f in findings:
        key = (normalise(f.get("class")), normalise(f.get("title")), str(f.get("cvss") or ""))
        groups[key].append(f)

    dupes = {k: v for k, v in groups.items() if len(v) >= args.min}
    out = [f"# Duplicate findings - {eng.name}", ""]
    if not dupes:
        out.append(f"No duplicate groups (minimum {args.min}) across {len(findings)} findings.")
    else:
        out.append(f"{len(dupes)} group(s) across {len(findings)} findings. "
                   "One finding with a host list reads better than the same entry repeated.")
        out.append("")
        for (cls, title, cvss), rows in sorted(dupes.items()):
            ids = ", ".join(str(r.get("id")) for r in rows)
            assets = sorted({str(r.get("asset") or "(no asset)") for r in rows})
            out.append(f"## {rows[0].get('title')}  ({len(rows)} findings)")
            out.append("")
            out.append(f"- ids: {ids}")
            out.append(f"- class: {cls or '(none)'} | CVSS: {cvss or '(none)'}")
            out.append(f"- assets: {', '.join(assets)}")
            out.append(f"- keep: {rows[0].get('id')} (add the other targets to its `Target:` line, "
                       "then withdraw the rest from findings.md so state prunes them)")
            out.append("")

    text = "\n".join(out).rstrip() + "\n"
    print(text)
    if args.write:
        (eng / "duplicates.md").write_text(text, encoding="utf-8")
        print(f"wrote {eng / 'duplicates.md'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
