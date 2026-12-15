#!/usr/bin/env python3
"""coverage-report - generate coverage.md.

Default mode: playbook taxonomy coverage from frontmatter tags — per-domain counts,
technique indexes, risk spread (repo-level coverage.md).

Engagement mode (`--engagement <slug>` [--write]): per-asset linkage coverage from
graph.db anchors — observation flag plus linked intents, facts and findings, written
to `.pentest/engagement/<slug>/coverage.md` (4.2).
"""

import argparse
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOKS = ROOT / "playbooks"
OUT = ROOT / "coverage.md"


def parse_frontmatter(text: str) -> dict:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    meta = {}
    for line in text[3:end].splitlines():
        m = re.match(r"^([A-Za-z_][\w-]*):\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).strip()
        if val.startswith("[") and val.endswith("]"):
            meta[key] = [v.strip().strip("'\"") for v in val[1:-1].split(",") if v.strip()]
        else:
            meta[key] = val.strip("'\"")
    return meta


def main() -> int:
    ap = argparse.ArgumentParser(description="Kratos coverage report")
    ap.add_argument("--engagement", default=None,
                    help="engagement slug: emit per-asset linkage coverage instead of the playbook matrix")
    ap.add_argument("--write", action="store_true",
                    help="engagement mode: write coverage.md in the engagement directory")
    args = ap.parse_args()
    if args.engagement or args.write:
        cmd = [sys.executable, str(ROOT / "scripts" / "kratos-state.py"), "coverage", "--write"]
        if args.engagement:
            cmd += ["--engagement", args.engagement]
        return subprocess.call(cmd)
    if not PLAYBOOKS.exists():
        print(f"coverage-report: playbooks dir not found: {PLAYBOOKS}")
        return 2

    rows = []
    for domain_dir in sorted(p for p in PLAYBOOKS.iterdir() if p.is_dir()):
        for pb in sorted(p for p in domain_dir.iterdir() if p.is_dir()):
            skill = pb / "SKILL.md"
            if not skill.exists():
                continue
            meta = parse_frontmatter(skill.read_text(encoding="utf-8"))
            attack = meta.get("attack") or []
            wstg = meta.get("wstg") or []
            rows.append((domain_dir.name, pb.name, attack, wstg, meta.get("risk", "")))

    by_domain = defaultdict(list)
    for r in rows:
        by_domain[r[0]].append(r)

    lines = [
        "# Kratos Coverage Matrix",
        "",
        f"Generated from **{len(rows)} playbooks**. Regenerate with `scripts/coverage-report.ps1`.",
        "",
        "| Domain | Playbooks | ATT&CK techniques | WSTG tests |",
        "|---|---|---|---|",
    ]
    total_atk, total_wstg = set(), set()
    for domain in sorted(by_domain):
        ps = by_domain[domain]
        atk = sorted({t for r in ps for t in r[2]})
        wstg = sorted({t for r in ps for t in r[3]})
        total_atk.update(atk)
        total_wstg.update(wstg)
        lines.append(f"| {domain} | {len(ps)} | {len(atk)} | {len(wstg)} |")
    lines += [
        f"| **total** | **{len(rows)}** | **{len(total_atk)}** | **{len(total_wstg)}** |",
    ]

    tech = defaultdict(list)
    for r in rows:
        for t in r[2]:
            tech[t].append(f"{r[0]}/{r[1]}")
    lines += ["", "## ATT&CK technique index", ""]
    for t in sorted(tech):
        lines.append(f"- `{t}` — " + ", ".join(sorted(tech[t])))

    wstg_idx = defaultdict(list)
    for r in rows:
        for t in r[3]:
            wstg_idx[t].append(f"{r[0]}/{r[1]}")
    lines += ["", "## OWASP WSTG index", ""]
    for t in sorted(wstg_idx):
        lines.append(f"- `{t}` — " + ", ".join(sorted(wstg_idx[t])))

    risk = defaultdict(int)
    for r in rows:
        risk[r[4] or "unset"] += 1
    lines += ["", "## Risk distribution", ""]
    for k in sorted(risk):
        lines.append(f"- {k}: {risk[k]}")

    lines += [
        "",
        "_ATT&CK and WSTG identifiers are used as taxonomy labels; no third-party text is reproduced._",
        "",
    ]

    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(
        f"coverage.md written: {len(rows)} playbooks, "
        f"{len(total_atk)} ATT&CK techniques, {len(total_wstg)} WSTG tests"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
