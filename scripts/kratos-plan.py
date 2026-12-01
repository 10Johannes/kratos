#!/usr/bin/env python3
"""kratos-plan -- per-asset probe order from what recon already found.

`coverage` lists in-scope entries nothing has touched. This turns that plus the
asset graph and the intel correlations into the next actions, in the order the
exploit-chain playbook asks for: credential-free recon first, then configuration
checks, then technology-specific classes, then CVE families.

  python scripts/kratos-plan.py [--engagement <slug>] [--write] [--max-age 30]

Without --write the plan goes to stdout. With --write it is also saved to
`plan.md` in the engagement directory (a report artifact, not a finding).

Exit codes: 0 ok, 1 usage/engagement error, 2 nothing to plan.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import date, datetime, timezone
from pathlib import Path

SERVICE_RE = re.compile(r"^(?P<host>[^:]+):(?P<port>\d+)/(?P<proto>\w+)(?:\s+(?P<detail>.*))?$")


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


def load_json(path: Path, default):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError:
        print(f"warning: {path.name} is not valid JSON - ignored", file=sys.stderr)
        return default


def read_scope(eng: Path) -> list[tuple[str, str]]:
    f = eng / "scope.txt"
    out = []
    if not f.is_file():
        return out
    for raw in f.read_text(encoding="utf-8-sig").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("!"):
            continue
        kind, _, value = line.partition(":")
        if value:
            out.append((kind.strip().lower(), value.strip()))
    return out


def read_graph(eng: Path):
    """(services, tested_scope, detections) or (None, ...) when no graph exists yet."""
    db_path = eng / "graph.db"
    if not db_path.is_file():
        return None, {}, []
    try:
        db = sqlite3.connect(db_path)
        services = [row[0] for row in db.execute(
            "SELECT value FROM assets WHERE kind='service' ORDER BY value")]
        tested = {f"{k}:{v}": t for k, v, t in
                  db.execute("SELECT kind, value, tested FROM scope")}
        detections = db.execute(
            "SELECT tool, template, severity, host, matched_at FROM tool_findings").fetchall()
        db.close()
        return services, tested, detections
    except sqlite3.Error:
        return None, {}, []


def age_days(stamp: str) -> int | None:
    try:
        return (date.today() - date.fromisoformat(str(stamp)[:10])).days
    except (ValueError, TypeError):
        return None


def plan(eng: Path, max_age: int) -> int:
    root = eng.parent.parent.parent
    scope = read_scope(eng)
    services, tested, detections = read_graph(eng)
    if services is None:
        print("no graph.db yet - run: kratos-state.py build (or .\\kratos.ps1 state)")
        if not scope:
            return 2
        services, tested = [], {}

    ports = {int(r["port"]): r for r in
             load_json(root / "intel" / "port-correlations.json", {}).get("ports", [])}
    techs = load_json(root / "intel" / "tech-correlations.json", {}).get("technologies", [])
    families = load_json(root / "intel" / "cve-families.json", {})
    fam_rows = families.get("families", [])

    lines: list[str] = []
    add = lines.append
    add(f"# Plan - {eng.name}")
    add("")
    add(f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}. "
        f"Scope entries: {len(scope)}. Services known: {len(services)}.")
    cve_stamp = (families.get("_meta") or {}).get("updated")
    if cve_stamp:
        age = age_days(cve_stamp)
        flag = ""
        if age is not None and age > max_age:
            flag = f"  **STALE by {age - max_age}d - refresh before any CVE-family probe**"
        add(f"CVE intel as of {cve_stamp}{flag}. Port/tech correlations as of "
            f"{(load_json(root / 'intel' / 'port-correlations.json', {}).get('_meta') or {}).get('updated', '?')}.")
    add("")

    untested = [f"{k}:{v}" for k, v in scope
                if not tested.get(f"{k}:{v}")]
    add("## Coverage gaps")
    if untested:
        add(f"{len(untested)} in-scope entr{'y' if len(untested) == 1 else 'ies'} never observed:")
        for entry in untested:
            add(f"- `{entry}` - start with `recon-web` (or `recon-network` for a CIDR) before anything else")
    else:
        add("None - every scope entry has been observed at least once.")
    add("")

    by_host: dict[str, list[tuple[int, str]]] = {}
    for value in services:
        m = SERVICE_RE.match(value)
        if not m:
            continue
        by_host.setdefault(m.group("host"), []).append(
            (int(m.group("port")), m.group("detail") or ""))

    add("## Per-asset probe order")
    add("")
    add("Order is deliberate: credential-free observation first, then configuration, then")
    add("technology classes, then CVE families (lab replica only where noted).")
    add("")
    if not by_host:
        add("No services in the graph yet. Run `recon-web`/`recon-network` and rebuild state.")
    for host in sorted(by_host):
        add(f"### {host}")
        add("")
        rows = sorted(by_host[host])
        step = 1
        add(f"{step}. `recon-web` against https://{host}/ - tech, headers, TLS, robots, WAF")
        step += 1
        for port, detail in rows:
            corr = ports.get(port)
            if corr:
                checks = ", ".join(corr.get("checks", []))
                add(f"{step}. port {port} ({corr.get('service')}) - {checks} "
                    f"- `{corr.get('playbook')}`")
                step += 1
        blob = " ".join(f"{port} {detail}" for port, detail in rows).lower()
        for tech in techs:
            name = str(tech.get("tech", "")).lower()
            if name and name in blob:
                checks = ", ".join(tech.get("checks", []))
                add(f"{step}. {name} detected - {checks} - `{tech.get('playbook')}`")
                step += 1
        for fam in fam_rows:
            product = str(fam.get("product", "")).lower()
            if product and product in blob:
                add(f"{step}. CVE family `{fam.get('id')}` ({fam.get('severity')}): "
                    f"{fam.get('summary')}")
                add(f"     detection: {fam.get('detection')}")
                if "lab replica only" in str(fam.get("exploit_safety", "")):
                    add("     **exploitation: lab replica only - a live attempt is out of bounds**")
                add(f"     playbook: `vuln-shell-cves`")
                step += 1
        if step == 2:
            add("2. no port or technology correlation matched - fingerprint before choosing a class")
        add("")

    if detections:
        add("## Unreviewed tool detections")
        add("")
        for tool, template, severity, host, matched in detections[:40]:
            add(f"- [{severity or 'unknown'}] {tool} {template} - {matched or host}")
        add("")
        add("Triage each into findings.md or discard it with a reason. A scanner hit is not a finding.")
        add("")

    text = "\n".join(lines).rstrip() + "\n"
    print(text)
    if getattr(plan, "write", False):
        (eng / "plan.md").write_text(text, encoding="utf-8")
        print(f"wrote {eng / 'plan.md'}", file=sys.stderr)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Kratos per-asset probe planner")
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--max-age", type=int, default=30)
    args = ap.parse_args()
    eng = find_engagement(Path(args.root), args.engagement)
    plan.write = args.write
    return plan(eng, args.max_age)


if __name__ == "__main__":
    sys.exit(main())
