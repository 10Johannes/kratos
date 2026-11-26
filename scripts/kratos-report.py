#!/usr/bin/env python3
"""kratos-report -- assemble the engagement report from the artifacts on disk.

The OpenCode plugin already had a report tool; Freebuff and Cline users had none,
and the deliverable is not a harness feature. This reads what the engagement
actually contains and writes Markdown. It invents nothing: a missing section is
stated as missing.

Usage:
  python scripts/kratos-report.py [--engagement <slug>] [--title "..."]
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGAGEMENTS = ROOT / ".pentest" / "engagement"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kratos_cvss as cvss  # noqa: E402  (path is set up first)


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


def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return default


FINDING_HEAD = re.compile(r"^## F-\d+\b", re.M)
OTHER_H2 = re.compile(r"^(## (?!F-\d+\b).*)$", re.M)


def demote(text):
    """Push every heading down one level so it nests under the report's `##` section."""
    return "\n".join(("#" + line) if re.match(r"^#{1,5} ", line) else line
                     for line in text.splitlines())


def split_findings_md(md):
    """Split findings.md into (finding entries, observation sections).

    findings.md carries an H1 and free-form front matter, then one `## F-<n>` block per
    finding, then optional `##` sections that are notes rather than findings. The report
    has its own `## Findings` heading, so the entries are re-nested and the notes are
    moved to their own section instead of being presented as findings.
    """
    first = FINDING_HEAD.search(md)
    if not first:
        # No findings: keep the notes but drop the H1 and any front matter above the first H2.
        body = re.search(r"^## ", md, flags=re.M)
        return "", (md[body.start():].strip() if body else "")
    body = md[first.start():]
    parts = OTHER_H2.split(body)
    entries = parts[0].strip()
    notes = []
    for heading, content in zip(parts[1::2], parts[2::2]):
        notes.append((heading + "\n" + content).strip())
    return entries, "\n\n".join(notes)


def build(slug, title=None):
    eng = ENGAGEMENTS / slug
    if not eng.is_dir():
        raise SystemExit(f"engagement not found: {slug}")

    meta = read_json(eng / "metadata.json", {})
    findings_md = (eng / "findings.md").read_text(encoding="utf-8-sig", errors="replace") \
        if (eng / "findings.md").is_file() else ""
    state = read_json(eng / "findings.json", {"findings": []})
    sessions = read_json(eng / "sessions.json", {"sessions": []}).get("sessions", [])

    evidence_root = eng / "evidence"
    evidence = sorted(p.name for p in evidence_root.iterdir() if p.is_dir()) \
        if evidence_root.is_dir() else []

    runs = 0
    ledger = eng / "ledger.jsonl"
    if ledger.is_file():
        for line in ledger.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            try:
                if json.loads(line).get("event") == "exec":
                    runs += 1
            except json.JSONDecodeError:
                continue

    untested = []
    tool_hits = []
    db_path = eng / "graph.db"
    if db_path.is_file():
        import sqlite3
        db = None
        try:
            db = sqlite3.connect(db_path)
            untested = [f"{k}:{v}" for k, v in
                        db.execute("SELECT kind, value FROM scope WHERE tested=0 ORDER BY value")]
        except sqlite3.Error:
            untested = []
        # Separate block: a graph.db built before tool_findings existed must not also cost us the
        # scope coverage list.
        try:
            # Recorded by the state build from scanner output. Unreviewed by definition: they are
            # not findings.md entries and must never be presented as triaged results.
            tool_hits = [tuple(r) for r in db.execute(
                "SELECT tool, severity, template, matched_at FROM tool_findings"
                " ORDER BY CASE LOWER(severity)"
                "   WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2"
                "   WHEN 'low' THEN 3 ELSE 4 END, template")]
        except sqlite3.Error:
            tool_hits = []
        finally:
            if db is not None:
                db.close()

    findings_section, notes_section = split_findings_md(findings_md)

    # Severity is a free-text label in findings.md, so an unrecognised word ("Severe", "Moderate")
    # must still be counted: dropping it made the executive summary contradict the findings list.
    counts = {}
    for f in state.get("findings", []):
        sev = str(f.get("severity") or "unrated").strip().lower()
        if sev in ("informational", "info"):
            sev = "info"
        counts[sev] = counts.get(sev, 0) + 1

    total = sum(counts.values())
    SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
    ordered = ([k for k in SEVERITY_ORDER if counts.get(k)]
               + sorted(k for k in counts if k not in SEVERITY_ORDER))

    # Every stated CVSS score is checked against the score its vector actually produces.
    cvss_checked = 0
    cvss_problems = []
    for f in state.get("findings", []):
        computed, stated, problem = cvss.check(str(f.get("cvss") or ""))
        if computed is not None or stated is not None:
            cvss_checked += 1
        if problem:
            cvss_problems.append((f.get("id"), problem))

    if total == 0 and findings_section:
        # findings.json is written by `kratos-state.py build`; if the operator wrote findings.md
        # and ran only the report, counting from state would announce "no findings" above a list
        # of findings. Fall back to the markdown entries themselves.
        for m in re.finditer(r"^## F-\d+\s+.+?\s+[--\u2013\u2014]{1,2}\s+(\S+)\s*$", findings_section, re.M):
            sev = m.group(1).strip().lower()
            if sev in ("informational", "info"):
                sev = "info"
            counts[sev] = counts.get(sev, 0) + 1
        total = sum(counts.values())
        ordered = ([k for k in SEVERITY_ORDER if counts.get(k)]
                   + sorted(k for k in counts if k not in SEVERITY_ORDER))

    # Status breakdown: a finding closed by a retest must not read as an open result.
    status_counts = {}
    for f in state.get("findings", []):
        st = str(f.get("status") or "open").lower()
        status_counts[st] = status_counts.get(st, 0) + 1
    status_note = ""
    if total and (len(status_counts) > 1 or "open" not in status_counts):
        status_note = " (" + ", ".join(f"{k} {v}" for k, v in sorted(status_counts.items())) + ")"

    head = title or f"Engagement Report - {meta.get('target', slug)}"
    lines = [
        f"# {head}",
        "",
        f"- Engagement: `{meta.get('engagement_id', 'n/a')}`",
        f"- Target: `{meta.get('target', slug)}`",
        f"- Intensity: {meta.get('intensity', 'n/a')}",
        f"- Generated: {now()}",
        f"- Commands executed: {runs}",
        "",
        "## Executive summary",
        "",
        (f"{total} finding(s): "
         + ", ".join(f"{k} {counts[k]}" for k in ordered) + status_note) if total else
        "No findings recorded in `findings.md`.",
        "",
        "## Findings",
        "",
        demote(findings_section) or "_No findings recorded._",
        "",
    ]

    if notes_section:
        lines += ["## Observations and notes", "", demote(notes_section), ""]

    retested = [f for f in state.get("findings", []) if f.get("retests")]
    if retested:
        lines += [
            "## Retest status",
            "",
            "Latest verdict per finding. `reproduced` keeps a finding open, `fixed` closes it,",
            "`inconclusive` changes nothing.",
            "",
        ]
        for f in retested:
            last = f["retests"][-1]
            note = f" — {last['note']}" if last.get("note") else ""
            lines.append(f"- `{f.get('id')}` **{last.get('verdict')}** ({last.get('ts')}) "
                         f"-> status `{f.get('status')}`{note}")
        lines.append("")

    if cvss_checked:
        lines += ["## CVSS consistency", ""]
        if cvss_problems:
            lines += ["Stated scores that do not follow from their vector (base score, v3.1):", ""]
            lines += [f"- `{fid}`: {problem}" for fid, problem in cvss_problems]
        else:
            lines.append(f"{cvss_checked} vector(s) checked: every stated score matches its "
                         f"computed base score.")
        lines.append("")

    if tool_hits:
        lines += [
            "## Tool detections (unreviewed)",
            "",
            "Structured scanner output recorded by the state build. None of these are in",
            "`findings.md` and none have been triaged — they are leads, not confirmed findings.",
            "",
        ]
        for tool, severity, template, matched in tool_hits:
            lines.append(f"- `{severity or 'unknown'}` {tool} `{template}` — {matched}")
        lines.append("")

    lines += [
        "## Evidence index",
        "",
        "\n".join(f"- `evidence/{e}/`" for e in evidence) if evidence else "_No evidence packages recorded._",
        "",
        "## Coverage gaps",
        "",
        "\n".join(f"- untested: `{u}`" for u in untested) if untested else
        "_Scope fully observed, or no graph.db yet (run `kratos.ps1 state`)._",
        "",
    ]

    if sessions:
        lines += ["## C2 sessions", ""]
        for s in sessions:
            teardown = s.get("teardown") or {}
            flags = ", ".join(k for k in ("killed", "removed", "verified") if teardown.get(k)) or "none"
            lines.append(f"- `{s.get('id')}` {s.get('tool')} -> {s.get('target')}: "
                         f"**{s.get('status')}** (teardown: {flags})")
        lines.append("")

    if any("log-lines.txt" in str(p.name) for p in evidence_root.rglob("*")) if evidence_root.is_dir() else False:
        lines += ["## Client action required",
                  "",
                  "Log-injection evidence was recorded with injected entries deliberately left in place. "
                  "Purge the lines listed in the `log-lines.txt` files after review.",
                  ""]

    lines += ["---",
              "Generated by Kratos. Proof-first: findings are proven with benign markers by default; "
              "continuation beyond the marker is recorded with blast radius and evidence."]

    out_dir = eng / "report"
    out_dir.mkdir(exist_ok=True)
    stamp = now().replace(":", "").replace("-", "")
    out = out_dir / f"report-{stamp}.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return out, total, len(evidence), runs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--title", default=None)
    args = ap.parse_args()
    slug = engagement_slug(args.engagement)
    if not slug:
        raise SystemExit("no engagement: set KRATOS_ENGAGEMENT or pass --engagement")
    out, total, evidence, runs = build(slug, args.title)
    print(f"report written: {out}")
    print(f"  findings: {total}  evidence packages: {evidence}  commands: {runs}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
