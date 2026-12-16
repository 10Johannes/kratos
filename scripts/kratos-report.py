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
import kratos_criticality as crit  # noqa: E402


PLAYBOOKS = Path(__file__).resolve().parent.parent / "playbooks"


def playbook_metadata():
    """name -> {domain, dod, limitations} parsed from every playbook's SKILL.md."""
    out = {}
    if not PLAYBOOKS.is_dir():
        return out
    for skill in sorted(PLAYBOOKS.glob("*/*/SKILL.md")):
        name = skill.parent.name
        try:
            text = skill.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue

        def bullets(heading):
            m = re.search(rf"(?ims)^##\s+{heading}\s*\n(.*?)(?=^##\s|\Z)", text)
            if not m:
                return []
            items = []
            for raw in m.group(1).splitlines():
                line = raw.strip()
                if line.startswith("- [ ]"):
                    items.append(line[5:].strip())
                elif line.startswith("- "):
                    items.append(line[2:].strip())
            return items

        out[name] = {
            "domain": skill.parent.parent.name,
            "dod": bullets("Definition of done"),
            "limitations": bullets("Limitations"),
        }
    return out


def used_playbooks(eng, findings_md, state, evidence, names):
    """Playbooks evidenced by log dirs, finding classes or evidence slug prefixes."""
    used = set()
    logs = eng / "logs"
    if logs.is_dir():
        for d in logs.iterdir():
            if d.is_dir() and d.name in names:
                used.add(d.name)
    for m in re.finditer(r"(?im)^[-\t ]*Class:\s*(.+)$", findings_md):
        for tok in re.findall(r"[a-z0-9][a-z0-9-]+", m.group(1).lower()):
            if tok in names:
                used.add(tok)
    for f in state.get("findings", []):
        if not isinstance(f, dict):
            continue
        for key in ("class", "playbook"):
            for tok in re.findall(r"[a-z0-9][a-z0-9-]+", str(f.get(key) or "").lower()):
                if tok in names:
                    used.add(tok)
    by_len = sorted(names, key=len, reverse=True)
    for e in evidence:
        low = e.lower()
        if low in names:
            used.add(low)
            continue
        for name in by_len:
            if low.startswith(name + "-") or (name + "-") in low:
                used.add(name)
                break
    return sorted(used)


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


# `F-` blocks are findings, `C-` blocks are exploit chains. Both are entries; anything else under
# `##` is a note. `C-` used to land in the notes bucket, so a chain would have been rendered as an
# observation and never counted.
ENTRY_H2 = re.compile(r"^## ", re.M)
CHAIN_BLOCK_RE = re.compile(r"^## (C-\d+)\b", re.M)
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
HELD_RUNGS = ("e0", "e0-negative")


def demote(text):
    """Push every heading down one level so it nests under the report's `##` section."""
    return "\n".join(("#" + line) if re.match(r"^#{1,5} ", line) else line
                     for line in text.splitlines())


def split_findings_md(md):
    """Split findings.md into (finding entries, chain entries, observation sections).

    findings.md carries an H1 and free-form front matter, then one `## F-<n>` or `## C-<n>` block
    per entry, then optional `##` sections that are notes rather than entries. Each kind goes to
    its own report section, and the notes are moved out instead of being presented as findings.
    """
    chunks = ENTRY_H2.split(md)
    if len(chunks) < 2:
        return "", "", ""
    findings, chains, notes = [], [], []
    for chunk in chunks[1:]:
        block = "## " + chunk
        if re.match(r"F-\d+\b", chunk):
            findings.append(block)
        elif re.match(r"C-\d+\b", chunk):
            chains.append(block)
        else:
            notes.append(block)
    return ("\n\n".join(findings).strip(), "\n\n".join(chains).strip(),
            "\n\n".join(notes).strip())


def block_index(section, pattern):
    """id -> markdown block, so a chain's narrative sits next to its constituents table."""
    matches = list(pattern.finditer(section))
    out = {}
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(section)
        out[m.group(1)] = section[m.start():end].strip()
    return out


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
    scope_total = 0
    scope_tested = 0
    # Distinguishes "the graph says nothing is untested" from "there is no graph". Without this the
    # empty list above printed the same text either way, and a scope that had genuinely been covered
    # read as unrecorded.
    coverage_known = False
    tool_hits = []
    db_path = eng / "graph.db"
    if db_path.is_file():
        import sqlite3
        db = None
        try:
            db = sqlite3.connect(db_path)
            untested = [f"{k}:{v}" for k, v in
                        db.execute("SELECT kind, value FROM scope WHERE tested=0 ORDER BY value")]
            row = db.execute("SELECT COUNT(*), COALESCE(SUM(tested), 0) FROM scope").fetchone()
            scope_total, scope_tested = int(row[0] or 0), int(row[1] or 0)
            coverage_known = True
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

    f_section, c_section, notes_section = split_findings_md(findings_md)
    chain_blocks = block_index(c_section, CHAIN_BLOCK_RE)
    entry_blocks = block_index(f_section, re.compile(r"^## (F-\d+)\b", re.M))
    entries = state.get("findings", [])

    def _is_chain(entry):
        return str(entry.get("kind") or "") == "chain"

    def _rung(entry):
        return str(entry.get("rung") or "").strip().lower()

    def _sev(entry):
        # Severity is a free-text label, so an unrecognised word ("Severe", "Moderate") must still
        # be counted: dropping it made the summary contradict the findings list.
        sev = str(entry.get("severity") or "unrated").strip().lower()
        return "info" if sev in ("informational", "info") else sev

    chains = [e for e in entries if _is_chain(e)]
    held = [e for e in entries if _rung(e) in HELD_RUNGS]
    held_ids = {str(e.get("id")) for e in held}
    filed_chains = [e for e in chains if _rung(e) not in HELD_RUNGS]
    member_ids = {str(m) for c in filed_chains for m in (c.get("members") or [])}
    primitives = [e for e in entries
                  if not _is_chain(e)
                  and str(e.get("id")) not in held_ids
                  and str(e.get("id")) not in member_ids]

    # Counted = every standalone finding plus every filed chain, once. A chain member is a
    # constituent: counting it again would report one compromise as four findings.
    counted = primitives + filed_chains
    counts = {}
    for f in counted:
        counts[_sev(f)] = counts.get(_sev(f), 0) + 1

    total = len(counted)
    ordered = ([k for k in SEVERITY_ORDER if counts.get(k)]
               + sorted(k for k in counts if k not in SEVERITY_ORDER))

    if total == 0 and (f_section or c_section):
        # findings.json is written by `kratos-state.py build`; if the operator wrote findings.md
        # and ran only the report, counting from state would announce "no findings" above a list
        # of findings. Fall back to the markdown entries themselves.
        md_members = set()
        for m in re.finditer(r"^[-\t ]*Chain:[ \t]*(.+)$", c_section, re.M):
            md_members.update(re.findall(r"[FC]-\d+", m.group(1)))
        for m in re.finditer(r"^## ([FC]-\d+)\s+.+?\s+[--\u2013\u2014]{1,2}\s+(\S+)\s*$",
                             findings_md, re.M):
            if m.group(1) in md_members:
                continue                    # a constituent, not a separate finding
            sev = _sev({"severity": m.group(2)})
            counts[sev] = counts.get(sev, 0) + 1
        total = sum(counts.values())
        ordered = ([k for k in SEVERITY_ORDER if counts.get(k)]
                   + sorted(k for k in counts if k not in SEVERITY_ORDER))

    # Status breakdown: a finding closed by a retest must not read as an open result.
    status_counts = {}
    for f in counted:
        st = str(f.get("status") or "open").lower()
        status_counts[st] = status_counts.get(st, 0) + 1
    status_note = ""
    if total and (len(status_counts) > 1 or "open" not in status_counts):
        status_note = " (" + ", ".join(f"{k} {v}" for k, v in sorted(status_counts.items())) + ")"

    if total:
        mix = []
        if filed_chains:
            mix.append(f"{len(filed_chains)} exploit chain(s)")
        if primitives:
            mix.append(f"{len(primitives)} standalone finding(s)")
        summary_line = ((", ".join(mix) if mix else f"{total} finding(s)")
                        + ": " + ", ".join(f"{k} {counts[k]}" for k in ordered) + status_note)
    else:
        summary_line = "No findings recorded in `findings.md`."

    # ---- Attack chains: the top-line risk, above the finding list (D7).
    chain_lines = []
    if filed_chains:
        def _rank(entry):
            sev = _sev(entry)
            return (SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER),
                    str(entry.get("id")))

        chain_lines += [
            "## Attack chains",
            "",
            "A chain is scored at its final impact. Its members are constituents, listed with the "
            "chain and not counted again in the severity totals.",
            "",
        ]
        unstated = [c for c in filed_chains if not str(c.get("rung") or "").strip()]
        if unstated:
            ids = ", ".join(f"`{c.get('id')}`" for c in unstated)
            verb = "carries" if len(unstated) == 1 else "carry"
            chain_lines += [f"**Promotion unstated:** {ids} {verb} no `Rung:` line, so the ladder "
                            "claim cannot be checked against the evidence.", ""]
        for c in sorted(filed_chains, key=_rank):
            cid = str(c.get("id"))
            block = chain_blocks.get(cid)
            if block:
                chain_lines += [demote(block), ""]
            else:
                chain_lines += [f"### {cid} {c.get('title') or ''} - {c.get('severity') or 'unrated'}",
                                "",
                                "_No `findings.md` block for this chain; `findings.json` is the only "
                                "record. Restore the entry or rebuild state._", ""]
            chain_lines += ["**Constituents**", "",
                            "| Member | Severity | Status | Title |", "|---|---|---|---|"]
            for mid in (c.get("members") or []):
                member = next((e for e in entries if str(e.get("id")) == str(mid)), None)
                if member:
                    chain_lines.append(f"| `{mid}` | {member.get('severity') or '-'} | "
                                       f"{member.get('status') or '-'} | "
                                       f"{member.get('title') or '-'} |")
                else:
                    chain_lines.append(f"| `{mid}` | - | **missing** | not in `findings.md` |")
            chain_lines.append("")
            if c.get("broken_at"):
                chain_lines += [f"**Broken link:** `{c.get('broken_at')}` did not reproduce on "
                                "retest. The chain stands at its highest intact rung; severity is "
                                "unchanged until the entry is re-scored.", ""]
            elif c.get("broken"):
                chain_lines += ["**Broken chain:** a member above is missing from `findings.md`. "
                                "The entry must be re-scored or withdrawn, not reported as intact.", ""]

    # ---- E0 / E0-negative: recorded, excluded from the totals, never presented as findings.
    held_lines = []
    if held:
        held_lines += [
            "## Untested and negative probes",
            "",
            "`E0` entries are observations; `E0-negative` entries are proven absences. Recording them "
            "keeps a dead end from being re-walked and a hypothesis from reading as a finding. They "
            "are excluded from the severity totals.",
            "",
            "| Id | Rung | Evidence | Title |",
            "|---|---|---|---|",
        ]
        for e in sorted(held, key=lambda x: str(x.get("id"))):
            held_lines.append(f"| `{e.get('id')}` | {e.get('rung') or '-'} | "
                              f"{e.get('evidence') or '-'} | {e.get('title') or '-'} |")
        held_lines.append("")

    if entry_blocks:
        visible = "\n\n".join(b for fid, b in entry_blocks.items() if fid not in held_ids)
        findings_body = demote(visible) or "_No standalone findings recorded._"
    else:
        findings_body = demote(f_section) or "_No findings recorded._"

    # Every stated CVSS score is checked against the score its vector actually produces. Chains are
    # included: a chain's score is the one most likely to be typed by hand.
    cvss_checked = 0
    cvss_problems = []
    for f in entries:
        computed, stated, problem = cvss.check(str(f.get("cvss") or ""))
        if computed is not None or stated is not None:
            cvss_checked += 1
        if problem:
            cvss_problems.append((f.get("id"), problem))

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
        summary_line,
        "",
    ]
    if filed_chains:
        lines += ["Chains are counted once, at their final impact; their members appear in the "
                  "constituents table and are not counted again.", ""]
    lines += chain_lines
    lines += ["## Findings", "", findings_body, ""]

    if notes_section:
        lines += ["## Observations and notes", "", demote(notes_section), ""]

    lines += held_lines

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

    # Verification status (2.5): evidence manifest + quote check from kratos-state.py build.
    _held_rungs = ("e0", "e0-negative")
    verifiable = [f for f in state.get("findings", [])
                  if f.get("kind") != "chain" and f.get("evidence")
                  and str(f.get("rung") or "").strip().lower() not in _held_rungs]
    if verifiable:
        n_verified = sum(1 for f in verifiable if f.get("verified") is True)
        unverified_items = [f for f in verifiable if f.get("verified") is not True]
        lines += [
            "## Verification status",
            "",
            f"Evidence manifest + quote check (`kratos-state.py build`): **{n_verified} of "
            f"{len(verifiable)}** findings verified as of {now()[:10]}.",
            "",
        ]
        for f in unverified_items:
            note = f.get("verification_note") or "evidence not verified"
            lines.append(f"- `{f.get('id')}` unverified — {note}")
        if unverified_items:
            lines.append("")
        if n_verified == 0 and all("no evidence manifest" in (f.get("verification_note") or "")
                                   for f in unverified_items):
            lines.append("_Run `kratos findings manifest` to enable evidence verification._")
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

    # The criticality gate. Stated, never auto-applied: `kratos-state.py` takes severity from the
    # heading on every rebuild, so a demotion is one edit to findings.md.
    gated, warned, capped = crit.summarise(state.get("findings", []))
    if gated or warned or capped:
        lines += [
            "## Criticality",
            "",
            "A severity claim carries the artifact that earns it (`_meta/exploit-chains` Phase 5).",
            "A **critical** entry without its E3 artifact, or a High/E2 claim without an",
            "`impact.*`, is listed here; nothing is demoted automatically — edit the heading in",
            "`findings.md` to change the score.",
            "",
        ]
        for entry, reason in gated:
            lines.append(f"- `{entry.get('id')}` **{entry.get('severity')}** — **artifact missing**: "
                         f"{reason}")
        for entry in capped:
            lines.append(f"- `{entry.get('id')}` **{entry.get('severity')}** — capped: impact lands "
                         f"only on the test account; file it as informational")
        for entry, reason in warned:
            lines.append(f"- `{entry.get('id')}` {entry.get('severity')} — {reason} "
                         f"(acceptable; state the ceiling in the entry)")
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

    if untested:
        coverage_text = (f"{scope_tested} of {scope_total} scope entries observed.\n\n"
                         + "\n".join(f"- untested: `{u}`" for u in untested))
    elif coverage_known:
        coverage_text = (f"{scope_tested} of {scope_total} scope entries observed. "
                         "_Every scope entry in `scope.txt` has been observed at least once. This is "
                         "asset coverage only: a phase that never ran, or a class that was not probed, "
                         "is not covered by it, and an absent finding is not a negative result._")
    else:
        coverage_text = ("_Coverage not recorded: no `graph.db` was available for this scope. Absence "
                         "here is not evidence of full observation._")
    pb_meta = playbook_metadata()
    used = used_playbooks(eng, findings_md, state, evidence, set(pb_meta))
    not_tested = [
        "## What was NOT tested",
        "",
    ]
    if used:
        not_tested.append("Limitations recorded by the playbooks this engagement used (from each "
                          "playbook's `## Limitations`):")
        not_tested.append("")
        for name in used:
            for limitation in pb_meta[name]["limitations"]:
                not_tested.append(f"- `{name}`: {limitation}")
    else:
        not_tested.append("_No playbook logs, finding classes or evidence slugs matched a known "
                          "playbook; per-playbook limitations were not collected. Absence of a "
                          "finding is not a negative result._")
    not_tested.append("")
    not_tested.append("Scope-entry observation gaps are listed under **Coverage gaps** above.")
    not_tested.append("")

    lines += [
        "## Evidence index",
        "",
        "\n".join(f"- `evidence/{e}/`" for e in evidence) if evidence else "_No evidence packages recorded._",
        "",
        "## Coverage gaps",
        "",
        coverage_text,
        "",
    ] + not_tested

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
