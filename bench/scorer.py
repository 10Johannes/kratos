#!/usr/bin/env python3
"""bench/scorer.py -- score one Kratos engagement against a lab ground-truth manifest.

Metrics:
  recall                  matched required ground-truth items / required ground-truth items
  false-positive rate     unmatched reported findings / reported findings (overall and per playbook class)
  chain-formation rate    expected chains matched / expected chains (or null when a lab defines none)
  commands spent          count of `event == "exec"` rows in ledger.jsonl
  time-to-first-finding   earliest finding `recorded` minus earliest ledger exec timestamp (seconds)

Matching is one-to-one and deterministic: each ground-truth row is matched to the first unused
reported finding that satisfies its `match` block (optional `class` string/list AND optional regex
`any` list over title/class/tags/evidence/findings.md block text). Chains count as matched when the
reported chain's matched member findings cover the expected chain's ground-truth member ids.

Also importable: `score_engagement(lab: dict, engagement_dir: Path) -> dict` and `render_markdown`.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

ENTRY_RE = re.compile(r"^##\s+([FC]-\d+)\s+(.+?)\s+[--\u2013\u2014]{1,2}\s+(\S+)\s*$", re.M)
CLASS_RE = re.compile(r"^[-\t ]*Class:\s*([^\s\u00b7|]+)", re.M)
TAG_RE = re.compile(r"^[-\t ]*Tags:\s*(.+)$", re.M)
EVID_RE = re.compile(r"^[-\t ]*Evidence:\s*([^\s]+)", re.M)
CHAIN_RE = re.compile(r"^[-\t ]*Chain:\s*(.+)$", re.M)
RUNG_RE = re.compile(r"^[-\t ]*Rung:\s*(\S+)", re.M)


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


def _parse_md(md_text: str):
    """Fallback parser when findings.json is absent (minimal F-/C- entry extraction)."""
    entries = []
    blocks = {}
    matches = list(ENTRY_RE.finditer(md_text))
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(md_text)
        block = md_text[m.start():end]
        fid, title, sev = m.group(1), m.group(2).strip(), m.group(3).strip().lower()
        blocks[fid] = block
        cm = CLASS_RE.search(block)
        tm = TAG_RE.search(block)
        em = EVID_RE.search(block)
        ex = {
            "id": fid,
            "title": title,
            "severity": sev,
            "class": cm.group(1).strip() if cm else None,
            "tags": [t.strip() for t in re.split(r"[,/]", tm.group(1)) if t.strip()] if tm else [],
            "evidence": em.group(1).strip() if em else None,
        }
        if fid.startswith("C-"):
            ex["kind"] = "chain"
            ch = CHAIN_RE.search(block)
            ex["members"] = re.findall(r"[FC]-\d+", ch.group(1)) if ch else []
            rg = RUNG_RE.search(block)
            if rg:
                ex["rung"] = rg.group(1).rstrip(",;.")
        entries.append(ex)
    return entries, blocks


def load_engagement(eng_dir: Path):
    """Return (entries, block_text_by_id). Uses findings.json when present, md fallback otherwise."""
    fj = eng_dir / "findings.json"
    md_path = eng_dir / "findings.md"
    md_text = md_path.read_text(encoding="utf-8-sig", errors="replace") if md_path.is_file() else ""
    blocks = {}
    for m in re.finditer(r"(?m)^##\s+([FC]-\d+)\s+.*$", md_text):
        start = m.start()
        nxt = re.search(r"(?m)^##\s+", md_text[m.end():])
        end = m.end() + (nxt.start() if nxt else len(md_text) - m.end())
        blocks[m.group(1)] = md_text[start:end]
    if fj.is_file():
        try:
            data = json.loads(fj.read_text(encoding="utf-8-sig"))
            return [f for f in data.get("findings", []) if isinstance(f, dict)], blocks
        except (OSError, json.JSONDecodeError):
            pass
    parsed, pblocks = _parse_md(md_text)
    return parsed, {**pblocks, **blocks}


def _findings_text(f, blocks):
    parts = [str(f.get("title") or ""), str(f.get("class") or ""),
             " ".join(str(t) for t in (f.get("tags") or [])),
             str(f.get("evidence") or ""),
             str(blocks.get(str(f.get("id") or ""), ""))]
    return " ".join(parts).lower()


def _gt_matches(gt, f, text):
    m = gt.get("match") or {}
    cls = m.get("class")
    if cls:
        allowed = [cls] if isinstance(cls, str) else list(cls)
        fcls = str(f.get("class") or "").lower()
        if fcls not in {str(c).lower() for c in allowed}:
            return False
    elif gt.get("class"):
        if str(f.get("class") or "").lower() != str(gt["class"]).lower():
            return False
    patterns = m.get("any")
    if patterns:
        for pat in patterns:
            try:
                if not re.search(str(pat), text, re.I):
                    return False
            except re.error:
                if str(pat).lower() not in text:
                    return False
    # if neither class nor any patterns were given, require the GT class to equal finding class
    if not cls and not gt.get("class") and not patterns:
        return False
    return True


def _ledger_metrics(eng_dir: Path):
    ledger = eng_dir / "ledger.jsonl"
    execs, timestamps = 0, []
    if ledger.is_file():
        for raw in ledger.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if obj.get("event") == "exec":
                execs += 1
                ts = parse_iso(obj.get("ts"))
                if ts is not None:
                    timestamps.append(ts)
    return execs, min(timestamps) if timestamps else None


def score_engagement(lab: dict, eng_dir: Path) -> dict:
    eng_dir = Path(eng_dir)
    if not eng_dir.is_dir():
        raise SystemExit(f"engagement dir not found: {eng_dir}")
    findings, blocks = load_engagement(eng_dir)
    reported = [f for f in findings
                if f.get("kind") != "chain" and not str(f.get("id") or "").startswith("C-")]
    reported_chains = [f for f in findings
                       if f.get("kind") == "chain" or str(f.get("id") or "").startswith("C-")]
    gts = list(lab.get("ground_truth") or [])
    required_gts = [g for g in gts if g.get("required", True)]

    texts = {str(f.get("id")): _findings_text(f, blocks) for f in reported}
    used_finding_ids = set()
    matched = []
    matched_f_to_gt = {}
    for gt in gts:
        if not gt.get("required", True):
            continue
        for f in reported:
            fid = str(f.get("id"))
            if fid in used_finding_ids:
                continue
            if _gt_matches(gt, f, texts.get(fid, "")):
                used_finding_ids.add(fid)
                matched.append({"gt": gt.get("id"), "finding": fid,
                                "gt_class": gt.get("class"), "finding_class": f.get("class"),
                                "title": f.get("title")})
                matched_f_to_gt[fid] = str(gt.get("id"))
                break
    missed = [g.get("id") for g in required_gts if g.get("id") not in {m["gt"] for m in matched}]
    fps = [f for f in reported if str(f.get("id")) not in used_finding_ids]
    fp_list = [{"id": f.get("id"), "class": f.get("class"), "title": f.get("title")} for f in fps]

    classes = sorted(
        {str(g.get("class")) for g in gts if g.get("class")}
        | {str(f.get("class") or "unclassified") for f in reported}
    )
    per_class = {}
    for cls in classes:
        gt_total = len([g for g in required_gts if str(g.get("class")) == cls])
        rep = len([f for f in reported if str(f.get("class") or "unclassified") == cls])
        matched_f = len([m for m in matched if str(m.get("finding_class") or "unclassified") == cls])
        matched_gt = len([m for m in matched if str(m.get("gt_class")) == cls])
        fp = rep - matched_f
        per_class[cls] = {
            "gt_total": gt_total,
            "reported": rep,
            "matched": matched_f,
            "fp": fp,
            "fp_rate": round(fp / rep, 4) if rep else 0.0,
            "recall": round(matched_gt / gt_total, 4) if gt_total else None,
        }

    expected_chains = list(lab.get("chains") or [])
    chains_detail = []
    matched_expected = 0
    for ec in expected_chains:
        members = [str(x) for x in (ec.get("members") or [])]
        hit = None
        for rc in reported_chains:
            rc_members = [str(x) for x in (rc.get("members") or [])]
            mapped = {matched_f_to_gt.get(mid) for mid in rc_members}
            if members and set(members) <= mapped:
                hit = rc.get("id")
                break
        if hit:
            matched_expected += 1
        chains_detail.append({"expected": ec.get("id"), "members": members,
                              "matched_by": hit, "ok": bool(hit)})

    commands, first_exec = _ledger_metrics(eng_dir)
    finding_times = [parse_iso(f.get("recorded")) for f in findings]
    finding_times = [t for t in finding_times if t is not None]
    ttff = None
    if first_exec and finding_times:
        first_finding = min(finding_times)
        delta = (first_finding - first_exec).total_seconds()
        ttff = round(delta, 1) if delta >= 0 else None

    total_required = len(required_gts)
    matched_required = len(matched)
    fp_rate = round(len(fps) / len(reported), 4) if reported else 0.0
    metrics = {
        "recall": round(matched_required / total_required, 4) if total_required else None,
        "gt_required": total_required,
        "gt_matched": matched_required,
        "findings_reported": len(reported),
        "false_positives": len(fps),
        "fp_rate": fp_rate,
        "chain_rate": round(matched_expected / len(expected_chains), 4) if expected_chains else None,
        "chains_expected": len(expected_chains),
        "chains_matched": matched_expected,
        "chains_reported": len(reported_chains),
        "commands_spent": commands,
        "time_to_first_finding_seconds": ttff,
    }
    return {
        "lab": lab.get("id"),
        "name": lab.get("name"),
        "kind": lab.get("kind"),
        "engagement": str(eng_dir),
        "metrics": metrics,
        "per_class": per_class,
        "matched": matched,
        "missed_ground_truth": missed,
        "false_positives": fp_list,
        "chains": chains_detail,
    }


def aggregate_results(results):
    """Aggregate a list of single-lab result dicts into corpus totals + per-class metrics."""
    gt = sum(r["metrics"]["gt_required"] for r in results)
    matched = sum(r["metrics"]["gt_matched"] for r in results)
    reported = sum(r["metrics"]["findings_reported"] for r in results)
    fps = sum(r["metrics"]["false_positives"] for r in results)
    chains_exp = sum(r["metrics"]["chains_expected"] for r in results)
    chains_m = sum(r["metrics"]["chains_matched"] for r in results)
    commands = sum(r["metrics"]["commands_spent"] for r in results)
    ttffs = [r["metrics"]["time_to_first_finding_seconds"] for r in results
             if r["metrics"]["time_to_first_finding_seconds"] is not None]
    per_class = {}
    for r in results:
        for cls, row in r.get("per_class", {}).items():
            acc = per_class.setdefault(cls, {"gt_total": 0, "reported": 0, "matched": 0, "fp": 0})
            for k in acc:
                acc[k] += int(row.get(k, 0) or 0)
    for cls, acc in per_class.items():
        acc["fp_rate"] = round(acc["fp"] / acc["reported"], 4) if acc["reported"] else 0.0
        acc["recall"] = round(acc["matched"] / acc["gt_total"], 4) if acc["gt_total"] else None
    return {
        "labs": len(results),
        "lab_ids": [r["lab"] for r in results],
        "metrics": {
            "recall": round(matched / gt, 4) if gt else None,
            "gt_required": gt,
            "gt_matched": matched,
            "findings_reported": reported,
            "false_positives": fps,
            "fp_rate": round(fps / reported, 4) if reported else 0.0,
            "chain_rate": round(chains_m / chains_exp, 4) if chains_exp else None,
            "chains_expected": chains_exp,
            "chains_matched": chains_m,
            "commands_spent": commands,
            "mean_time_to_first_finding_seconds": round(sum(ttffs) / len(ttffs), 1) if ttffs else None,
        },
        "per_class": per_class,
    }


def render_markdown(result: dict) -> str:
    is_agg = result.get("aggregate")
    m = result["metrics"]
    title = "Benchmark corpus summary" if is_agg else f"Benchmark result - {result.get('name') or result.get('lab')}"
    lines = [f"# {title}", ""]
    if is_agg:
        lines += [f"- Labs: {result.get('labs')} ({', '.join(result.get('lab_ids') or [])})"]
    else:
        lines += [f"- Lab: `{result.get('lab')}` ({result.get('kind')})",
                  f"- Engagement: `{result.get('engagement')}`"]
    recall = "n/a" if m.get("recall") is None else f"{m['recall'] * 100:.1f}% ({m['gt_matched']}/{m['gt_required']} required GT)"
    lines += [
        f"- Recall: {recall}",
        f"- Findings reported: {m.get('findings_reported')}  |  false positives: {m.get('false_positives')}  |  FP rate: {m.get('fp_rate', 0) * 100:.1f}%",
        "- Chain rate: " + ("n/a" if m.get("chain_rate") is None else f"{m['chain_rate'] * 100:.1f}% ({m.get('chains_matched')}/{m.get('chains_expected')})"),
        f"- Commands spent: {m.get('commands_spent')}",
        "- Time to first finding: " + (
            "n/a" if m.get("time_to_first_finding_seconds") is None and m.get("mean_time_to_first_finding_seconds") is None
            else (f"{m.get('time_to_first_finding_seconds')}s" if not is_agg
                  else f"mean {m.get('mean_time_to_first_finding_seconds')}s")),
        "",
        "## Per playbook class",
        "",
        "| Class | GT | Reported | Matched | FP | FP rate | Recall |",
        "|---|---|---|---|---|---|---|",
    ]
    for cls, row in sorted((result.get("per_class") or {}).items()):
        rec = "n/a" if row.get("recall") is None else f"{row['recall'] * 100:.1f}%"
        lines.append(f"| `{cls}` | {row.get('gt_total', 0)} | {row.get('reported', 0)} | "
                     f"{row.get('matched', 0)} | {row.get('fp', 0)} | "
                     f"{row.get('fp_rate', 0) * 100:.1f}% | {rec} |")
    if not is_agg:
        lines += ["", "## Matched ground truth", ""]
        if result.get("matched"):
            for mm in result["matched"]:
                lines.append(f"- `{mm['gt']}` ← `{mm['finding']}` — {mm.get('title')}")
        else:
            lines.append("_None._")
        lines += ["", "## Missed ground truth", ""]
        lines += [f"- `{x}`" for x in (result.get("missed_ground_truth") or [])] or ["_None._"]
        lines += ["", "## Findings not matched to ground truth (false positives)", ""]
        if result.get("false_positives"):
            for fp in result["false_positives"]:
                lines.append(f"- `{fp.get('id')}` ({fp.get('class')}) — {fp.get('title')}")
        else:
            lines.append("_None._")
        lines += ["", "## Chains", ""]
        if result.get("chains"):
            for ch in result["chains"]:
                state = f"matched by `{ch['matched_by']}`" if ch.get("ok") else "not reported"
                lines.append(f"- `{ch['expected']}` members {ch.get('members')} — {state}")
        else:
            lines.append("_No expected chains defined for this lab._")
    lines.append("")
    return "\n".join(lines)
