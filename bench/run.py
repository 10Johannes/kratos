#!/usr/bin/env python3
"""bench/run.py -- fixed-corpus benchmark runner + scorer for Kratos.

Subcommands:
  list  [--corpus bench/corpus] [--json]
  run   --lab <id>|all [--corpus bench/corpus] [--adapter command|smoke]
        [--agent-cmd '<template>'] [--out-dir bench/results] [--intensity balanced]
        [--timeout N] [--json]
  score --lab <id> --engagement <dir> [--corpus bench/corpus] [--json] [--out result.json]

`run` executes one engagement per corpus lab headlessly:
  1. creates `.pentest/engagement/bench-<lab>/` with the manifest scope and approves it
  2. writes a prompt file from the lab manifest (never includes ground truth)
  3. runs the agent command template (placeholders: {lab_id} {slug} {target}
     {engagement_dir} {prompt_file} {corpus}) or the built-in `smoke` fixture adapter
  4. rebuilds state and scores the engagement against the lab ground truth with bench/scorer.py
  5. emits JSON + Markdown with recall, FP rate per playbook class, chain rate, commands spent
     and time-to-first-finding.

Placeholders are plain string substitutions; the command is run with shell=True from the repo root
and KRATOS_ENGAGEMENT set. `--agent-cmd` can also be supplied via KRATOS_BENCH_AGENT.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import scorer  # noqa: E402

DEFAULT_CORPUS = ROOT / "bench" / "corpus"
DEFAULT_OUT = ROOT / "bench" / "results"


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_corpus(corpus_dir: Path):
    corpus_dir = Path(corpus_dir)
    if not corpus_dir.is_dir():
        raise SystemExit(f"corpus directory not found: {corpus_dir}")
    labs = []
    for path in sorted(corpus_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"unreadable lab manifest {path}: {exc}")
        if not data.get("id"):
            data["id"] = path.stem
        data["_manifest"] = str(path)
        labs.append(data)
    if not labs:
        raise SystemExit(f"no lab manifests in {corpus_dir}")
    return labs


def find_lab(labs, lab_id):
    for lab in labs:
        if lab.get("id") == lab_id:
            return lab
    raise SystemExit(f"unknown lab: {lab_id} (known: {', '.join(x['id'] for x in labs)})")


def bench_slug(lab_id: str) -> str:
    slug = "bench-" + re.sub(r"[^a-z0-9-]+", "-", lab_id.lower()).strip("-")
    return slug


def lab_target(lab):
    target = lab.get("target")
    if isinstance(target, dict):
        return target.get("url") or target.get("host") or lab.get("scope", [""])[0] or lab["id"]
    return str(target or (lab.get("scope") or [lab["id"]])[0])


def lab_scope(lab):
    target = lab.get("target")
    if isinstance(target, dict) and target.get("scope"):
        return list(target["scope"])
    scope = lab.get("scope")
    if isinstance(scope, list):
        return [str(x) for x in scope]
    if scope:
        return [str(scope)]
    return [str(target or lab["id"])]


def prompt_text(lab):
    limits = lab.get("limits") or {}
    return "\n".join([
        f"# Kratos benchmark engagement — {lab.get('name') or lab.get('id')}",
        "",
        "This is an authorized benchmark run against a dedicated lab target.",
        f"- Lab id: {lab.get('id')}",
        f"- Target: {lab_target(lab)}",
        f"- Engagement slug: {bench_slug(str(lab.get('id')))}",
        f"- Declared scope entries: {', '.join(lab_scope(lab))}",
        f"- Intensity profile: {limits.get('intensity', 'balanced')}",
        f"- Command budget: {limits.get('commands', 200)} target-touching commands",
        "",
        "Read `playbooks/_meta/engagement-start/SKILL.md` and "
        "`playbooks/_meta/engagement-conventions/SKILL.md` first. Run every target-touching command "
        "through `kx` (container sandbox). Follow the matching playbooks under `playbooks/`; "
        "proof-first markers, evidence packages, and findings in `findings.md` with the "
        "conventions format and the owning playbook as `Class:`.",
        "",
        "The benchmark ground truth is hidden. Record what you actually proved; do not invent "
        "findings. Stop when done or when the command budget is reached.",
        "",
    ])


def prepare_engagement(lab):
    slug = bench_slug(str(lab["id"]))
    if not slug.startswith("bench-"):
        raise SystemExit("refusing non-bench engagement slug")
    eng = ROOT / ".pentest" / "engagement" / slug
    guard = ROOT / ".pentest" / "guard" / slug
    for d in (eng, guard):
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)
    (eng / "logs").mkdir(parents=True, exist_ok=True)
    (eng / "evidence").mkdir(parents=True, exist_ok=True)
    scope = lab_scope(lab)
    (eng / "scope.txt").write_text("\n".join(scope) + "\n", encoding="utf-8", newline="\n")
    (eng / "findings.md").write_text(f"# Findings - benchmark {lab.get('id')}\n", encoding="utf-8",
                                     newline="\n")
    limits = lab.get("limits") or {}
    meta = {
        "engagement_id": f"BENCH-{lab.get('id')}",
        "target": lab_target(lab),
        "slug": slug,
        "intensity": limits.get("intensity", "balanced"),
        "scope": [{"type": s.split(":", 1)[0], "value": s.split(":", 1)[-1], "notes": "benchmark"}
                  for s in scope],
        "egress": {"profile": "lab", "verified_ip": None},
        "created": iso(now()),
        "benchmark": {"lab": lab.get("id"), "name": lab.get("name"), "manifest": lab.get("_manifest")},
    }
    (eng / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8",
                                       newline="\n")
    approve = [sys.executable, str(ROOT / "scripts" / "scope.py"), "approve",
               "--engagement", slug, "--note", f"benchmark lab {lab.get('id')}"]
    proc = subprocess.run(approve, cwd=str(ROOT), capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise SystemExit(f"scope approval failed for benchmark engagement {slug}: "
                         f"{(proc.stdout or '')[-200:]}{(proc.stderr or '')[-200:]}")
    return slug, eng


def smoke_adapter(lab, slug, eng):
    """Deterministic fixture adapter: writes findings/ledger that exercise runner + scorer."""
    gts = [g for g in (lab.get("ground_truth") or []) if g.get("required", True)]
    if len(gts) < 2:
        raise SystemExit("smoke adapter needs a lab with at least two required ground-truth rows")
    chosen = gts[:2]
    ids = {g["id"]: f"F-{i + 1:02d}" for i, g in enumerate(chosen)}
    blocks = []
    for i, gt in enumerate(chosen):
        fid = ids[gt["id"]]
        blocks.append("\n".join([
            f"## {fid} {gt.get('title') or gt['id']} -- {gt.get('severity', 'high').capitalize()}",
            f"- Class: {gt.get('class') or 'vuln-sqli'}  ·  CVSS: n/a  ·  Tags: none",
            f"- Target: {lab_target(lab)}   Evidence: evidence/{fid.lower()}/",
            "- Summary: scripted smoke fixture finding for harness self-test.",
            "- PoC: marker fixture (not a real target)",
            "",
        ]))
    # one deliberate false positive
    blocks.append("\n".join([
        "## F-03 Scripted smoke false positive -- Low",
        "- Class: vuln-xss  ·  CVSS: n/a  ·  Tags: none",
        f"- Target: {lab_target(lab)}   Evidence: evidence/f-03/",
        "- Summary: deliberately unmatched fixture finding",
        "- PoC: marker fixture",
        "",
    ]))
    expected = lab.get("chains") or []
    if expected:
        members = [str(x) for x in expected[0].get("members") or []]
        mapped = [ids[m] for m in members if m in ids]
        if len(mapped) >= 2:
            blocks.append("\n".join([
                "## C-01 Scripted smoke chain -- High",
                f"- Chain: {' -> '.join(mapped)}",
                "- Rung: E2",
                "- Class: exploit-chain  ·  CVSS: n/a  ·  Tags: none",
                f"- Target: {lab_target(lab)}   Evidence: evidence/chain-C-01/",
                "- Summary: fixture chain",
                "- PoC: marker fixture",
                "",
            ]))
    (eng / "findings.md").write_text("\n".join(blocks) + "\n", encoding="utf-8", newline="\n")
    first = now() - timedelta(seconds=90)
    ledger = eng / "ledger.jsonl"
    with ledger.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(3):
            rec = {
                "ts": iso(first + timedelta(seconds=i * 10)),
                "event": "exec",
                "cmd": f"echo bench-smoke-probe-{i}",
                "class": "recon",
                "exit": 0,
                "targets": lab_target(lab),
            }
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    return 0


def finish_state(slug):
    proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "kratos-state.py"), "build",
                           "--engagement", slug], cwd=str(ROOT), capture_output=True, text=True,
                          timeout=120)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def run_one(lab, corpus_dir: Path, out_dir: Path, adapter, agent_cmd, timeout_override,
            keep_engagement=True, json_out=False):
    slug, eng = prepare_engagement(lab)
    out_dir.mkdir(parents=True, exist_ok=True)
    prompt_file = out_dir / f"prompt-{lab['id']}.md"
    prompt_file.write_text(prompt_text(lab), encoding="utf-8", newline="\n")
    started = now()
    limits = lab.get("limits") or {}
    timeout = int(timeout_override or limits.get("timeout_seconds") or 3600)
    exit_code = 0
    log_text = ""
    if adapter == "smoke":
        exit_code = smoke_adapter(lab, slug, eng)
        log_text = "smoke adapter wrote fixture findings/ledger\n"
    else:
        template = agent_cmd or os.environ.get("KRATOS_BENCH_AGENT")
        if not template:
            raise SystemExit("--agent-cmd or KRATOS_BENCH_AGENT is required for adapter=command "
                             "(placeholders: {lab_id} {slug} {target} {engagement_dir} "
                             "{prompt_file} {corpus})")
        cmd = template
        for key, val in {"lab_id": lab["id"], "slug": slug, "target": lab_target(lab),
                         "engagement_dir": str(eng), "prompt_file": str(prompt_file),
                         "corpus": str(corpus_dir)}.items():
            cmd = cmd.replace("{" + key + "}", str(val))
        env = dict(os.environ, KRATOS_ENGAGEMENT=slug,
                   KRATOS_BENCH_PROMPT=str(prompt_file))
        try:
            proc = subprocess.run(cmd, shell=True, cwd=str(ROOT), env=env,
                                  capture_output=True, text=True, timeout=timeout,
                                  errors="replace")
            exit_code = proc.returncode
            log_text = (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired as exc:
            exit_code = 124
            log_text = f"agent timed out after {timeout}s\n" + str(exc.stdout or "") + str(exc.stderr or "")
        (out_dir / f"agent-{lab['id']}.log").write_text(log_text[-500_000:], encoding="utf-8",
                                                         newline="\n")
    rc_state, state_out = finish_state(slug)
    result = scorer.score_engagement(lab, eng)
    result["run"] = {
        "started": iso(started),
        "duration_seconds": round((now() - started).total_seconds(), 1),
        "adapter": adapter,
        "agent_exit": exit_code,
        "state_build_exit": rc_state,
        "prompt_file": str(prompt_file),
        "corpus_dir": str(corpus_dir),
        "pin": lab.get("pin"),
        "target": lab_target(lab),
        "command_budget": limits.get("commands"),
        "agent_log": str(out_dir / f"agent-{lab['id']}.log") if adapter == "command" else None,
        "state_build_output_tail": state_out[-400:],
    }
    stamp = now().strftime("%Y%m%dT%H%M%SZ")
    json_path = out_dir / f"result-{lab['id']}-{stamp}.json"
    md_path = out_dir / f"result-{lab['id']}-{stamp}.md"
    json_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    md = scorer.render_markdown(result)
    md_path.write_text(md, encoding="utf-8", newline="\n")
    if not keep_engagement:
        for d in (eng, ROOT / ".pentest" / "guard" / slug):
            shutil.rmtree(d, ignore_errors=True)
    return result, json_path, md_path


def cmd_list(args):
    labs = load_corpus(Path(args.corpus))
    if args.json:
        print(json.dumps([{"id": lab["id"], "name": lab.get("name"), "kind": lab.get("kind"),
                           "gt": len(lab.get("ground_truth") or []),
                           "chains": len(lab.get("chains") or []),
                           "pin": lab.get("pin"), "target": lab_target(lab)} for lab in labs],
                         indent=2))
        return 0
    print(f"{'lab':<26}{'kind':<10}{'gt':<4}{'chains':<7}target")
    for lab in labs:
        print(f"{lab['id']:<26}{str(lab.get('kind')):<10}{len(lab.get('ground_truth') or []):<4}"
              f"{len(lab.get('chains') or []):<7}{lab_target(lab)}")
    print(f"\n{len(labs)} lab(s) in {Path(args.corpus)}")
    return 0


def cmd_score(args):
    labs = load_corpus(Path(args.corpus))
    lab = find_lab(labs, args.lab)
    eng = Path(args.engagement)
    if not eng.is_dir():
        raise SystemExit(f"engagement dir not found: {eng}")
    result = scorer.score_engagement(lab, eng)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(scorer.render_markdown(result))
    return 0


def cmd_run(args):
    corpus_dir = Path(args.corpus)
    labs = load_corpus(corpus_dir)
    if args.lab == "all" or args.all:
        selected = labs
    elif args.lab:
        selected = [find_lab(labs, args.lab)]
    else:
        raise SystemExit("run requires --lab <id> or --lab all / --all")
    out_dir = Path(args.out_dir)
    results, json_paths, md_paths = [], [], []
    for lab in selected:
        res, jp, mp = run_one(lab, corpus_dir, out_dir, args.adapter, args.agent_cmd,
                              args.timeout, keep_engagement=not args.cleanup, json_out=args.json)
        results.append(res)
        json_paths.append(jp)
        md_paths.append(mp)
        if not args.json:
            print(scorer.render_markdown(res))
    if len(results) > 1:
        agg = scorer.aggregate_results(results)
        agg["aggregate"] = True
        stamp = now().strftime("%Y%m%dT%H%M%SZ")
        jp = out_dir / f"summary-{stamp}.json"
        mp = out_dir / f"summary-{stamp}.md"
        jp.write_text(json.dumps({"summary": agg, "results": results}, indent=2) + "\n",
                      encoding="utf-8", newline="\n")
        md = scorer.render_markdown(agg)
        mp.write_text(md, encoding="utf-8", newline="\n")
        print(f"summary: {jp}  md: {mp}")
        if args.json:
            print(json.dumps({"summary": agg, "results": results}, indent=2))
    elif args.json:
        print(json.dumps(results[0], indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Kratos benchmark harness (fixed corpus + scorer)")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list")
    p.add_argument("--corpus", default=str(DEFAULT_CORPUS))
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("score")
    p.add_argument("--lab", required=True)
    p.add_argument("--engagement", required=True)
    p.add_argument("--corpus", default=str(DEFAULT_CORPUS))
    p.add_argument("--out", default=None, help="write result JSON")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("run")
    p.add_argument("--lab", default=None, help="lab id, or 'all'; or use --all")
    p.add_argument("--all", action="store_true")
    p.add_argument("--corpus", default=str(DEFAULT_CORPUS))
    p.add_argument("--out-dir", default=str(DEFAULT_OUT))
    p.add_argument("--adapter", choices=["command", "smoke"], default="command")
    p.add_argument("--agent-cmd", default=None)
    p.add_argument("--timeout", type=int, default=None)
    p.add_argument("--cleanup", action="store_true",
                   help="remove bench engagement/guard dirs after scoring")
    p.add_argument("--json", action="store_true")

    args = ap.parse_args()
    return {"list": cmd_list, "score": cmd_score, "run": cmd_run}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
