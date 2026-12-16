#!/usr/bin/env python3
"""findings -- lint and export the machine-readable findings.

findings.md stays the human source of truth; `kratos-state.py build` produces findings.json from it.
This script is the consumer surface over that file:

  lint     schema-level validation: id/severity, CVSS vector vs stated score, evidence path exists,
           tags declared by the finding's playbook, chain members present, criticality artifact gate
  export   sarif (2.1.0) | json | csv, with --fail-on <severity> for CI
  render   a normalised markdown view of the findings (stdout, never overwrites findings.md)
  add      append one finding block to findings.md in the conventions format, then rebuild state
  migrate  rebuild findings.json from findings.md (thin wrapper over kratos-state.py build)

Usage:
  python scripts/findings.py lint   [--engagement S] [--json]
  python scripts/findings.py export --format sarif|json|csv [--out PATH] [--fail-on critical|high|medium|low|info]
  python scripts/findings.py render [--engagement S]
  python scripts/findings.py add    --title "..." --severity high [--class vuln-xss] ... --engagement S
  python scripts/findings.py migrate [--engagement S]

Exit: 0 ok, 1 lint errors, 2 --fail-on gate tripped, 3 usage/engagement error
"""
import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import kratos_cvss as cvss  # noqa: E402
import kratos_evidence as kev  # noqa: E402
from kratos_lock import file_lock  # noqa: E402

SEVERITIES = ("critical", "high", "medium", "low", "info", "informational")
RANK = {"informational": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
HELD_RUNGS = ("e0", "e0-negative")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve(root, slug):
    slug = slug or os.environ.get("KRATOS_ENGAGEMENT")
    base = root / ".pentest" / "engagement"
    if not slug:
        dirs = [p.name for p in base.iterdir() if p.is_dir()] if base.is_dir() else []
        if len(dirs) != 1:
            sys.exit("pass --engagement <slug> (found %d engagements)" % len(dirs))
        slug = dirs[0]
    eng = base / slug
    if not eng.is_dir():
        sys.exit("engagement '%s' not found" % slug)
    return slug, eng


def load_state(eng):
    path = eng / "findings.json"
    if not path.is_file():
        sys.exit("findings.json missing - run: python scripts/kratos-state.py build --engagement %s"
                 % eng.name)
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.exit("findings.json unreadable: %s" % exc)


def build_state(root, slug):
    rc = subprocess.run([sys.executable, str(root / "scripts" / "kratos-state.py"), "build",
                         "--engagement", slug], cwd=str(root)).returncode
    return rc


def playbook_index(root):
    """name -> {"attack": set, "wstg": set} from each playbook's frontmatter."""
    index = {}
    pb_root = root / "playbooks"
    if not pb_root.is_dir():
        return index
    for skill in pb_root.glob("*/*/SKILL.md"):
        try:
            text = skill.read_text(encoding="utf-8")
        except OSError:
            continue
        m = re.match(r"^---\r?\n(.*?)\r?\n---", text, re.S)
        if not m:
            continue
        fm = m.group(1)
        name_m = re.search(r"^name:\s*(\S+)", fm, re.M)
        if not name_m:
            continue
        def tags(key):
            t = re.search(r"^%s:\s*\[([^\]]*)\]" % key, fm, re.M)
            return {x.strip() for x in t.group(1).split(",") if x.strip()} if t else set()
        index[name_m.group(1).strip()] = {"attack": tags("attack"), "wstg": tags("wstg")}
    return index


def validate_entry(entry, eng, pb_index):
    """Return a list of (level, message); level is ERROR or WARN."""
    issues = []
    eid = entry.get("id") or "?"
    sev = str(entry.get("severity") or "").strip().lower()
    if not entry.get("id"):
        issues.append(("ERROR", "entry with no id"))
    if sev not in SEVERITIES:
        issues.append(("ERROR", f"{eid}: severity '{entry.get('severity')}' not in {SEVERITIES}"))

    cvss_text = entry.get("cvss")
    if cvss_text:
        computed, stated, problem = cvss.check(str(cvss_text))
        if problem:
            issues.append(("ERROR", f"{eid}: CVSS {problem}"))

    ev = entry.get("evidence")
    if ev and not (eng / str(ev)).is_dir():
        issues.append(("ERROR", f"{eid}: evidence path missing on disk: {ev}"))

    klass = entry.get("class")
    tags = entry.get("tags") or []
    if entry.get("kind") == "chain":
        members = entry.get("members") or []
        if not members:
            issues.append(("ERROR", f"{eid}: chain with no members"))
        if entry.get("broken"):
            issues.append(("ERROR", f"{eid}: chain references a missing member"))
    elif klass and klass in pb_index:
        allowed = pb_index[klass]["attack"] | pb_index[klass]["wstg"]
        for t in tags:
            if t not in allowed:
                issues.append(("ERROR", f"{eid}: tag '{t}' not declared by playbook '{klass}'"))
    elif klass:
        issues.append(("WARN", f"{eid}: class '{klass}' is not a playbook - tags unchecked"))

    if entry.get("artifact_missing"):
        level = "ERROR" if sev == "critical" else "WARN"
        issues.append((level, f"{eid}: {entry['artifact_missing']}"))
    note = str(entry.get("verification_note") or "")
    if note:
        if any(k in note for k in ("hash drift", "not in manifest", "quote absent",
                                   "evidence directory missing", "no evidence path")):
            issues.append(("ERROR", f"{eid}: evidence {note}"))
        elif "no evidence manifest" in note:
            issues.append(("WARN", f"{eid}: {note}"))
    if entry.get("self_only"):
        issues.append(("WARN", f"{eid}: self-only impact - cap at informational"))
    return issues


def cmd_lint(args):
    slug, eng = resolve(args.root, args.engagement)
    data = load_state(eng)
    pb = playbook_index(args.root)
    errors = 0
    warnings = 0
    report = []
    entries = data.get("findings", [])
    for entry in entries:
        for level, msg in validate_entry(entry, eng, pb):
            if level == "ERROR":
                errors += 1
            else:
                warnings += 1
            report.append({"level": level, "message": msg})
    if args.json:
        print(json.dumps({"engagement": slug, "entries": len(entries), "errors": errors,
                          "warnings": warnings, "issues": report}, indent=2))
    else:
        for item in report:
            print(f"{item['level']:5} {item['message']}")
        print(f"{len(entries)} entr{'y' if len(entries) == 1 else 'ies'} checked, "
              f"{errors} error(s), {warnings} warning(s)")
    return 1 if errors else 0


def _visible(entries):
    return [e for e in entries
            if str(e.get("rung") or "").strip().lower() not in HELD_RUNGS]


def _target_of(entry):
    asset = entry.get("asset") or ""
    if asset.startswith(("root_domain:", "ip:", "subdomain:", "service:")):
        return asset.split(":", 1)[1]
    return asset or "kratos"


def sarif_document(slug, entries):
    rules = {}
    results = []
    for e in entries:
        klass = e.get("class") or ("exploit-chain" if e.get("kind") == "chain" else "unclassified")
        rid = "exploit-chain" if e.get("kind") == "chain" else klass
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f"Kratos finding class: {rid}"},
                "properties": {"tags": sorted(set(e.get("tags") or []))},
            }
        sev = str(e.get("severity") or "").lower()
        level = "error" if sev in ("critical", "high") else "warning" if sev == "medium" else "note"
        target = _target_of(e)
        fp_src = "|".join([rid, target, str(e.get("title") or ""), str(e.get("id") or "")])
        fingerprint = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:32]
        uri = (str(e.get("evidence") or "").replace("\\", "/") or "findings.md")
        result = {
            "ruleId": rid,
            "ruleIndex": list(rules).index(rid),
            "level": level,
            "message": {"text": f"{e.get('id')} {e.get('title')} [{sev}]"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {"kratosFinding/v1": fingerprint},
            "properties": {
                "id": e.get("id"),
                "severity": sev,
                "cvss": e.get("cvss"),
                "tags": e.get("tags") or [],
                "target": target,
                "rung": e.get("rung"),
            },
        }
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Kratos", "version": "1.0.0",
                                "informationUri": "https://github.com/10Johannes/kratos",
                                "rules": list(rules.values())}},
            "automationDetails": {"id": f"kratos/{slug}"},
            "results": results,
        }],
    }


def csv_rows(entries):
    cols = ["id", "kind", "title", "severity", "class", "cvss", "tags", "target", "evidence",
            "status", "rung", "artifact_missing"]
    for e in entries:
        yield {
            "id": e.get("id") or "",
            "kind": "chain" if e.get("kind") == "chain" else "finding",
            "title": e.get("title") or "",
            "severity": e.get("severity") or "",
            "class": e.get("class") or "",
            "cvss": e.get("cvss") or "",
            "tags": ",".join(e.get("tags") or []),
            "target": _target_of(e),
            "evidence": e.get("evidence") or "",
            "status": e.get("status") or "",
            "rung": e.get("rung") or "",
            "artifact_missing": e.get("artifact_missing") or "",
        }


def cmd_export(args):
    slug, eng = resolve(args.root, args.engagement)
    data = load_state(eng)
    entries = _visible(data.get("findings", []))
    fmt = args.format
    ext = {"sarif": "sarif", "json": "json", "csv": "csv"}[fmt]
    out = Path(args.out) if args.out else (eng / "report" / f"findings.{ext}")
    out.parent.mkdir(parents=True, exist_ok=True)

    if fmt == "sarif":
        doc = sarif_document(slug, entries)
        out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    elif fmt == "json":
        out.write_text(json.dumps({"engagement": slug, "generated": now(), "findings": entries},
                                  indent=2) + "\n", encoding="utf-8")
    else:
        with out.open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["id", "kind", "title", "severity", "class", "cvss",
                                               "tags", "target", "evidence", "status", "rung",
                                               "artifact_missing"])
            w.writeheader()
            for row in csv_rows(entries):
                w.writerow(row)

    print(f"wrote {out} ({len(entries)} entr{'y' if len(entries) == 1 else 'ies'})")

    if args.fail_on:
        thresh = RANK[args.fail_on]
        hits = [e for e in entries if RANK.get(str(e.get("severity") or "").lower(), 0) >= thresh]
        if hits:
            print(f"FAIL-ON {args.fail_on}: {len(hits)} entr{'y' if len(hits) == 1 else 'ies'} at or "
                  f"above {args.fail_on}: " + ", ".join(str(e.get("id")) for e in hits), file=sys.stderr)
            return 2
    return 0


def cmd_render(args):
    slug, eng = resolve(args.root, args.engagement)
    data = load_state(eng)
    out = [f"# {slug} findings"]
    for e in data.get("findings", []):
        out.append("")
        out.append(f"- **{e.get('id')}** {e.get('title')} — {e.get('severity')}")
        if e.get("class"):
            out.append(f"  class: {e['class']}")
        if e.get("cvss"):
            out.append(f"  cvss: {e['cvss']}")
        if e.get("tags"):
            out.append(f"  tags: {', '.join(e['tags'])}")
        if e.get("evidence"):
            out.append(f"  evidence: {e['evidence']}")
        if e.get("kind") == "chain":
            out.append(f"  members: {' -> '.join(e.get('members') or [])}")
    print("\n".join(out))
    return 0


def next_id(eng):
    md = (eng / "findings.md").read_text(encoding="utf-8", errors="replace") if (eng / "findings.md").is_file() else ""
    nums = [int(m) for m in re.findall(r"^##\s+F-(\d+)\b", md, re.M)]
    return f"F-{max(nums) + 1 if nums else 1:02d}"


def cmd_add(args):
    slug, eng = resolve(args.root, args.engagement)
    if args.severity not in SEVERITIES:
        print(f"--severity must be one of: {', '.join(SEVERITIES)}", file=sys.stderr)
        return 3
    md_path = eng / "findings.md"
    # Concurrent subagents share findings.md + findings.json: hold the lock across id allocation,
    # append and the state rebuild so two children cannot pick the same id or clobber each other.
    try:
        with file_lock(md_path):
            fid = args.id or next_id(eng)
            cvss_field = args.cvss or "n/a"
            tags_field = ", ".join(t.strip() for t in (args.tags or "").split(",") if t.strip()) or "none"
            target_field = args.target or "n/a"
            evidence_field = args.evidence or f"evidence/{fid.lower()}/"
            block = [
                f"## {fid} {args.title} — {args.severity}",
                f"- Class: {args.klass or 'fixture'}  ·  CVSS: {cvss_field}  ·  Tags: {tags_field}",
                f"- Target: {target_field}   Evidence: {evidence_field}",
                f"- Summary: {args.summary or ''}",
                f"- PoC: {args.poc or ''}",
                "",
            ]
            with md_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write("\n" + "\n".join(block) + "\n")
            rc = build_state(args.root, slug)
            if rc != 0:
                return rc
    except TimeoutError as exc:
        print(f"findings lock timeout: {exc}", file=sys.stderr)
        return 4
    print(f"added {fid} to {md_path} and rebuilt findings.json")
    return 0


def cmd_manifest(args):
    slug, eng = resolve(args.root, args.engagement)
    n = kev.build_manifest(eng)
    print(f"wrote {eng / 'evidence' / 'MANIFEST.json'} ({n} file(s) hashed)")
    return 0


def cmd_migrate(args):
    slug, eng = resolve(args.root, args.engagement)
    rc = build_state(args.root, slug)
    if rc != 0:
        return rc
    data = load_state(eng)
    print(f"rebuilt findings.json for {slug} ({len(data.get('findings', []))} entries)")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Lint and export Kratos findings.")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("lint", "export", "render", "add", "migrate", "manifest"):
        p = sub.add_parser(name)
        p.add_argument("--engagement", "-e")
        p.add_argument("--root", type=Path, default=ROOT)
        if name == "lint":
            p.add_argument("--json", action="store_true")
        if name == "export":
            p.add_argument("--format", choices=["sarif", "json", "csv"], default="json")
            p.add_argument("--out")
            p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info"])
        if name == "add":
            p.add_argument("--id")
            p.add_argument("--title", required=True)
            p.add_argument("--severity", required=True)
            p.add_argument("--class", dest="klass")
            p.add_argument("--cvss")
            p.add_argument("--tags")
            p.add_argument("--target")
            p.add_argument("--evidence")
            p.add_argument("--summary")
            p.add_argument("--poc")
    args = ap.parse_args()
    return {"lint": cmd_lint, "export": cmd_export, "render": cmd_render,
            "add": cmd_add, "migrate": cmd_migrate, "manifest": cmd_manifest}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
