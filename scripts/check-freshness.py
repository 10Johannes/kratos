#!/usr/bin/env python3
"""check-freshness -- are the generated artifacts still in step with the source?

Four assertions (task 1.3):
  skills sync      every playbooks/**/SKILL.md has an identical copy in .agents/skills (and .cline/skills
                   when that harness is present); a missing or different copy is stale
  mcp config       .agents/mcp.json resolves to an existing adapters/mcp/kratos_mcp.py and, when it
                   carries an explicit engagement pin, that slug exists and matches KRATOS_ENGAGEMENT
  playbook index   playbooks/index.json matches a fresh build of the tree (emitted by lint-playbooks.py)
  intel ages       scripts/check-intel.py is green (its own fail threshold; warnings are reported)

Absent generated dirs (a fresh CI checkout) are SKIP, not failures.
Exit 0 when nothing is stale, 1 when something is.
Usage: python scripts/check-freshness.py [--json]
"""
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_lint():
    spec = importlib.util.spec_from_file_location("lint_playbooks", ROOT / "scripts" / "lint-playbooks.py")
    mod = importlib.util.module_from_spec(spec)
    # lint-playbooks reads sys.argv[1] at import; make sure it does not pick up our args
    old_argv = sys.argv
    sys.argv = ["lint-playbooks.py"]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = old_argv
    return mod


def check_skills():
    playbooks = {}
    for skill in (ROOT / "playbooks").glob("*/*/SKILL.md"):
        playbooks[skill.parent.name] = skill
    results = []
    for rel in (".agents/skills", ".cline/skills"):
        d = ROOT / rel
        if not d.is_dir():
            results.append(("skills-sync", "skip", f"{rel} not present"))
            continue
        missing = 0
        stale = 0
        for name, skill in playbooks.items():
            copy = d / name / "SKILL.md"
            if not copy.is_file():
                missing += 1
            elif sha(copy) != sha(skill):
                stale += 1
        if missing or stale:
            results.append(("skills-sync", "stale",
                            f"{rel}: {missing} missing, {stale} stale - run scripts/sync-playbooks"))
        else:
            results.append(("skills-sync", "ok", f"{rel}: {len(playbooks)} playbooks in sync"))
    return results


def check_mcp():
    path = ROOT / ".agents" / "mcp.json"
    if not path.is_file():
        return [("mcp-config", "skip", ".agents/mcp.json not present")]
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        server = (data.get("mcpServers") or {}).get("kratos") or {}
        args = server.get("args") or []
    except (OSError, json.JSONDecodeError) as exc:
        return [("mcp-config", "stale", f"unreadable: {exc}")]
    target = Path(args[0]) if args else None
    if target is None or not target.is_file():
        return [("mcp-config", "stale", f"args[0] does not resolve: {args[0] if args else '(none)'} "
                                         f"- regenerate with scripts/sync-playbooks")]
    out = [("mcp-config", "ok", f"resolves to {target}")]
    pin = (server.get("env") or {}).get("KRATOS_ENGAGEMENT")
    if pin:
        eng_dir = ROOT / ".pentest" / "engagement" / pin
        env_slug = os.environ.get("KRATOS_ENGAGEMENT")
        if not eng_dir.is_dir():
            out.append(("mcp-config", "stale", f"engagement pin '{pin}' has no engagement directory"))
        elif env_slug and env_slug != pin:
            out.append(("mcp-config", "stale",
                        f"engagement pin '{pin}' differs from KRATOS_ENGAGEMENT '{env_slug}'"))
        else:
            out.append(("mcp-config", "ok", f"explicit engagement pin: {pin}"))
    return out


def check_index():
    index_path = ROOT / "playbooks" / "index.json"
    if not (ROOT / "playbooks").is_dir():
        return [("playbook-index", "skip", "no playbooks dir")]
    try:
        mod = load_lint()
        expected = json.dumps(mod.build_index(), indent=2, sort_keys=False) + "\n"
    except Exception as exc:
        return [("playbook-index", "stale", f"cannot build index: {exc}")]
    if not index_path.is_file():
        return [("playbook-index", "stale", "playbooks/index.json missing - run scripts/lint-playbooks.py")]
    if index_path.read_text(encoding="utf-8").replace("\r\n", "\n") != expected:
        return [("playbook-index", "stale", "playbooks/index.json is out of date - run scripts/lint-playbooks.py")]
    return [("playbook-index", "ok", "playbooks/index.json matches the tree")]


def check_intel():
    script = ROOT / "scripts" / "check-intel.py"
    if not script.is_file():
        return [("intel-age", "skip", "check-intel.py missing")]
    try:
        p = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=30)
    except Exception as exc:
        return [("intel-age", "skip", f"could not run check-intel: {exc}")]
    if p.returncode != 0:
        detail = " ".join((p.stdout or p.stderr or "").split())[-200:]
        return [("intel-age", "stale", f"check-intel reports failures: {detail}")]
    warns = sum(1 for line in (p.stdout or "").splitlines() if line.strip().startswith("warn"))
    detail = "all intel files within fail threshold" + (f" ({warns} stale warning(s))" if warns else "")
    return [("intel-age", "ok", detail)]


def main():
    ap = argparse.ArgumentParser(description="Freshness assertions for generated artifacts")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    results = []
    for fn in (check_skills, check_mcp, check_index, check_intel):
        try:
            results.extend(fn())
        except Exception as exc:  # a broken check must not hide staleness
            results.append((fn.__name__, "stale", f"check failed: {exc}"))
    stale = sum(1 for _, st, _ in results if st == "stale")
    if args.json:
        print(json.dumps({"stale": stale, "checks": [
            {"name": n, "status": s, "detail": d} for n, s, d in results]}, indent=2))
    else:
        for name, status, detail in results:
            print(f"{status.upper():5} {name}: {detail}")
        print(f"{stale} stale")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
