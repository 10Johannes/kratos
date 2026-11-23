#!/usr/bin/env python3
"""check-tools -- verify the tools a manifest declares are actually installed.

`verify.ps1` proves the repo is coherent; it says nothing about whether
`kratos-tools` contains a working `nuclei`. Every manifest entry carries a
`check:` command for exactly this purpose, and until now nothing ran them.

Runs one container, executes every applicable check, and reports which tools are
present. Optional tools that are missing are WARN, not failure - that is what
`optional: true` means.

Usage:
  python scripts/check-tools.py [--image kratos-tools:core-v1] [--profile core|full]

Exit codes: 0 all required checks passed, 1 a required tool is missing, 2 image unavailable.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "docker" / "tools.yml"


def unquote(value):
    """Remove wrapping quotes only when both ends are the same quote character."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def parse_tools(text):
    """Same minimal block parser as check-config.py: the manifest is a regular subset of YAML."""
    entries = []
    current = None
    for raw in text.splitlines():
        line = raw.rstrip()
        m = re.match(r"^\s*-\s+name:\s*(\S+)\s*$", line)
        if m:
            current = {"name": m.group(1)}
            entries.append(current)
            continue
        if current is None:
            continue
        m = re.match(r"^\s+([a-z_]+):\s*(.*)$", line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip()
        if key in ("profile", "check", "strategy"):
            current[key] = unquote(value)
        elif key == "optional":
            current["optional"] = value.lower() == "true"
    return entries


def image_exists(image):
    try:
        proc = subprocess.run(["docker", "image", "inspect", image],
                              capture_output=True, text=True, timeout=60)
        return proc.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="kratos-tools:core-v1")
    ap.add_argument("--profile", default="core", choices=["core", "full"])
    args = ap.parse_args()

    if not TOOLS.is_file():
        print("docker/tools.yml missing")
        return 2
    if not image_exists(args.image):
        print(f"image not available: {args.image}")
        return 2

    wanted = {"base", args.profile}
    entries = [e for e in parse_tools(TOOLS.read_text(encoding="utf-8"))
               if e.get("check") and e.get("profile", "base") in wanted]
    if not entries:
        print("no checks applicable for this profile")
        return 0

    # One container, one shell: each check is independent and prints its own verdict.
    # The script is passed as argv, not wrapped in quotes, so shell quoting inside a
    # check (e.g. grep -q 'x') must be left exactly as the manifest wrote it.
    parts = []
    for entry in entries:
        name = entry["name"]
        check = entry["check"]
        parts.append(f"if {check} >/dev/null 2>&1; then echo \"PASS {name}\"; else echo \"FAIL {name}\"; fi")
    script = "; ".join(parts)

    proc = subprocess.run(
        # NET_RAW and NET_ADMIN mirror what the compose stack grants: nmap's binary
        # carries file capabilities, and without them it exits 126 even though it is
        # installed. A check harness that omits them reports healthy tools as missing.
        ["docker", "run", "--rm", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
         "--entrypoint", "bash", args.image, "-lc", script],
        capture_output=True, text=True, timeout=900,
    )
    out = (proc.stdout or "") + (proc.stderr or "")

    optional = {e["name"] for e in entries if e.get("optional")}
    passed = failed_required = 0
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("PASS "):
            passed += 1
            print(f"  PASS  {line[5:]}")
        elif line.startswith("FAIL "):
            name = line[5:]
            if name in optional:
                print(f"  WARN  {name} (optional, not installed)")
            else:
                failed_required += 1
                print(f"  FAIL  {name}")

    print(f"\n{passed} present, {failed_required} required missing, {len(optional)} optional entries")
    if passed + failed_required == 0:
        # Never fail silently: if the shell never produced a verdict, show why.
        print("no verdicts produced - raw container output follows:")
        print(out.strip() or "(empty)")
        print(f"script length: {len(script)} chars")
        return 1
    if proc.returncode != 0 and failed_required == 0:
        print("container exited non-zero; see output above")
    return 1 if failed_required else 0


if __name__ == "__main__":
    sys.exit(main())
