#!/usr/bin/env python3
"""check-config -- catch config that nothing reads, and malformed tool entries.

Three dead keys have been found by hand (`require_authorization`, `intensity` on
Linux, `aggression_guard.backoff`). That is a class, not bad luck: config and
manifest had no test asserting anything consumed them.

Checks:
  1. pentest.json parses, and every key is referenced somewhere under scripts/
     or docker/ (explicit allowlist for documentation-only keys).
  2. tools.yml entries are structurally valid for their strategy.

Exit codes: 0 ok, 1 problems found, 2 file missing.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "pentest.json"
TOOLS = ROOT / "docker" / "tools.yml"

# Keys that are legitimately documentation-only (never read by code).
DOC_ONLY_KEYS = set()

PROFILES = {"base", "core", "full"}
STRATEGIES = {
    "apt": ["packages"],
    "pip": ["package"],
    "go-install": ["module"],
    "github-release": ["repo", "asset", "binary"],
    "custom": ["command"],
}

problems = []
warnings = []


def code_text():
    parts = []
    # adapters/ reads config too (the MCP server honours budgets.max_mcp_calls), so a key that is
    # only read there is not a dead key.
    for pattern in ("scripts/*.ps1", "scripts/*.sh", "scripts/*.py",
                    "docker/*.ps1", "docker/*.sh", "docker/*.py", "docker/*.yml",
                    "docker/Dockerfile", "adapters/*/*.py", "adapters/*/*.ps1",
                    "kratos.ps1", "kratos.sh"):
        for path in ROOT.glob(pattern):
            if path.is_file():
                parts.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def walk_keys(obj, prefix=""):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield key, prefix + key
            yield from walk_keys(value, prefix + key + ".")


def check_config():
    if not CONFIG.is_file():
        problems.append("pentest.json missing")
        return
    try:
        data = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        problems.append(f"pentest.json is not valid JSON: {exc}")
        return

    haystack = code_text()
    for key, path in walk_keys(data):
        if key in DOC_ONLY_KEYS:
            continue
        if not re.search(r"\b" + re.escape(key) + r"\b", haystack):
            problems.append(f"pentest.json key '{path}' is never read by scripts/ or docker/")


def parse_tool_names(text):
    """Minimal block parser: the manifest is a small, regular subset of YAML."""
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
        if m:
            key, value = m.group(1), m.group(2).strip()
            if key in ("profile", "strategy", "repo", "asset", "binary", "package", "module", "command"):
                current[key] = value
            elif key == "packages":
                current.setdefault("packages", 1)
    return entries


def check_tools():
    if not TOOLS.is_file():
        problems.append("docker/tools.yml missing")
        return
    entries = parse_tool_names(TOOLS.read_text(encoding="utf-8"))
    if not entries:
        problems.append("docker/tools.yml parsed to zero tools")
        return

    seen = {}
    for entry in entries:
        name = entry.get("name", "<unnamed>")
        seen[name] = seen.get(name, 0) + 1
        if "profile" not in entry:
            problems.append(f"tools.yml '{name}': missing profile")
        elif entry["profile"] not in PROFILES:
            problems.append(f"tools.yml '{name}': bad profile '{entry['profile']}'")
        strategy = entry.get("strategy")
        if not strategy:
            problems.append(f"tools.yml '{name}': missing strategy")
            continue
        if strategy not in STRATEGIES:
            problems.append(f"tools.yml '{name}': unknown strategy '{strategy}'")
            continue
        for field in STRATEGIES[strategy]:
            if field not in entry:
                problems.append(f"tools.yml '{name}': strategy {strategy} requires '{field}'")

    for name, count in seen.items():
        if count > 1:
            warnings.append(f"tools.yml '{name}' is declared {count} times (check for a stale duplicate)")


def main():
    check_config()
    check_tools()

    for warning in warnings:
        print(f"WARN  {warning}")
    for problem in problems:
        print(f"ERROR {problem}")

    if problems:
        print(f"\n{len(problems)} problem(s), {len(warnings)} warning(s)")
        return 1
    print(f"OK  config and manifest consistent ({len(warnings)} warning(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
