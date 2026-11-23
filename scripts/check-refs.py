#!/usr/bin/env python3
"""check-refs -- verify that playbooks only reference things that exist.

Three defects this session were of one shape: a name that looked right but
resolved to nothing (a deleted playbook still referenced, an intel file missing
from a check list, a Python module absent from the image). Lint validates a
playbook's shape; nothing validated its references.

Checks:
  1. Backticked playbook names (`vuln-sqli`, `net-pivoting-tunnels`, ...) resolve
     to a real playbook directory.
  2. `playbooks/<domain>/<name>` paths resolve.
  3. `intel/<file>` and `scripts/<file>` references resolve.
  4. `adapters/...` and `docs/...` references resolve.

Exit codes: 0 ok, 1 broken references found.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOKS = ROOT / "playbooks"

# Prefixes that make a kebab token look like a playbook name.
PREFIXES = (
    "vuln-", "ad-", "net-", "cloud-", "cred-", "recon-", "phishing-", "c2-",
    "evasion-", "siem-", "privesc", "post-", "report-", "waf-", "web-", "ssh-",
    "enum-", "opsec-", "adversary-", "engagement-", "cloud_",
)

# Tokens that look like names but are placeholders, globs, or not playbooks.
IGNORE = {
    "vuln-*", "ad-*", "net-*", "cloud-*", "cred-*", "recon-*", "phishing-*",
    "c2-*", "evasion-*", "post-*", "report-*", "web-*", "siem-*", "privesc-*",
    "vuln-<class>", "vuln-<name>", "ad-<technique>", "net-<protocol>",
    "cloud_enum", "engagement-start", "engagement-conventions",
    "adversary-emulation", "net-exec", "post-exploit", "report-generation",
    # evidence-slug example in engagement-conventions: `<playbook>-<object>`
    "vuln-sqli-search-q",
}

problems = []
checked = 0


def playbook_names():
    return {p.parent.name for p in PLAYBOOKS.glob("*/*/SKILL.md")}


def known_files():
    files = set()
    for sub in ("intel", "scripts", "docs", "adapters", "docker"):
        base = ROOT / sub
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if path.is_file() and "node_modules" not in str(path):
                files.add(str(path.relative_to(ROOT)).replace("\\", "/"))
    return files


def main():
    global checked
    names = playbook_names()
    files = known_files()

    for skill in sorted(PLAYBOOKS.glob("*/*/SKILL.md")):
        text = skill.read_text(encoding="utf-8", errors="replace")
        rel = skill.relative_to(ROOT)

        # 1. backticked bare playbook names
        for token in set(re.findall(r"`([a-z0-9][a-z0-9_-]*)`", text)):
            if not token.startswith(PREFIXES) or token in IGNORE:
                continue
            if token.endswith("*") or "<" in token:
                continue
            checked += 1
            if token not in names:
                problems.append(f"{rel}: references playbook '{token}' which does not exist")

        # 2. explicit playbook paths
        for domain, name in set(re.findall(r"playbooks/([a-z_]+)/([a-z0-9-]+)", text)):
            checked += 1
            if not (PLAYBOOKS / domain / name / "SKILL.md").is_file():
                problems.append(f"{rel}: path playbooks/{domain}/{name} does not exist")

        # 3/4. repo file references
        for ref in set(re.findall(r"`((?:intel|scripts|docs|adapters|docker)/[A-Za-z0-9._/-]+)`", text)):
            ref = ref.rstrip("/")
            if "*" in ref or "<" in ref:
                continue
            checked += 1
            if ref not in files and not (ROOT / ref).exists():
                problems.append(f"{rel}: references '{ref}' which does not exist")

    for problem in problems:
        print(f"ERROR {problem}")

    if problems:
        print(f"\n{len(problems)} broken reference(s) across {checked} checked")
        return 1
    print(f"OK  {checked} reference(s) resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
