#!/usr/bin/env python3
"""check-secrets -- refuse a committed credential.

`.gitignore` covers `docker/secrets/` and `.pentest/`, but an ignore rule only helps for
paths it names: a `.conf` copied to `notes.txt`, a key pasted into a playbook, or a
renamed backup all slip through. This is the second line, run before the commit.

  python scripts/check-secrets.py --staged     # scan what git is about to commit
  python scripts/check-secrets.py <paths...>   # scan specific files
  python scripts/check-secrets.py --all        # scan the working tree

Values are never printed, only the rule, the location and the length - the output is
safe to paste into a chat.

Exit codes: 0 clean, 1 secrets found, 2 usage error.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

RULES = [
    ("wireguard-private-key", re.compile(r"PrivateKey\s*=\s*[A-Za-z0-9+/]{42,44}=")),
    ("pem-private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-live-key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("private-ipv4-key-block", re.compile(r"\[Interface\][\s\S]{0,200}?PrivateKey")),
]

# Files whose whole purpose is to hold a placeholder or a documented test value.
ALLOW_SUFFIX = (".example", ".example.conf", ".example.json", ".sample", ".template")
ALLOW_PATHS = {
    "scripts/verify.ps1",          # the kill-switch fixture uses the published WireGuard test key
    "scripts/check-secrets.py",
    "docs/handoff.md",
}
ALLOW_LINE_MARKERS = ("# kratos-secret-allow", "PLACEHOLDER", "REDACTED", "EXAMPLE", "<your")

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".pentest", "dist"}
BINARY_SUFFIX = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".zip", ".gz", ".tar",
                 ".pdf", ".exe", ".dll", ".so", ".woff", ".woff2", ".ttf", ".db"}
MAX_BYTES = 2_000_000


def git(*args: str) -> str:
    try:
        out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout if out.returncode == 0 else ""


def staged_files() -> list[Path]:
    names = git("diff", "--cached", "--name-only", "--diff-filter=ACM").splitlines()
    return [ROOT / n for n in names if n.strip()]


def walk_files() -> list[Path]:
    out = []
    for p in ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.is_file():
            out.append(p)
    return out


def skipped(path: Path, include_ignored: bool = False) -> bool:
    rel = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name
    # The sanctioned homes for keys are reported only when git is about to take them (--staged):
    # an inventory of the working tree that always finds docker/secrets/ is a gate nobody reads.
    if not include_ignored and rel.startswith(("docker/secrets/", ".pentest/")):
        return True
    if rel in ALLOW_PATHS:
        return True
    if any(rel.endswith(sfx) or rel.endswith(sfx + ".conf") for sfx in ALLOW_SUFFIX):
        return True
    return path.suffix.lower() in BINARY_SUFFIX


def scan(paths: list[Path], include_ignored: bool = False) -> list[tuple[str, int, str, str, int]]:
    hits = []
    for path in paths:
        if not path.is_file() or skipped(path, include_ignored):
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)
        for lineno, line in enumerate(text.splitlines(), 1):
            if any(m in line for m in ALLOW_LINE_MARKERS):
                continue
            for name, rx in RULES:
                m = rx.search(line)
                if m:
                    hits.append((rel, lineno, name, "", len(m.group(0))))
                    break
    return hits


def main() -> int:
    ap = argparse.ArgumentParser(description="Kratos pre-commit secret guard")
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()

    if args.staged:
        paths = staged_files()
        where = "staged"
    elif args.all:
        paths = walk_files()
        where = "working tree"
    elif args.paths:
        paths = [Path(p) if Path(p).is_absolute() else ROOT / p for p in args.paths]
        where = "given paths"
    else:
        print("usage: check-secrets.py --staged | --all | <paths...>", file=sys.stderr)
        return 2

    # An explicit path is the operator asking about that file, so it is scanned even if it sits
    # in the sanctioned secrets directory (that is how a misfiled copy gets noticed).
    hits = scan(paths, include_ignored=args.staged or bool(args.paths))
    if not hits:
        print(f"secret scan clean ({where}, {len(paths)} file(s))")
        return 0

    print(f"REFUSED: {len(hits)} possible secret(s) in {where}:")
    for rel, lineno, rule, _, length in hits:
        print(f"  {rel}:{lineno}  {rule}  ({length} chars, value not shown)")
    print("\nRemove the value, move it to docker/secrets/ (gitignored) or the OS keyring,")
    print("or mark the line with '# kratos-secret-allow' when it is a documented test value.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
