#!/usr/bin/env python3
"""kratos-auth -- per-engagement authentication profiles.

Every authenticated test used to re-paste the same cookie or bearer token into every
`curl`/`ffuf`/`nuclei` line. This stores the headers once, under the engagement, and
gives `kx` a way to load them inside the container without putting values on a command
line (so they never reach the ledger, the process list, or a chat transcript).

  set <profile>  --cookie "<c>" | --bearer "<t>" | --header "Name: value" (repeatable)
  list           profile names + creation time (no values)
  show <profile> header NAMES with masked values
  env <profile>  write auth/.env-<profile> and print its path (load-bearing for kx)
  rm <profile>   delete the profile
  path <profile> print the profile file path

Storage: .pentest/engagement/<slug>/auth/<profile>.json  (mode 600 where the OS allows)
No command prints a secret value, so this tool is safe to run in a recorded session.
`kx` reads `KRATOS_AUTH=<profile>` and sources the generated env file before the command.

Usage:
  python scripts/kratos-auth.py set app --cookie "session=..." --header "X-Env: staging"
  KRATOS_AUTH=app ./scripts/kx.sh 'curl -s -H "$KRATOS_H_COOKIE" https://app.example.com/me'

Exit codes: 0 ok, 1 usage/config error, 2 profile not found.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def find_engagement(root: Path, slug: str | None) -> Path:
    base = root / ".pentest" / "engagement"
    slug = slug or os.environ.get("KRATOS_ENGAGEMENT") or None
    if slug:
        d = base / slug
        if not d.is_dir():
            sys.exit(f"engagement not found: {d}")
        return d
    dirs = []
    if base.is_dir():
        for p in base.iterdir():
            try:
                if p.is_dir():
                    dirs.append(p)
            except OSError:
                continue
        dirs.sort()
    if len(dirs) == 1:
        return dirs[0]
    if not dirs:
        sys.exit("no engagement found - run engagement-start first")
    sys.exit("multiple engagements - pass --engagement <slug>")


def auth_dir(eng: Path) -> Path:
    d = eng / "auth"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def profile_path(eng: Path, profile: str) -> Path:
    if not PROFILE_RE.match(profile or ""):
        sys.exit(f"invalid profile name '{profile}' (lowercase letters, digits, hyphen; max 32)")
    return auth_dir(eng) / f"{profile}.json"


def load(eng: Path, profile: str) -> dict:
    p = profile_path(eng, profile)
    if not p.is_file():
        sys.exit(f"auth profile '{profile}' not found (create it first: kratos-auth.py set {profile})")
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        sys.exit(f"auth profile '{profile}' is not valid JSON: {exc}")


def parse_header(value: str) -> tuple[str, str]:
    name, sep, rest = value.partition(":")
    name = name.strip()
    if not sep or not name or not HEADER_RE.match(name):
        sys.exit(f"invalid header '{value}' (expected 'Name: value')")
    return name, rest.strip()


def env_var(header: str) -> str:
    return "KRATOS_H_" + re.sub(r"[^A-Za-z0-9]", "_", header).upper()


def _q(value: str) -> str:
    """Single-quote for a POSIX shell: the only character needing work is the quote itself."""
    return "'" + value.replace("'", "'\\''") + "'"


def cmd_set(eng: Path, profile: str, args) -> int:
    headers = {}
    for raw in args.header or []:
        name, value = parse_header(raw)
        headers[name] = value
    cookie = args.cookie
    if not cookie and getattr(args, "cookie_file", ""):
        # Read the value from a file (or '-' for stdin) so a session id never transits argv or shell
        # history. A Netscape jar line is tolerated: the value is its last tab-separated field.
        if args.cookie_file == "-":
            raw = sys.stdin.read()
        else:
            with open(args.cookie_file, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        line = next((l for l in raw.splitlines() if l.strip() and not l.lstrip().startswith("#")), "")
        cookie = (line.split("\t")[-1] if "\t" in line else line).strip()
        if cookie.lower().startswith("cookie:"):
            cookie = cookie.split(":", 1)[1].strip()
    if cookie:
        headers["Cookie"] = cookie.strip()
    if args.bearer:
        headers["Authorization"] = "Bearer " + args.bearer.strip()
    if not headers:
        print("nothing to store: pass --cookie, --bearer or --header", file=sys.stderr)
        return 1

    data = {"profile": profile, "created": now(), "headers": headers}
    p = profile_path(eng, profile)
    p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    print(f"stored profile '{profile}' for {eng.name}: {', '.join(sorted(headers))}")
    print(f"  use: KRATOS_AUTH={profile} kx '<command>'")
    return 0


def cmd_list(eng: Path) -> int:
    d = auth_dir(eng)
    rows = sorted(d.glob("*.json"))
    if not rows:
        print(f"no auth profiles for {eng.name}")
        return 2
    for p in rows:
        try:
            data = json.loads(p.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError:
            print(f"  {p.stem:<20} INVALID JSON")
            continue
        names = ", ".join(sorted((data.get("headers") or {}).keys()))
        print(f"  {p.stem:<20} {data.get('created', '?')}  [{names}]")
    return 0


def mask(value: str) -> str:
    if not value:
        return "(empty)"
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:3]}...{value[-2:]} (len {len(value)})"


def cmd_show(eng: Path, profile: str) -> int:
    data = load(eng, profile)
    print(f"profile: {profile}  created: {data.get('created', '?')}")
    for name, value in sorted((data.get("headers") or {}).items()):
        print(f"  {name}: {mask(str(value))}")
    return 0


def cmd_env(eng: Path, profile: str) -> int:
    data = load(eng, profile)
    lines = ["# generated by kratos-auth.py - do not edit, do not commit"]
    for name, value in sorted((data.get("headers") or {}).items()):
        lines.append(f"export {env_var(name)}={_q(f'{name}: {value}')}")
        lines.append(f"export {env_var(name)}_VALUE={_q(str(value))}")
    out = auth_dir(eng) / f".env-{profile}"
    # LF only: the sandbox shell sources this file, and a trailing CR becomes part of the value.
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    print(out.relative_to(eng).as_posix())
    return 0


def cmd_rm(eng: Path, profile: str) -> int:
    p = profile_path(eng, profile)
    if not p.is_file():
        print(f"auth profile '{profile}' not found", file=sys.stderr)
        return 2
    p.unlink()
    print(f"removed profile '{profile}'")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Kratos auth profiles")
    ap.add_argument("command", choices=["set", "list", "show", "env", "rm", "path"])
    ap.add_argument("profile", nargs="?", default="")
    ap.add_argument("--cookie", default="")
    ap.add_argument("--cookie-file", default="",
                    help="read the cookie value from a file, or '-' for stdin (keeps it out of argv)")
    ap.add_argument("--bearer", default="")
    ap.add_argument("--header", action="append", default=[])
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    eng = find_engagement(Path(args.root), args.engagement)
    if args.command == "list":
        return cmd_list(eng)
    if not args.profile:
        print("usage: kratos-auth.py set|show|env|rm|path <profile>", file=sys.stderr)
        return 1
    if args.command == "set":
        return cmd_set(eng, args.profile, args)
    if args.command == "show":
        return cmd_show(eng, args.profile)
    if args.command == "env":
        return cmd_env(eng, args.profile)
    if args.command == "rm":
        return cmd_rm(eng, args.profile)
    p = profile_path(eng, args.profile)
    print(p if not args.quiet else p.relative_to(eng).as_posix())
    return 0 if p.is_file() else 2


if __name__ == "__main__":
    sys.exit(main())
