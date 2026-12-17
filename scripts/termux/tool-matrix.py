#!/usr/bin/env python3
"""Build the Termux tool capability matrix inside the active backend.

Runs *inside* the NetHunter chroot / proot-distro Kali rootfs (called by setup.sh via
runtime.sh), reads docker/tools.yml with a small stdlib parser and records for each tool
whether its declared `check` command (or `command -v <name>`) succeeds.

Status is `ok` (declared check passed) or `missing` (install/launch failed). It is NOT a
proof that every technique works under Android/proot (raw sockets, monitor mode, OpenCL,
Chromium etc. need the on-device capability probes in scripts/termux-selftest.sh).

Usage: python3 /kratos/scripts/termux/tool-matrix.py [--tools PATH] [--out PATH]
       [--profile core|full] [--list]
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path


def parse_tools(text):
    tools = []
    cur = None
    for raw in text.splitlines():
        line = raw.rstrip()
        m = re.match(r"^\s*-\s+name:\s*(\S+)\s*$", line)
        if m:
            cur = {"name": m.group(1), "packages": [], "optional": False}
            tools.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^\s+([a-z_]+):\s*(.*)$", line)
        if m:
            key, val = m.group(1), m.group(2).strip()
            if key == "packages":
                cur["packages"] = []
            elif key == "optional":
                cur["optional"] = val.lower() == "true"
            elif key in ("profile", "strategy", "check", "binary", "package", "module", "command"):
                cur[key] = val.strip("'\"")
            continue
        m = re.match(r"^\s+-\s+([\w.+-]+)\s*$", line)
        if m and cur.get("packages") is not None:
            cur.setdefault("packages", []).append(m.group(1))
    return tools


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", default="/kratos/docker/tools.yml")
    ap.add_argument("--out", default="/kratos/.pentest/termux/tool-matrix.tsv")
    ap.add_argument("--profile", choices=["core", "full"], default="core")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    text = Path(args.tools).read_text(encoding="utf-8", errors="replace")
    tools = parse_tools(text)
    if args.profile == "core":
        selected = [t for t in tools if t.get("profile", "base") in ("base", "core")]
    else:
        selected = list(tools)
    if args.list:
        for t in selected:
            print(t["name"])
        print(f"{len(selected)} tool entries")
        return 0

    rows = []
    for t in selected:
        name = t["name"]
        if name == "base-system":
            continue
        check = t.get("check") or ""
        if check:
            script = check + " >/dev/null 2>&1"
        else:
            binary = t.get("binary") or name
            script = f"command -v {binary} >/dev/null 2>&1 || [ -f /usr/local/bin/{binary} ]"
        try:
            r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=20)
            ok = r.returncode == 0
            detail = "" if ok else ((r.stderr or r.stdout or f"exit {r.returncode}").strip().splitlines() or [""])[0][:120]
        except subprocess.TimeoutExpired:
            ok, detail = False, "timeout"
        except OSError as exc:
            ok, detail = False, str(exc)[:120]
        rows.append((name, t.get("profile", "base"), t.get("strategy", "?"),
                     "ok" if ok else "missing", detail))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("tool\tprofile\tstrategy\tstatus\tdetail\n")
        for row in rows:
            fh.write("\t".join(row) + "\n")
    ok_n = sum(1 for r in rows if r[3] == "ok")
    print(f"tool matrix: {ok_n}/{len(rows)} checks passed -> {out}")
    for r in rows:
        if r[3] != "ok":
            print(f"  missing: {r[0]} ({r[1]}/{r[2]}) {r[4]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
