#!/usr/bin/env python3
"""Build-time installer for the Kratos sandbox image.

Reads tools.yml and installs every entry allowed by the selected profile:
  base  -> always
  core  -> core + full builds
  full  -> full builds only

Strategies: apt | pip | go-install | github-release | custom
Entries marked `optional: true` warn-and-continue on failure.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

import yaml

BIN = Path("/usr/local/bin")
BEST_EFFORT = False
ENV = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
ENV.setdefault("GOBIN", "/usr/local/bin")
ENV.setdefault("GOFLAGS", "-buildvcs=false")
ENV.setdefault("CGO_ENABLED", "0")


def run(cmd, **kw):
    print(f"[install] $ {cmd}", flush=True)
    return subprocess.run(cmd, shell=True, env=ENV, **kw)


def must(cmd):
    r = run(cmd)
    if r.returncode != 0:
        if BEST_EFFORT:
            print(f"[install] WARN command failed ({r.returncode}): {cmd}", flush=True)
            return False
        raise RuntimeError(f"command failed ({r.returncode}): {cmd}")
    return True


def gh_latest_asset(repo, asset_re, dest_dir):
    """Download the first asset matching asset_re from the latest release."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={"User-Agent": "kratos-builder"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.load(resp)
    rx = re.compile(asset_re, re.IGNORECASE)
    for asset in data.get("assets", []):
        if rx.search(asset["name"]):
            dest = Path(dest_dir) / asset["name"]
            print(f"[install] download {asset['browser_download_url']}", flush=True)
            urllib.request.urlretrieve(asset["browser_download_url"], dest)
            return dest
    names = [a["name"] for a in data.get("assets", [])]
    raise RuntimeError(f"no asset matching '{asset_re}' in {repo} (assets: {names})")


def unpack_and_install(archive: Path, binary_name: str):
    target = BIN / binary_name
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            for member in z.namelist():
                base = Path(member).name
                if base == binary_name or base.endswith(".exe") is False and base.startswith(binary_name):
                    with z.open(member) as src, open(target, "wb") as out:
                        out.write(src.read())
                    break
    elif archive.name.endswith((".tar.gz", ".tgz", ".tar.xz")):
        mode = "r:gz" if archive.name.endswith((".tar.gz", ".tgz")) else "r:xz"
        with tarfile.open(archive, mode) as t:
            member = next((m for m in t.getmembers()
                           if Path(m.name).name == binary_name and m.isfile()), None)
            if member is None:
                raise RuntimeError(f"binary '{binary_name}' not found inside {archive.name}")
            with t.extractfile(member) as src, open(target, "wb") as out:
                out.write(src.read())
    else:
        target.write_bytes(archive.read_bytes())
    target.chmod(0o755)
    print(f"[install] installed {target}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", required=True)
    ap.add_argument("--profile", choices=["core", "full"], default="core")
    ap.add_argument("--best-effort", action="store_true",
                    help="warn and continue when a required tool fails (Termux/proot installs)")
    args = ap.parse_args()
    global BEST_EFFORT
    BEST_EFFORT = bool(args.best_effort)

    data = yaml.safe_load(Path(args.tools).read_text())
    allowed = {"base"}
    if args.profile == "core":
        allowed.add("core")
    else:
        allowed.update({"core", "full"})

    tools = [t for t in data.get("tools", []) if t.get("profile", "base") in allowed]
    print(f"[install] profile={args.profile} tools={len(tools)}", flush=True)

    # ── apt: batch non-optional, loop optional ─────────────────────────
    apt_required, apt_optional = [], []
    for t in tools:
        if t["strategy"] != "apt":
            continue
        (apt_optional if t.get("optional") else apt_required).extend(t.get("packages", []))
    must("apt-get update")
    if apt_required:
        must("apt-get install -y --no-install-recommends " + " ".join(apt_required))
    for pkg in apt_optional:
        r = run("apt-get install -y --no-install-recommends " + pkg)
        if r.returncode != 0:
            print(f"[install] WARN optional apt package failed: {pkg}", flush=True)

    # ── pip ────────────────────────────────────────────────────────────
    pip_required, pip_optional = [], []
    for t in tools:
        if t["strategy"] != "pip":
            continue
        (pip_optional if t.get("optional") else pip_required).append(t["package"])
    if pip_required:
        # --ignore-installed: several packages depend on libs Kali ships as debs
        # (rich, urllib3, packaging); without this pip refuses with
        # "uninstall-no-record-file" and the install fails.
        must("pip3 install --break-system-packages --ignore-installed " + " ".join(pip_required))
    for pkg in pip_optional:
        r = run("pip3 install --break-system-packages --ignore-installed " + pkg)
        if r.returncode != 0:
            print(f"[install] WARN optional pip package failed: {pkg}", flush=True)

    # ── go-install ─────────────────────────────────────────────────────
    # A pip package can ship a console script with the same name as a Go tool
    # (Python's `httpx` vs ProjectDiscovery's). `go install` refuses to overwrite
    # a non-object file, so clear the shim first; the Python package stays
    # importable, only its CLI entry point goes away.
    for clash in ("httpx",):
        shim = BIN / clash
        try:
            if shim.exists() and not shim.is_symlink():
                shim.unlink()
                print(f"[install] removed pip console script colliding with Go tool: {clash}", flush=True)
        except OSError as exc:
            print(f"[install] WARN could not remove {shim}: {exc}", flush=True)

    for t in tools:
        if t["strategy"] != "go-install":
            continue
        r = run("go install " + t["module"])
        if r.returncode != 0:
            if t.get("optional") or BEST_EFFORT:
                print(f"[install] WARN go tool failed: {t['name']}", flush=True)
            else:
                raise RuntimeError(f"go install failed: {t['module']}")

    # ── github-release ─────────────────────────────────────────────────
    for t in tools:
        if t["strategy"] != "github-release":
            continue
        try:
            archive = gh_latest_asset(t["repo"], t["asset"], "/tmp")
            unpack_and_install(archive, t.get("binary", t["name"]))
        except Exception as exc:  # noqa: BLE001
            if t.get("optional") or BEST_EFFORT:
                print(f"[install] WARN github tool failed: {t['name']}: {exc}", flush=True)
            else:
                raise

    # ── custom ─────────────────────────────────────────────────────────
    for t in tools:
        if t["strategy"] != "custom":
            continue
        r = run(t["command"])
        if r.returncode != 0:
            if t.get("optional") or BEST_EFFORT:
                print(f"[install] WARN custom step failed: {t['name']}", flush=True)
            else:
                raise RuntimeError(f"custom step failed: {t['name']}")

    # ── checks (warnings only — tools can be missing on optional entries) ─
    print("[install] running tool checks", flush=True)
    for t in tools:
        check = t.get("check")
        if not check:
            continue
        r = run(check + " >/dev/null 2>&1")
        if r.returncode != 0:
            print(f"[install] WARN check failed: {t['name']} ({check})", flush=True)

    # ── cleanup IN THIS LAYER ─────────────────────────────────────────
    # Layers are additive: cleaning in a later RUN does not reclaim space.
    # Removing caches here keeps the install layer small.
    print("[install] cleaning package/module caches", flush=True)
    for cmd in (
        "apt-get clean",
        "rm -rf /var/lib/apt/lists/* /root/.cache /root/go /tmp/* /var/tmp/* /var/cache/apt/archives/*.deb",
        "pip3 cache purge",
    ):
        r = run(cmd)
        if r.returncode != 0:
            print(f"[install] WARN cleanup step failed: {cmd}", flush=True)

    print("[install] done", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        print(f"[install] FATAL: {exc}", file=sys.stderr)
        sys.exit(1)
