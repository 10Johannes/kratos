#!/usr/bin/env python3
"""kratos-release -- deterministic release tarball + CycloneDX SBOM + SHA256SUMS (W6.3).

Builds the release artifacts attached by `.github/workflows/release.yml`:

  kratos-<version>.tar.gz           tracked repository files (secrets/untracked files excluded)
  kratos-<version>.sbom.cdx.json    CycloneDX 1.5 SBOM (tooling manifest + release hash)
  SHA256SUMS                        sha256sum-compatible checksums for both files

The tarball is deterministic (sorted paths, zeroed mtime/uid/gid); the SBOM and checksums are
derived from the bytes actually written, so `sha256sum -c SHA256SUMS` and the workflow's
`gh attestation verify` operate on the same artifacts.

Usage:
  python scripts/kratos-release.py --version v0.1.0 [--out dist] [--commit <sha>] [--root .]
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_tracked_files(root: Path):
    """Return sorted tracked file paths relative to root, or None when not a git checkout."""
    try:
        proc = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                              capture_output=True, timeout=60)
        if proc.returncode != 0:
            return None
        out = proc.stdout.decode("utf-8", errors="replace")
        return sorted(p for p in out.split("\0") if p)
    except (OSError, subprocess.SubprocessError):
        return None


def fallback_files(root: Path):
    skip_dirs = {".git", ".pentest", "node_modules", "dist", "__pycache__", ".cline"}
    out = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in skip_dirs for part in rel.parts):
            continue
        if not p.is_file() or p.is_symlink():
            continue
        if rel.parts[:2] == ("docker", "secrets") and p.name != "wg0.conf.example":
            continue
        out.append(rel.as_posix())
    return out


def parse_tools_manifest(path: Path):
    """Parse docker/tools.yml into lightweight component entries (stdlib, no PyYAML needed)."""
    if not path.is_file():
        return []
    tools, cur = [], None
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^\s*-\s+name:\s*(\S+)\s*$", raw)
        if m:
            if cur:
                tools.append(cur)
            cur = {"name": m.group(1)}
            continue
        if cur is None:
            continue
        mm = re.match(r"^\s+(profile|strategy|license|package|module|repo|optional):\s*(.+?)\s*$", raw)
        if mm:
            cur[mm.group(1)] = mm.group(2).strip().strip("'\"")
    if cur:
        tools.append(cur)
    return tools


def build_sbom(version: str, commit: str, tar_name: str, tar_sha: str, root: Path):
    tools = parse_tools_manifest(root / "docker" / "tools.yml")
    components = []
    for t in sorted(tools, key=lambda x: x["name"]):
        props = [{"name": "kratos:profile", "value": t.get("profile", "")}]
        for key in ("strategy", "package", "module", "repo", "optional"):
            if t.get(key):
                props.append({"name": f"kratos:{key}", "value": t[key]})
        comp = {
            "type": "library",
            "bom-ref": f"tool:{t['name']}",
            "name": t["name"],
            "version": "tools.yml",
            "properties": props,
        }
        if t.get("license"):
            comp["licenses"] = [{"license": {"name": t["license"]}}]
        components.append(comp)
    # Include the release tarball itself as the root component hash, and key repo inputs as files.
    meta_props = [
        {"name": "kratos:commit", "value": commit},
        {"name": "kratos:release_tarball", "value": tar_name},
    ]
    if (root / "docker" / "tools.yml").is_file():
        meta_props.append({"name": "kratos:tools_yml_sha256",
                           "value": sha256_file(root / "docker" / "tools.yml")})
    for rel in ("scripts/kratos-release.py", ".github/workflows/release.yml"):
        p = root / rel
        if p.is_file():
            components.append({
                "type": "file",
                "bom-ref": f"file:{rel}",
                "name": rel,
                "hashes": [{"alg": "SHA-256", "content": sha256_file(p)}],
            })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"name": "kratos-release", "version": "1"}],
            "component": {
                "type": "application",
                "bom-ref": "kratos",
                "name": "kratos",
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": tar_sha}],
                "properties": meta_props,
            },
        },
        "components": components,
    }


def build_tarball(root: Path, version: str, dest: Path):
    files = git_tracked_files(root)
    if files is None:
        files = fallback_files(root)
    prefix = f"kratos-{version}"
    # Deterministic gzip (mtime=0) + tar metadata (mtime/uid/gid zeroed).
    with dest.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
                for rel in files:
                    p = root / rel
                    if not p.is_file() or p.is_symlink():
                        continue
                    info = tf.gettarinfo(str(p), arcname=f"{prefix}/{rel}")
                    info.mtime = 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mode = 0o755 if os.access(p, os.X_OK) else 0o644
                    with p.open("rb") as fh:
                        tf.addfile(info, fh)
    return len(files)


def main():
    ap = argparse.ArgumentParser(description="Build Kratos release artifacts with SBOM + checksums")
    ap.add_argument("--version", required=True, help="release version/tag, e.g. v0.1.0")
    ap.add_argument("--out", default="dist", help="output directory (default dist)")
    ap.add_argument("--commit", default=None, help="source commit (default: git rev-parse HEAD)")
    ap.add_argument("--root", type=Path, default=ROOT, help="repository root")
    args = ap.parse_args()
    version = args.version.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,60}", version):
        print("invalid version/tag (allowed: letters digits . _ -)", file=sys.stderr)
        return 1
    root = args.root.resolve()
    out = Path(args.out) if Path(args.out).is_absolute() else root / args.out
    out.mkdir(parents=True, exist_ok=True)
    commit = args.commit
    if not commit:
        try:
            commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                             text=True, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.SubprocessError):
            commit = "unknown"
    tar_name = f"kratos-{version}.tar.gz"
    sbom_name = f"kratos-{version}.sbom.cdx.json"
    tar_path = out / tar_name
    files = build_tarball(root, version, tar_path)
    tar_sha = sha256_file(tar_path)
    sbom = build_sbom(version, commit, tar_name, tar_sha, root)
    sbom_path = out / sbom_name
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8", newline="\n")
    # Self-check: SBOM parses and its root hash matches the tarball; checksums cover both.
    check = json.loads(sbom_path.read_text(encoding="utf-8"))
    if check["metadata"]["component"]["hashes"][0]["content"] != tar_sha:
        print("SBOM root hash mismatch", file=sys.stderr)
        return 1
    sums = [(tar_sha, tar_name), (sha256_file(sbom_path), sbom_name)]
    sums_text = "".join(f"{digest}  {name}\n" for digest, name in sorted(sums, key=lambda x: x[1]))
    sums_path = out / "SHA256SUMS"
    sums_path.write_text(sums_text, encoding="utf-8", newline="\n")
    print(f"release {version} ({commit[:12]}): {files} files")
    print(f"  {tar_path}  sha256={tar_sha}")
    print(f"  {sbom_path}  components={len(sbom['components'])}")
    print(f"  {sums_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
