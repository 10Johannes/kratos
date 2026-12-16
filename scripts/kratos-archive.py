#!/usr/bin/env python3
"""kratos-archive -- encrypted engagement archives, handover bundles and plaintext-tree checks.

Subcommands:
  keygen [--key-file PATH] [--force]     generate a 32-byte operator key (hex, 0600, never printed)
  archive <slug> [--encrypt] [--age RECIPIENT | --gpg RECIPIENT] [--key-file PATH] [--out DIR]
  handover <slug> [--encrypt ...] [--out DIR]   client handover bundle (report/findings/manifest)
  decrypt <file> [--key-file PATH] [--out PATH] built-in key-file archive decryption
  check [--root ROOT]                    flag plaintext engagement trees without a fresh encrypted archive

Encryption methods:
  --age / KRATOS_AGE_RECIPIENT   external `age -r <recipient>` (output .age)
  --gpg / KRATOS_GPG_RECIPIENT   external `gpg --recipient <id> --encrypt` (output .gpg)
  --key-file / default key       built-in operator key file (.pentest/keys/archive.key, output .enc)
The built-in key-file format is encrypt-then-MAC using HMAC-SHA256 (magic KRATOS-ENC1 + nonce + tag
+ ciphertext). It lets archival work without gpg/age installed; age/gpg are used when requested.
The operator key is never printed; keep it out of the repository and copy it offline.

Exit codes: 0 ok, 1 usage/operation error, 2 nothing to archive / check target error.
"""
import argparse
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAGIC = b"KRATOS-ENC1"
ENC_EXT = (".enc", ".age", ".gpg")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def engagement_dir(root: Path, slug: str) -> Path:
    eng = root / ".pentest" / "engagement" / slug
    if not eng.is_dir():
        raise SystemExit(f"engagement not found: {eng}")
    return eng


def archives_dir(root: Path, explicit=None) -> Path:
    d = Path(explicit) if explicit else root / ".pentest" / "archives"
    d.mkdir(parents=True, exist_ok=True)
    return d


def default_key_path(root: Path) -> Path:
    return root / ".pentest" / "keys" / "archive.key"


def write_key(path: Path, force: bool = False):
    if path.is_file() and not force:
        raise SystemExit(f"key file already exists: {path} (use --force to replace)")
    path.parent.mkdir(parents=True, exist_ok=True)
    secret = os.urandom(32)
    path.write_text(secret.hex() + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return secret


def load_key(path: Path) -> bytes:
    if not path.is_file():
        raise SystemExit(f"operator key file not found: {path} "
                         f"(run: kratos archive keygen --key-file {path})")
    try:
        raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        raise SystemExit(f"operator key file is not valid hex: {path}")
    if len(raw) < 32:
        raise SystemExit(f"operator key file is too short: {path}")
    return raw


def encrypt_bytes(data: bytes, key: bytes) -> bytes:
    nonce = os.urandom(16)
    enc_key = hmac.new(key, b"kratos-archive-enc" + nonce, hashlib.sha256).digest()
    mac_key = hmac.new(key, b"kratos-archive-mac" + nonce, hashlib.sha256).digest()
    out = bytearray(len(data))
    ctr = 0
    for off in range(0, len(data), 32):
        block = hmac.new(enc_key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
        chunk = data[off:off + 32]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ block[i]
        ctr += 1
    ct = bytes(out)
    tag = hmac.new(mac_key, MAGIC + nonce + ct, hashlib.sha256).digest()
    return MAGIC + nonce + tag + ct


def decrypt_bytes(blob: bytes, key: bytes) -> bytes:
    head = len(MAGIC) + 16 + 32
    if len(blob) < head or not blob.startswith(MAGIC):
        raise SystemExit("not a KRATOS-ENC1 archive")
    nonce = blob[len(MAGIC):len(MAGIC) + 16]
    tag = blob[len(MAGIC) + 16:head]
    ct = blob[head:]
    enc_key = hmac.new(key, b"kratos-archive-enc" + nonce, hashlib.sha256).digest()
    mac_key = hmac.new(key, b"kratos-archive-mac" + nonce, hashlib.sha256).digest()
    expected = hmac.new(mac_key, MAGIC + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise SystemExit("decryption failed: wrong operator key or corrupt archive")
    out = bytearray(len(ct))
    ctr = 0
    for off in range(0, len(ct), 32):
        block = hmac.new(enc_key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
        chunk = ct[off:off + 32]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ block[i]
        ctr += 1
    return bytes(out)


def encrypt_file(src: Path, method: str, recipient: str, key_file: Path, root: Path):
    """Return (encrypted_path, info dict). Removes the plaintext src after success."""
    if method == "builtin":
        if not key_file.is_file():
            if key_file == default_key_path(root):
                write_key(key_file)
                print(f"note: generated operator key at {key_file} - keep it offline", file=sys.stderr)
            else:
                load_key(key_file)
        key = load_key(key_file)
        out = src.with_name(src.name + ".enc")
        out.write_bytes(encrypt_bytes(src.read_bytes(), key))
        src.unlink()
        return out, {"method": "kratos-keyfile", "operator_key": str(key_file)}
    if method == "age":
        exe = shutil.which("age")
        if not exe:
            raise SystemExit("age not installed - use --gpg or --key-file (or install age)")
        out = src.with_name(src.name + ".age")
        subprocess.run([exe, "-r", recipient, "-o", str(out), str(src)], check=True)
        src.unlink()
        return out, {"method": "age", "recipient": recipient}
    if method == "gpg":
        exe = shutil.which("gpg2") or shutil.which("gpg")
        if not exe:
            raise SystemExit("gpg not installed - use --age or --key-file (or install gpg)")
        out = src.with_name(src.name + ".gpg")
        subprocess.run([exe, "--batch", "--yes", "--trust-model", "always",
                        "--recipient", recipient, "--output", str(out),
                        "--encrypt", str(src)], check=True)
        src.unlink()
        return out, {"method": "gpg", "recipient": recipient}
    raise SystemExit(f"unknown encryption method: {method}")


def choose_encryption(args):
    if getattr(args, "age", None):
        return "age", args.age
    if getattr(args, "gpg", None):
        return "gpg", args.gpg
    if os.environ.get("KRATOS_AGE_RECIPIENT"):
        return "age", os.environ["KRATOS_AGE_RECIPIENT"]
    if os.environ.get("KRATOS_GPG_RECIPIENT"):
        return "gpg", os.environ["KRATOS_GPG_RECIPIENT"]
    return "builtin", ""


def cmd_keygen(args):
    path = Path(args.key_file) if args.key_file else default_key_path(Path(args.root))
    write_key(path, force=args.force)
    print(f"operator key written: {path} (0600; value not printed; keep offline)")
    return 0


def make_tar_gz(items, dest: Path, arc_prefix: str, root: Path):
    """Create a tar.gz from [(path, arcname)] entries; skip symlinks; return (files, bytes)."""
    count = 0
    with tarfile.open(dest, "w:gz") as tf:
        for src, arcname in items:
            if not src.exists():
                continue
            if src.is_dir():
                prefix = arc_prefix if arcname in (".", "") else f"{arc_prefix}/{arcname}"
                for p in sorted(src.rglob("*")):
                    if p.is_symlink() or not p.is_file():
                        continue
                    rel = p.relative_to(src).as_posix()
                    tf.add(p, arcname=f"{prefix}/{rel}")
                    count += 1
            elif src.is_file() and not src.is_symlink():
                tf.add(src, arcname=f"{arc_prefix}/{arcname}")
                count += 1
    return count, dest.stat().st_size


def engagement_items(eng: Path):
    return [(eng, ".")]


def cmd_archive(args):
    root = Path(args.root)
    eng = engagement_dir(root, args.slug)
    out_dir = archives_dir(root, args.out)
    tmp_tar = out_dir / f".{args.slug}-{stamp()}.tar.gz.tmp"
    arc_prefix = args.slug
    files, size = make_tar_gz([(eng, ".")], tmp_tar, arc_prefix, root)
    plain_sha = sha256_file(tmp_tar)
    final_base = out_dir / f"{args.slug}-{stamp()}.tar.gz"
    if tmp_tar.exists():
        tmp_tar.replace(final_base)
    final_path = final_base
    encryption = {"method": "none"}
    encrypted = False
    if args.encrypt:
        method, recipient = choose_encryption(args)
        key_file = Path(args.key_file) if args.key_file else default_key_path(root)
        final_path, encryption = encrypt_file(final_base, method, recipient, key_file, root)
        encrypted = True
    digest = sha256_file(final_path)
    manifest = {
        "engagement": args.slug,
        "created": now(),
        "archive": final_path.name,
        "archive_path": str(final_path),
        "sha256": digest,
        "plaintext_sha256": plain_sha,
        "bytes": final_path.stat().st_size,
        "files": files,
        "encrypted": encrypted,
        "encryption": encryption,
    }
    sidecar = final_path.with_name(final_path.name + ".manifest.json")
    sidecar.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"archive: {final_path}")
    print(f"  sha256: {digest}")
    print(f"  files: {files}  encrypted: {encrypted}  method: {encryption.get('method')}")
    if encrypted and encryption.get("method") == "kratos-keyfile":
        print(f"  decrypt: kratos archive decrypt {final_path} --key-file {encryption['operator_key']}")
    elif encrypted and encryption.get("method") == "age":
        print(f"  decrypt: age -d -i <operator-identity> {final_path}")
    elif encrypted and encryption.get("method") == "gpg":
        print(f"  decrypt: gpg --decrypt {final_path}")
    print(f"  manifest: {sidecar}")
    return 0


def latest_encrypted_archive(root: Path, slug: str):
    d = root / ".pentest" / "archives"
    if not d.is_dir():
        return None
    candidates = [p for p in d.glob(f"{slug}-*.tar.gz*")
                  if p.is_file() and p.name.endswith(ENC_EXT)]
    return max(candidates, key=lambda p: p.stat().st_mtime) if candidates else None


def cmd_handover(args):
    root = Path(args.root)
    eng = engagement_dir(root, args.slug)
    out_dir = archives_dir(root, args.out)
    stage = out_dir / f".handover-{args.slug}-{stamp()}"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    included = []

    def copy_file(p: Path, rel: str):
        if p.is_file():
            dest = stage / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest)
            included.append(rel)

    report_dir = eng / "report"
    if report_dir.is_dir():
        for p in sorted(report_dir.rglob("*")):
            if p.is_file():
                copy_file(p, "report/" + p.relative_to(report_dir).as_posix())
    for name in ("findings.md", "findings.json", "retests.md", "coverage.md", "metadata.json",
                 "evidence/MANIFEST.json"):
        copy_file(eng / name, name)
    archive = latest_encrypted_archive(root, args.slug)
    archive_info = None
    if archive:
        archive_info = {"archive": archive.name, "sha256": sha256_file(archive),
                        "encrypted": True}
    else:
        print("warning: no encrypted engagement archive found - run "
              f"kratos archive {args.slug} --encrypt before handing over", file=sys.stderr)
    manifest = {
        "engagement": args.slug,
        "created": now(),
        "bundle": "handover",
        "archive": archive_info,
        "files": {},
    }
    for rel in included:
        manifest["files"][rel] = sha256_file(stage / rel)
    readme = [
        f"# Handover bundle - {args.slug}",
        "",
        f"Generated {manifest['created']}.",
        "",
        "This bundle contains the client deliverables and machine-readable findings/verification",
        "metadata. Raw evidence stays in the engagement tree / encrypted archive, not here.",
        "",
        f"Encrypted archive: {archive_info['archive'] if archive_info else 'NOT FOUND'}",
    ]
    if archive_info:
        readme.append(f"Archive sha256: {archive_info['sha256']}")
    readme.append("")
    (stage / "README.md").write_text("\n".join(readme), encoding="utf-8", newline="\n")
    manifest["files"]["README.md"] = sha256_file(stage / "README.md")
    (stage / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                          encoding="utf-8", newline="\n")
    tar_path = out_dir / f"handover-{args.slug}-{stamp()}.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        for p in sorted(stage.rglob("*")):
            if p.is_file():
                tf.add(p, arcname=f"handover-{args.slug}/{p.relative_to(stage).as_posix()}")
    shutil.rmtree(stage, ignore_errors=True)
    final_path = tar_path
    encryption = {"method": "none"}
    if args.encrypt:
        method, recipient = choose_encryption(args)
        key_file = Path(args.key_file) if args.key_file else default_key_path(root)
        final_path, encryption = encrypt_file(tar_path, method, recipient, key_file, root)
    manifest["handover_file"] = final_path.name
    manifest["handover_sha256"] = sha256_file(final_path)
    sidecar = final_path.with_name(final_path.name + ".manifest.json")
    sidecar.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"handover: {final_path}")
    print(f"  sha256: {manifest['handover_sha256']}")
    print(f"  files: {len(included) + 1}  encrypted: {args.encrypt}  "
          f"archive: {archive_info['archive'] if archive_info else 'MISSING'}")
    return 0


def cmd_decrypt(args):
    src = Path(args.file)
    if not src.is_file():
        raise SystemExit(f"archive not found: {src}")
    out = Path(args.out) if args.out else src.with_suffix("")
    if src.name.endswith(".enc"):
        key = load_key(Path(args.key_file) if args.key_file else default_key_path(Path(args.root)))
        out.write_bytes(decrypt_bytes(src.read_bytes(), key))
    elif src.name.endswith(".age"):
        exe = shutil.which("age")
        if not exe:
            raise SystemExit("age not installed")
        if not args.key_file:
            raise SystemExit("--key-file (age identity) required for .age archives")
        subprocess.run([exe, "-d", "-i", args.key_file, "-o", str(out), str(src)], check=True)
    elif src.name.endswith(".gpg"):
        exe = shutil.which("gpg2") or shutil.which("gpg")
        if not exe:
            raise SystemExit("gpg not installed")
        subprocess.run([exe, "--batch", "--yes", "--output", str(out), "--decrypt", str(src)],
                       check=True)
    else:
        raise SystemExit("not an encrypted archive (.enc/.age/.gpg)")
    print(f"decrypted: {out} ({out.stat().st_size} bytes, sha256 {sha256_file(out)[:16]}...)")
    return 0


def newest_mtime(path: Path) -> float:
    newest = 0.0
    for p in path.rglob("*"):
        if p.is_file() and not p.is_symlink():
            try:
                newest = max(newest, p.stat().st_mtime)
            except OSError:
                continue
    return newest


def cmd_check(args):
    root = Path(args.root)
    base = root / ".pentest" / "engagement"
    if not base.is_dir():
        return 0
    flagged = 0
    for eng in sorted(p for p in base.iterdir() if p.is_dir()):
        if not any(eng.rglob("*")):
            continue
        # ignore empty scaffolds with only metadata/scope? still a tree with client context
        archive = latest_encrypted_archive(root, eng.name)
        newest = newest_mtime(eng)
        if archive is None:
            print(f"WARN  plaintext engagement tree: {eng.name} - no encrypted archive "
                  f"(run: kratos archive {eng.name} --encrypt)")
            flagged += 1
        elif archive.stat().st_mtime < newest:
            print(f"WARN  plaintext engagement tree: {eng.name} - encrypted archive is older "
                  f"than engagement files (re-archive: kratos archive {eng.name} --encrypt)")
            flagged += 1
        else:
            print(f"OK    archived: {eng.name} -> {archive.name}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Kratos encrypted archives and handover bundles")
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("keygen")
    p.add_argument("--key-file", default=None)
    p.add_argument("--force", action="store_true")
    p.add_argument("--root", type=Path, default=ROOT)

    for name in ("archive", "handover"):
        p = sub.add_parser(name)
        p.add_argument("slug")
        p.add_argument("--encrypt", action="store_true")
        p.add_argument("--age", default=None, help="age recipient public key")
        p.add_argument("--gpg", default=None, help="gpg recipient key id")
        p.add_argument("--key-file", default=None, help="operator key file for built-in encryption")
        p.add_argument("--out", default=None, help="output directory (default .pentest/archives)")
        p.add_argument("--root", type=Path, default=ROOT)

    p = sub.add_parser("decrypt")
    p.add_argument("file")
    p.add_argument("--key-file", default=None)
    p.add_argument("--out", default=None)
    p.add_argument("--root", type=Path, default=ROOT)

    p = sub.add_parser("check")
    p.add_argument("--root", type=Path, default=ROOT)

    args = ap.parse_args()
    return {
        "keygen": cmd_keygen,
        "archive": cmd_archive,
        "handover": cmd_handover,
        "decrypt": cmd_decrypt,
        "check": cmd_check,
    }[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
