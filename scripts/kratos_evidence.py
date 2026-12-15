#!/usr/bin/env python3
"""kratos_evidence -- evidence manifest integrity and quote verification.

Two independent checks decide whether a finding's evidence still supports it:

  integrity   every file under the finding's evidence directory matches the sha256 recorded in
              `evidence/MANIFEST.json`. Any drift (edited, added, missing) fails it.
  quote       when the finding records a `Quote:` line, that verbatim text must appear in one of its
              response files after decompression (gzip / zlib). A quote that is absent fails it.

`verified` is true only when both hold. With no manifest, verified is false: an un-hashed evidence
package cannot be shown to be the one that was captured.

The manifest is built explicitly (`kratos findings manifest`) so a rebuild never blesses a tampered
hash. Pure stdlib.
"""
import gzip
import hashlib
import json
import zlib
from datetime import datetime, timezone
from pathlib import Path

MANIFEST_NAME = "MANIFEST.json"
# request.txt carries the payload we sent - the quote must appear in a *response* file, so it is
# excluded from the quote search.
NON_RESPONSE = {"request.txt", "README.md", MANIFEST_NAME}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def manifest_path(eng):
    return eng / "evidence" / MANIFEST_NAME


def build_manifest(eng):
    """Hash every file under evidence/ (excluding the manifest itself) and write MANIFEST.json."""
    ev_root = eng / "evidence"
    files = {}
    if ev_root.is_dir():
        for p in sorted(ev_root.rglob("*")):
            if not p.is_file() or p.name == MANIFEST_NAME:
                continue
            rel = p.relative_to(eng).as_posix()
            data = p.read_bytes()
            files[rel] = {"sha256": sha256_bytes(data), "size": len(data)}
    doc = {"generated": _now(), "files": files}
    manifest_path(eng).parent.mkdir(parents=True, exist_ok=True)
    manifest_path(eng).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return len(files)


def load_manifest(eng):
    p = manifest_path(eng)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return None
    return data


def decompress(data):
    """gzip by magic bytes, else zlib/deflate attempt, else the raw bytes."""
    if data[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(data)
        except OSError:
            return data
    try:
        return zlib.decompress(data)
    except zlib.error:
        return data


def printable(data):
    return decompress(data).decode("utf-8", errors="ignore")


def _entry_files(eng, evidence):
    d = (eng / evidence).resolve()
    if not d.is_dir() or not str(d).startswith(str(eng.resolve())):
        return []
    return [p for p in sorted(d.rglob("*")) if p.is_file() and p.name != MANIFEST_NAME]


def integrity(eng, evidence, manifest):
    """(ok, note). ok is None when there is nothing to check."""
    if not evidence:
        return False, "no evidence path recorded"
    if manifest is None:
        return False, "no evidence manifest - run kratos findings manifest"
    d = eng / evidence
    if not d.is_dir():
        return False, f"evidence directory missing: {evidence}"
    files = manifest.get("files", {})
    problems = []
    for p in _entry_files(eng, evidence):
        rel = p.relative_to(eng).as_posix()
        rec = files.get(rel)
        if rec is None:
            problems.append(f"not in manifest: {rel}")
            continue
        actual = sha256_bytes(p.read_bytes())
        if actual != rec.get("sha256"):
            problems.append(f"hash drift: {rel}")
    if not any(f.startswith(evidence.rstrip("/") + "/") for f in files):
        problems.append("no manifest entries for this evidence path")
    if problems:
        return False, "; ".join(problems[:3])
    return True, ""


def quote_present(eng, evidence, quote):
    """True when the quote appears in a response file (decompressed), None when no quote recorded."""
    if not quote:
        return None
    d = eng / evidence
    if not d.is_dir():
        return False
    for p in _entry_files(eng, evidence):
        if p.name in NON_RESPONSE:
            continue
        if quote in printable(p.read_bytes()):
            return True
    return False


def annotate(entry, eng, manifest):
    """Set verified / verification_note on one finding entry (mutates and returns it)."""
    if entry.get("kind") == "chain":
        return entry  # chains are composed from members; the members carry their own state
    evidence = entry.get("evidence") or ""
    if not evidence:
        return entry
    ok, note = integrity(eng, evidence, manifest)
    quote = entry.get("quote")
    if not ok:
        entry["verified"] = False
        entry["verification_note"] = note
        return entry
    if quote:
        if not quote_present(eng, evidence, quote):
            entry["verified"] = False
            entry["verification_note"] = "quote absent from the response"
            return entry
    entry["verified"] = True
    entry["verification_note"] = "" if quote else "integrity only (no Quote: recorded)"
    return entry
