#!/usr/bin/env python3
"""kratos-oob -- out-of-band callback harness for the blind classes.

Five playbooks (vuln-ssrf, vuln-xxe, vuln-rce, vuln-log-injection, vuln-lfi) tell the
operator to "poll the callback log" for a hit on `<engagement_id>.<interactsh-domain>`.
Nothing in the toolkit produced that log, so a blind finding had no evidence path.

  init    record the engagement's OOB domain, allow it as `service:` in scope.txt,
          write the marker and the hits ledger.
  ingest  fold interactsh-client JSONL (or plain text) into evidence/oob/oob.jsonl,
          de-duplicated, tagged with whether the engagement marker is present.
  list    the hits, oldest first.
  status  domain, hit counts, last hit.

It never talks to the interactsh server. Registration and streaming belong to
interactsh-client (already in the image); `ingest` is a one-shot read of its -o file,
because a daemon outliving its engagement is exactly what killed traffic capture.

Usage:
  python scripts/kratos-oob.py init --domain <engid>.oast.pro
  docker exec kratos-tools interactsh-client -json -o /engagements/<slug>/evidence/oob/client.jsonl
  python scripts/kratos-oob.py ingest
  python scripts/kratos-oob.py list

Exit codes: 0 ok, 1 usage/engagement error, 2 nothing to report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
HIT_FILE = "oob.jsonl"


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


def read_json(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        sys.exit(f"{path.name} is not valid JSON: {exc}")


def write_json(path: Path, data: dict):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def engagement_id(eng: Path) -> str:
    meta = read_json(eng / "metadata.json")
    return str(meta.get("engagement_id") or eng.name)


def scope_lines(eng: Path) -> list[str]:
    f = eng / "scope.txt"
    if not f.is_file():
        return []
    return f.read_text(encoding="utf-8-sig").splitlines()


def parse_scope(lines: list[str]) -> list[tuple[str, str]]:
    out = []
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("!"):
            continue
        kind, _, value = line.partition(":")
        if value:
            out.append((kind.strip().lower(), value.strip().lower()))
    return out


def cmd_init(eng: Path, domain: str) -> int:
    domain = domain.strip().lower().strip(".")
    if not DOMAIN_RE.match(domain):
        print(f"REFUSED: '{domain}' is not a hostname (expected e.g. eng-123.oast.pro)", file=sys.stderr)
        return 1

    # The callback host must never be a target: a `host:` entry would make every
    # playbook's canary an in-scope asset and invite testing our own collector.
    for kind, value in parse_scope(scope_lines(eng)):
        if kind == "service":
            continue
        if domain == value or domain.endswith("." + value):
            print(
                f"REFUSED: '{domain}' falls under the in-scope {kind}:{value}. "
                "Point OOB at a host outside the target set (a `service:` entry).",
                file=sys.stderr,
            )
            return 1

    lines = scope_lines(eng)
    entry = f"service:{domain}"
    if not any(ln.split("#", 1)[0].strip().lower() == entry for ln in lines):
        lines.append(entry)
        f = eng / "scope.txt"
        f.write_text("\n".join(lines).rstrip("\n") + "\n", encoding="utf-8")
        print(f"scope: appended {entry} (reachable, not a target)")

    meta = read_json(eng / "metadata.json")
    meta["oob"] = {"domain": domain, "created": now()}
    write_json(eng / "metadata.json", meta)

    oob_dir = eng / "evidence" / "oob"
    oob_dir.mkdir(parents=True, exist_ok=True)
    marker = str(meta.get("engagement_id") or eng.name)
    (oob_dir / "marker.txt").write_text(
        f"marker: pwned-{marker}\nhost: {marker}.{domain}\n", encoding="utf-8")
    hit_path = oob_dir / HIT_FILE
    if not hit_path.is_file():
        hit_path.write_text("", encoding="utf-8")

    print(f"engagement: {eng.name}")
    print(f"  oob domain: {domain}")
    print(f"  marker:     pwned-{marker}  ({marker}.{domain})")
    print(f"  hits:       {hit_path}")
    print("  client:     docker exec kratos-tools interactsh-client -json -o "
          f"/engagements/{eng.name}/evidence/oob/client.jsonl")
    return 0


def _hit_from_row(row: dict, domain: str, marker: str) -> dict | None:
    full = str(row.get("full-id") or row.get("full_id") or row.get("host") or "")
    for key in ("unique-id", "unique_id"):
        if not full and row.get(key):
            full = f"{row[key]}.{domain}"
    full = full.strip().lower().rstrip(".")
    if full and "." not in full:
        # interactsh writes the bare registration id in `full-id`; the queried name is
        # `<id>.<server>`, so the domain has to be added back before the membership test.
        full = f"{full}.{domain}"
    if not full:
        return None
    if not (full == domain or full.endswith("." + domain)):
        return None
    raw = row.get("raw-request") or row.get("raw_request") or ""
    blob = f"{full} {raw}".lower()
    return {
        "id": hashlib.sha1(f"{full}|{row.get('timestamp', '')}|{raw[:200]}".encode()).hexdigest()[:16],
        "ts": str(row.get("timestamp") or now()),
        "protocol": str(row.get("protocol") or "unknown").lower(),
        "full_id": full,
        "q_type": str(row.get("q-type") or row.get("q_type") or ""),
        "remote": str(row.get("remote-address") or row.get("remote_address") or ""),
        "tagged": marker.lower() in blob,
        "raw": str(raw)[:500],
    }


def _hit_from_text(line: str, domain: str, marker: str) -> dict | None:
    if domain not in line.lower():
        return None
    m = re.search(rf"[a-z0-9][a-z0-9.-]*\.{re.escape(domain)}", line, re.I)
    full = (m.group(0) if m else domain).lower()
    return {
        "id": hashlib.sha1(f"{full}|{line[:200]}".encode()).hexdigest()[:16],
        "ts": now(),
        "protocol": "unknown",
        "full_id": full,
        "q_type": "",
        "remote": "",
        "tagged": marker.lower() in line.lower(),
        "raw": line[:500],
    }


def cmd_ingest(eng: Path, path: Path) -> int:
    meta = read_json(eng / "metadata.json")
    domain = str((meta.get("oob") or {}).get("domain") or "").lower()
    if not domain:
        print("REFUSED: no OOB domain recorded - run: kratos-oob.py init --domain <host>",
              file=sys.stderr)
        return 1
    if not path.is_file():
        print(f"nothing to ingest: {path} does not exist")
        return 2
    marker = str(meta.get("engagement_id") or eng.name)

    hit_path = eng / "evidence" / "oob" / HIT_FILE
    hit_path.parent.mkdir(parents=True, exist_ok=True)
    known = set()
    if hit_path.is_file():
        for raw in hit_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            try:
                known.add(json.loads(raw).get("id"))
            except json.JSONDecodeError:
                continue

    new = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        hit = None
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                row = None
            if isinstance(row, dict):
                hit = _hit_from_row(row, domain, marker)
        if hit is None:
            hit = _hit_from_text(line, domain, marker)
        if hit and hit["id"] not in known:
            known.add(hit["id"])
            new.append(hit)

    if new:
        with hit_path.open("a", encoding="utf-8") as fh:
            for hit in new:
                fh.write(json.dumps(hit) + "\n")
    total = sum(1 for _ in hit_path.read_text(encoding="utf-8-sig").splitlines() if _.strip()) \
        if hit_path.is_file() else 0
    print(f"ingested {len(new)} new hit(s), {total} total")
    for hit in new:
        flag = "marker" if hit["tagged"] else "untagged"
        print(f"  {hit['protocol']:<7} {flag:<8} {hit['full_id']}  {hit['remote']}")
    return 0


def read_hits(eng: Path) -> list[dict]:
    hit_path = eng / "evidence" / "oob" / HIT_FILE
    out = []
    if not hit_path.is_file():
        return out
    for raw in hit_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        try:
            out.append(json.loads(raw))
        except json.JSONDecodeError:
            continue
    return out


def cmd_list(eng: Path) -> int:
    hits = read_hits(eng)
    if not hits:
        print("no OOB hits recorded")
        return 2
    for hit in hits:
        flag = "marker" if hit.get("tagged") else "untagged"
        print(f"{hit.get('ts')}  {hit.get('protocol', '?'):<7} {flag:<8} "
              f"{hit.get('full_id')}  {hit.get('remote', '')}")
    return 0


def cmd_status(eng: Path) -> int:
    meta = read_json(eng / "metadata.json")
    oob = meta.get("oob") or {}
    hits = read_hits(eng)
    tagged = [h for h in hits if h.get("tagged")]
    print(f"engagement: {eng.name}")
    print(f"  domain: {oob.get('domain') or '(none - run init)'}")
    print(f"  hits:   {len(hits)} ({len(tagged)} carrying the engagement marker)")
    if hits:
        print(f"  last:   {hits[-1].get('ts')}  {hits[-1].get('full_id')}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Kratos out-of-band callback harness")
    ap.add_argument("command", choices=["init", "ingest", "list", "status"])
    ap.add_argument("--domain", default="")
    ap.add_argument("--file", default="")
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    args = ap.parse_args()

    root = Path(args.root)
    eng = find_engagement(root, args.engagement)
    if args.command == "init":
        if not args.domain:
            print("usage: kratos-oob.py init --domain <engid>.oast.pro", file=sys.stderr)
            return 1
        return cmd_init(eng, args.domain)
    if args.command == "ingest":
        path = Path(args.file) if args.file else eng / "evidence" / "oob" / "client.jsonl"
        return cmd_ingest(eng, path)
    if args.command == "list":
        return cmd_list(eng)
    return cmd_status(eng)


if __name__ == "__main__":
    sys.exit(main())
