#!/usr/bin/env python3
"""kratos-state -- build the engagement state model.

Turns what a run leaves behind into queryable state:

  ledger.jsonl  -> runs, targets, blast-radius notes
  scope.txt     -> the coverage denominator
  logs/**,      -> observed assets (hosts, IPs, services, endpoints)
  evidence/**

Outputs, in the engagement directory:

  findings.json   machine-readable findings (mirrors findings.md)
  graph.db        SQLite: assets, edges, scope coverage, run history

Usage:
  python scripts/kratos-state.py build [--engagement <slug>] [--root <repo>]
  python scripts/kratos-state.py coverage [--engagement <slug>]

Exit codes: 0 ok, 1 usage/engagement error, 2 nothing to build.
"""
import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kratos_criticality as crit  # noqa: E402  (path is set up first)
import kratos_evidence as kev  # noqa: E402

URL_RE = re.compile(r"https?://[^\s\"'<>)]+", re.I)
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
NMAP_HOST_RE = re.compile(r"^Nmap scan report for\s+(\S+?)\s*(?:\((\d{1,3}(?:\.\d{1,3}){3})\))?\s*$", re.I)
NMAP_PORT_RE = re.compile(r"^(\d{1,5})/(tcp|udp)\s+open\s+(\S+)?", re.I)
HOSTLABEL_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)
REQUEST_CAPTURE_RE = re.compile(r"^([A-Z]{3,7})\s+(\S+)\s+HTTP/\d", re.M)

SKIP_SUFFIX = {
    "txt", "conf", "json", "log", "js", "php", "html", "htm", "xml", "yml", "yaml", "md",
    "py", "sh", "ps1", "go", "exe", "dll", "so", "bin", "zip", "tar", "gz", "jpg", "png",
    "svg", "css", "sql", "bak", "min", "map", "ico", "toml", "woff", "woff2", "ttf", "pdf",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL,              -- root_domain|subdomain|ip|service|endpoint
  value TEXT NOT NULL,
  parent_id INTEGER REFERENCES assets(id),
  first_seen TEXT,
  last_seen TEXT,
  UNIQUE (kind, value)
);
CREATE TABLE IF NOT EXISTS edges (
  src INTEGER NOT NULL REFERENCES assets(id),
  dst INTEGER NOT NULL REFERENCES assets(id),
  rel TEXT NOT NULL,
  UNIQUE (src, dst, rel)
);
CREATE TABLE IF NOT EXISTS scope (
  kind TEXT NOT NULL,              -- host|ip|cidr
  value TEXT NOT NULL,
  tested INTEGER NOT NULL DEFAULT 0,
  asset_id INTEGER,
  PRIMARY KEY (kind, value)
);
CREATE TABLE IF NOT EXISTS runs (
  ts TEXT, cmd TEXT, class TEXT, exit INTEGER, targets TEXT
);
CREATE TABLE IF NOT EXISTS tool_findings (
  tool TEXT NOT NULL,              -- nuclei|... (structured output, unreviewed)
  template TEXT NOT NULL,
  severity TEXT,
  name TEXT,
  host TEXT,
  matched_at TEXT,
  seen TEXT,
  UNIQUE (tool, template, matched_at)
);
"""

# Structured tool output lives beside this script so the parsers are importable.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import kratos_parsers as kp  # noqa: E402  (path is set up first)


def read_sessions(eng: Path):
    """C2 session records, if the engagement has any."""
    path = eng / "sessions.json"
    if not path.is_file():
        return []
    try:
        return json.loads(path.read_text(encoding="utf-8-sig")).get("sessions", [])
    except json.JSONDecodeError:
        return []


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def find_engagement(root: Path, slug: str | None) -> Path:
    base = root / ".pentest" / "engagement"
    # Same precedence as kx, the MCP server and the report: an explicit --engagement wins, then
    # KRATOS_ENGAGEMENT (which kx exports on every call), then the single-engagement shortcut.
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
                continue  # dangling symlink (a stale /engagements/current) must not break discovery
        dirs.sort()
    if len(dirs) == 1:
        return dirs[0]
    if not dirs:
        sys.exit("no engagement found - run engagement-start first")
    sys.exit("multiple engagements - pass --engagement <slug>")


def read_scope(eng: Path):
    f = eng / "scope.txt"
    out = []
    if not f.is_file():
        return out
    for raw in f.read_text(encoding="utf-8-sig").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("!"):
            continue
        kind, _, value = line.partition(":")
        if value:
            out.append((kind.strip().lower(), value.strip()))
    return out


def read_runs(eng: Path):
    f = eng / "ledger.jsonl"
    runs = []
    if not f.is_file():
        return runs
    # utf-8-sig: Windows-written ledgers may carry a BOM; a strict reader would drop line 1.
    for raw in f.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if obj.get("event") == "exec":
            runs.append(obj)
    return runs


def iter_log_text(eng: Path):
    # Evidence directories contain two things that must not become graph assets: front-end bundles
    # (thousands of library hostnames) and our own Markdown write-ups (which quote attacker-supplied
    # payloads such as `Origin: https://evil.example`). Only tool output and captured bodies are read.
    skip_suffix = {".md", ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
                   ".svg", ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".gz"}
    for sub in ("logs", "evidence"):
        d = eng / sub
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if p.suffix.lower() in skip_suffix:
                continue
            if p.is_file() and p.stat().st_size <= 8_000_000:
                try:
                    yield p, p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue


def classify_host(host: str):
    if IP_RE.fullmatch(host):
        return "ip"
    labels = host.lower().split(".")
    if len(labels) <= 2:
        return "root_domain"
    return "subdomain"


def collect(eng: Path, runs):
    """Return (observations, services, hits).

    observations is a set of (kind, value) pairs; services is a list of
    (host, port, proto, name, product, version); hits are structured tool detections.
    """
    obs = set()
    services = []  # (host, port, proto, name, product, version)
    hits = []

    for run in runs:
        for target in str(run.get("targets", "")).split(","):
            target = target.strip()
            if not target:
                continue
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", target):
                obs.add(("ip", target))
            else:
                obs.add((classify_host(target), target.lower()))

    for path, text in iter_log_text(eng):
        # Structured output first: nmap XML/text, nuclei JSONL, httpx, ffuf. The generic scan
        # below still runs, so an unrecognised format degrades to what it always did.
        parsed = kp.parse(text)
        obs |= parsed.hosts
        obs |= {("endpoint", e) for e in parsed.endpoints}
        services.extend(parsed.services)
        hits.extend(parsed.hits)

        # A captured request is payload plus one real target. Its header values are what we sent
        # (Origin, X-Forwarded-Host, injected hosts) and must not become assets; only the request
        # line and Host header describe where the request actually went.
        req = REQUEST_CAPTURE_RE.match(text.lstrip())
        if req:
            target_path = req.group(2)
            host_m = re.search(r"^Host:\s*(\S+)\s*$", text, re.M | re.I)
            if host_m:
                host = host_m.group(1).lower()
                obs.add(("ip", host) if IP_RE.fullmatch(host) else (classify_host(host), host))
                if target_path.startswith(("http://", "https://")):
                    obs.add(("endpoint", target_path.split("?")[0]))
                else:
                    obs.add(("endpoint", f"https://{host}{target_path.split('?')[0]}"))
            continue

        for url in URL_RE.findall(text):
            m = re.match(r"https?://([^/:]+)(:\d+)?(/[^?#\s]*)?", url, re.I)
            if not m:
                continue
            host, port, tail = m.group(1).lower(), m.group(2), m.group(3) or "/"
            obs.add(("ip", host) if IP_RE.fullmatch(host) else (classify_host(host), host))
            obs.add(("endpoint", f"https://{host}{port or ''}{tail.split('?')[0]}"))
        for ip in IP_RE.findall(text):
            obs.add(("ip", ip))

        # Hostnames are only harvested from text output (nmap, ferox, dig). HTML and captured
        # responses carry page text — `<title>ESim.Cloud</title>`, `onload="this.media='all'"` —
        # whose URL targets are already covered by the URL scan above.
        is_markup = path.suffix.lower() in (".html", ".htm") or text.lstrip().startswith("HTTP/")
        if not is_markup:
            for host in HOSTLABEL_RE.findall(text):
                host = host.lower().strip(".")
                tld = host.rsplit(".", 1)[-1]
                if tld in SKIP_SUFFIX or host.endswith((".local", ".internal")):
                    continue
                obs.add((classify_host(host), host))

    return obs, services, hits


def build(root: Path, slug: str | None):
    eng = find_engagement(root, slug)
    slug = eng.name
    scope = read_scope(eng)
    runs = read_runs(eng)
    obs, services, hits = collect(eng, runs)

    # One node per service identity (host:port/proto); keep the richest detail string, since nmap
    # XML and nmap text describe the same service with different amounts of information.
    best = {}
    for host, port, proto, name, product, version in services:
        detail = " ".join(x for x in (name, product, version) if x)
        key = (host, port, proto)
        # A port with no product string (masscan's whole output, for one) still has to become a
        # node: comparing lengths alone dropped every empty detail, so those services vanished.
        if key not in best or len(detail) > len(best[key]):
            best[key] = detail
    for (host, port, proto), detail in best.items():
        obs.add(("service", f"{host}:{port}/{proto}" + (f" {detail}" if detail else "")))

    if not obs and not scope:
        print("nothing to build: no scope entries, ledger runs, or logs")
        return 2

    db = sqlite3.connect(eng / "graph.db")
    db.executescript(SCHEMA)
    db.execute("DELETE FROM assets")
    db.execute("DELETE FROM edges")
    db.execute("DELETE FROM scope")
    db.execute("DELETE FROM runs")
    db.execute("DELETE FROM tool_findings")

    stamp = now()
    ids = {}

    def upsert(kind, value, parent=None):
        cur = db.execute("SELECT id FROM assets WHERE kind=? AND value=?", (kind, value))
        row = cur.fetchone()
        if row:
            db.execute("UPDATE assets SET last_seen=? WHERE id=?", (stamp, row[0]))
            aid = row[0]
        else:
            aid = db.execute(
                "INSERT INTO assets (kind, value, first_seen, last_seen) VALUES (?,?,?,?)",
                (kind, value, stamp, stamp),
            ).lastrowid
        if parent and parent != aid:
            db.execute("UPDATE assets SET parent_id=? WHERE id=?", (parent, aid))
            db.execute("INSERT OR IGNORE INTO edges (src,dst,rel) VALUES (?,?,?)", (aid, parent, "belongs_to"))
        ids[(kind, value)] = aid
        return aid

    # hosts first, then children, so parents exist
    for kind, value in sorted(obs, key=lambda kv: ({"root_domain": 0, "subdomain": 1, "ip": 2}.get(kv[0], 3), kv[1])):
        if kind == "endpoint":
            continue
        parent = None
        if kind in ("subdomain", "service"):
            host = value.split(":")[0]
            parent = ids.get((classify_host(host), host)) or ids.get(("ip", host))
            if parent is None:
                parent = upsert("root_domain" if kind == "subdomain" else "ip",
                                ".".join(host.split(".")[-2:]) if kind == "subdomain" else host)
        upsert(kind, value, parent)

    for kind, value in sorted(o for o in obs if o[0] == "endpoint"):
        host = re.match(r"https?://([^/:]+)", value, re.I)
        parent = None
        if host:
            h = host.group(1).lower()
            parent = ids.get((classify_host(h), h)) or ids.get(("ip", h))
        upsert("endpoint", value, parent)

    for kind, value in scope:
        aid = None
        for (k, v), i in ids.items():
            if kind == "ip" and v == value:
                aid = i
                break
            if kind == "host" and v == value:
                aid = i
                break
            if kind == "cidr" and IP_RE.fullmatch(v) and _in_cidr(v, value):
                aid = i
                break
        tested = 1 if aid else 0
        db.execute("INSERT OR REPLACE INTO scope (kind,value,tested,asset_id) VALUES (?,?,?,?)",
                   (kind, value, tested, aid))

    for run in runs:
        db.execute("INSERT INTO runs (ts,cmd,class,exit,targets) VALUES (?,?,?,?,?)",
                   (run.get("ts"), run.get("cmd"), run.get("class"), run.get("exit"), run.get("targets")))

    # Structured tool detections are recorded as unreviewed observations, never as findings:
    # a nuclei hit still needs operator triage before it belongs in findings.md.
    for hit in hits:
        db.execute(
            "INSERT OR IGNORE INTO tool_findings (tool,template,severity,name,host,matched_at,seen)"
            " VALUES (?,?,?,?,?,?,?)",
            (hit.get("tool"), hit.get("template"), hit.get("severity"), hit.get("name"),
             hit.get("host"), hit.get("matched_at"), now()))
    db.commit()

    counts = dict(db.execute("SELECT kind, COUNT(*) FROM assets GROUP BY kind").fetchall())
    tested = db.execute("SELECT COUNT(*) FROM scope WHERE tested=1").fetchone()[0]
    total_scope = db.execute("SELECT COUNT(*) FROM scope").fetchone()[0]
    hit_counts = dict(db.execute(
        "SELECT severity, COUNT(*) FROM tool_findings GROUP BY severity").fetchall())
    db.close()

    write_findings(eng, slug)

    print(f"engagement: {slug}")
    print(f"  assets: {sum(counts.values())} {counts}")
    print(f"  scope coverage: {tested}/{total_scope} entries observed")
    if hit_counts:
        pretty = ", ".join(f"{k or 'unknown'} {v}" for k, v in sorted(hit_counts.items()))
        print(f"  tool detections (unreviewed): {sum(hit_counts.values())} [{pretty}]")
    print(f"  runs: {len(runs)}")
    print(f"  wrote: {eng / 'graph.db'}")
    return 0


def _in_cidr(ip: str, cidr: str):
    try:
        net, bits = cidr.split("/", 1)
        bits = int(bits)
        ipb = [int(x) for x in ip.split(".")]
        nb = [int(x) for x in net.split(".")]
    except (ValueError, AttributeError):
        return False
    if len(ipb) != 4 or len(nb) != 4:
        return False
    v = (ipb[0] << 24) | (ipb[1] << 16) | (ipb[2] << 8) | ipb[3]
    n = (nb[0] << 24) | (nb[1] << 16) | (nb[2] << 8) | nb[3]
    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF if bits else 0
    return (v & mask) == (n & mask)


# F- entries are findings, C- entries are exploit chains (see playbooks/_meta/exploit-chains).
# A C- heading used to be dropped silently here, which is why the chain machinery starts at this
# regex: nothing downstream can see an entry this pattern does not match.
FINDING_ENTRY_RE = re.compile(r"^##\s+([FC]-\d+)\s+(.+?)\s+[--\u2013\u2014]{1,2}\s+(\S+)\s*$", re.M)
CLASS_RE = re.compile(r"Class:\s*(.*?)(?=\s*(?:CVSS:|Tags:|\u00b7|\||$))", re.M)
CVSS_RE = re.compile(r"CVSS:\s*(.*?)(?=\s*(?:Tags:|\u00b7|\||$))", re.M)
TAGS_RE = re.compile(r"Tags:\s*(.+)$", re.M)
TARGET_RE = re.compile(r"Target:\s*([^\s]+)")
EVIDENCE_RE = re.compile(r"Evidence:\s*(evidence/[^\s]+)")
# The arrow in a `Chain:` line is decoration: `->`, `>>` and `→` all mean the same thing, and the
# order of the ids is execution order.
CHAIN_RE = re.compile(r"^[-\t ]*Chain:[ \t]*(.+?)[ \t]*$", re.M)
ID_TOKEN_RE = re.compile(r"[FC]-\d+")
RUNG_RE = re.compile(r"^[-\t ]*Rung:[ \t]*(\S+)", re.M)
# Optional verbatim evidence quote. A finding that records one is `verified` only when that text
# still appears in its response-evidence (after decompression) - see kratos_evidence.py.
QUOTE_RE = re.compile(r"^[-\t ]*Quote:[ \t]*(.+?)[ \t]*$", re.M)
# `E0-negative` is a rung: a probe that established absence is recorded, not deleted.
RUNG_VOCAB = ("E0", "E1", "E2", "E3", "E0-negative")


def parse_finding_block(block: str) -> dict:
    """Pull the conventions bullet fields out of one finding block.

    Missing fields stay None/[] - nothing is inferred from a neighbouring finding.
    """
    out = {"class": None, "cvss": None, "tags": [], "target": None, "evidence": None,
           "members": [], "rung": None, "quote": None}
    m = CLASS_RE.search(block)
    if m:
        out["class"] = m.group(1).strip()
    m = QUOTE_RE.search(block)
    if m:
        out["quote"] = m.group(1).strip()
    m = CVSS_RE.search(block)
    if m:
        out["cvss"] = m.group(1).strip()
    m = TAGS_RE.search(block)
    if m:
        out["tags"] = [t.strip() for t in re.split(r"[,/]", m.group(1)) if t.strip()]
    m = TARGET_RE.search(block)
    if m:
        out["target"] = m.group(1).strip()
    m = EVIDENCE_RE.search(block)
    if m:
        out["evidence"] = m.group(1).strip()
    m = CHAIN_RE.search(block)
    if m:
        # Order is execution order; a repeated id is a typo, not a second visit. De-duplicating
        # keeps the constituents table and the report counts honest.
        members = []
        for token in ID_TOKEN_RE.findall(m.group(1)):
            if token not in members:
                members.append(token)
        out["members"] = members
    m = RUNG_RE.search(block)
    if m:
        raw = m.group(1).strip().rstrip(",;.")
        canonical = {v.lower(): v for v in RUNG_VOCAB}
        out["rung"] = canonical.get(raw.lower(), raw)
    return out


def load_asset_index(eng: Path) -> dict:
    """host -> 'kind:value' from graph.db, used to bind a finding to an asset."""
    db_path = eng / "graph.db"
    index = {}
    if not db_path.is_file():
        return index
    try:
        db = sqlite3.connect(db_path)
        for kind, value in db.execute("SELECT kind, value FROM assets"):
            index[str(value).lower()] = f"{kind}:{value}"
        db.close()
    except sqlite3.Error:
        return {}
    return index


def write_findings(eng: Path, slug: str):
    """Build findings.json from findings.md; never overwrite an operator edit."""
    path = eng / "findings.json"
    data = {"engagement": slug, "generated": now(), "findings": []}
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except json.JSONDecodeError as exc:
            # Silently resetting here would discard every operator edit (severity, status, retest
            # history) without saying so. Rebuild from findings.md, but say why.
            print(f"findings.json is not valid JSON ({exc}); rebuilding from findings.md",
                  file=sys.stderr)

    existing = {f.get("id"): f for f in data.get("findings", []) if isinstance(f, dict)}
    assets = load_asset_index(eng)

    md = eng / "findings.md"
    if md.is_file():
        # utf-8-sig: PowerShell's `Set-Content -Encoding UTF8` writes a BOM, and a strict utf-8
        # read leaves it in front of the first heading so the first finding is silently dropped.
        text = md.read_text(encoding="utf-8-sig", errors="replace")
        matches = list(FINDING_ENTRY_RE.finditer(text))
        seen = {m.group(1) for m in matches}
        rejected = set()
        for i, m in enumerate(matches):
            fid = m.group(1)
            title = m.group(2).strip()
            severity = m.group(3).strip()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            parsed = parse_finding_block(text[m.end():end])

            is_chain = fid.startswith("C-")
            if is_chain and len(parsed["members"]) < 2:
                # A one-link chain is a finding. Refusing it is louder than filing it.
                print(f"chain {fid} has fewer than two links - a one-link chain is a finding",
                      file=sys.stderr)
                rejected.add(fid)
                continue

            asset = None
            if parsed["target"]:
                host = re.sub(r"^https?://", "", parsed["target"]).split("/")[0].split(":")[0].lower()
                asset = assets.get(host)

            entry = existing.get(fid)
            if entry is None:
                entry = {
                    "id": fid,
                    "title": title,
                    "severity": severity,
                    "class": parsed["class"],
                    "asset": asset,
                    "cvss": parsed["cvss"],
                    "tags": parsed["tags"],
                    "evidence": parsed["evidence"],
                    "status": "open",
                    "recorded": now(),
                }
                if parsed["quote"]:
                    entry["quote"] = parsed["quote"]
                data.setdefault("findings", []).append(entry)
                existing[fid] = entry
            else:
                # fill blanks only; an operator edit always wins
                for key, value in (("class", parsed["class"]), ("asset", asset),
                                   ("cvss", parsed["cvss"]), ("evidence", parsed["evidence"]),
                                   ("quote", parsed["quote"])):
                    if not entry.get(key) and value:
                        entry[key] = value
                if parsed["quote"]:
                    entry["quote"] = parsed["quote"]
                if not entry.get("tags") and parsed["tags"]:
                    entry["tags"] = parsed["tags"]
                entry.setdefault("title", title)
                entry.setdefault("severity", severity)

            # `rung` applies to both kinds: an F- entry can be an E0 observation or an E0-negative
            # probe, and the report needs the value to keep it out of the findings list. Fill-only,
            # so an operator edit wins for findings; chains refresh it below.
            if parsed["rung"] and not entry.get("rung"):
                entry["rung"] = parsed["rung"]

            if is_chain:
                # D5 option B: a chain is re-scored as links are proven, so its severity and title
                # track the heading. F- entries keep setdefault semantics above, where an operator
                # edit in findings.json always wins.
                entry["kind"] = "chain"
                entry["title"] = title
                entry["severity"] = severity
                entry["members"] = parsed["members"]
                if parsed["rung"]:
                    entry["rung"] = parsed["rung"]
                entry["broken"] = False        # recomputed against the surviving ids below

        # Membership drift: a chain whose link no longer exists is a false claim in the deliverable,
        # so it stays in state, says so, and is rendered as broken rather than silently pruned.
        all_ids = seen | rejected
        for entry in data.get("findings", []):
            if entry.get("kind") != "chain" or entry.get("id") not in seen:
                continue    # a chain withdrawn from findings.md is pruned below, not diagnosed
            missing = [str(member) for member in (entry.get("members") or []) if member not in all_ids]
            for member in missing:
                print(f"chain {entry.get('id')} references missing {member}", file=sys.stderr)
            if missing:
                entry["broken"] = True

        # findings.md is the source of truth for whether a finding exists: a withdrawn finding
        # must not linger in state and keep appearing in the report. Field edits on surviving
        # entries are preserved above. A chain rejected above is dropped for the same reason.
        data["findings"] = [f for f in data.get("findings", [])
                            if f.get("id") in seen and f.get("id") not in rejected]

    # The criticality gate: a severity claim carries the artifact that earns it, or says it does not.
    # Additive fields, so a reader that predates them simply ignores them.
    manifest = kev.load_manifest(eng)
    for entry in data.get("findings", []):
        crit.annotate(entry, eng)
        # Verified means: evidence hashes match MANIFEST.json, and a recorded Quote still appears
        # in the response evidence (after decompression).
        kev.annotate(entry, eng, manifest)

    data["engagement"] = slug
    data["generated"] = now()
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def coverage(root: Path, slug: str | None):
    eng = find_engagement(root, slug)
    db = sqlite3.connect(eng / "graph.db")
    rows = db.execute("SELECT kind,value,tested FROM scope ORDER BY tested, value").fetchall()
    if not rows:
        print("no scope entries recorded - run the build first")
        return 2
    untested = [f"{k}:{v}" for k, v, t in rows if not t]
    print(f"scope entries: {len(rows)}  tested: {len(rows) - len(untested)}  untested: {len(untested)}")
    for entry in untested:
        print(f"  untested  {entry}")
    return 0


def accounting(root: Path, slug: str | None):
    eng = find_engagement(root, slug)
    runs = read_runs(eng)
    bypass = 0
    lf = eng / "ledger.jsonl"
    if lf.is_file():
        for raw in lf.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            try:
                if json.loads(raw).get("event") == "bypass":
                    bypass += 1
            except json.JSONDecodeError:
                continue
    if not runs and not bypass:
        print("no ledger entries yet")
        return 2

    by_class = {}
    by_decided = {}
    failed = 0
    total_s = 0
    destructive = 0
    for r in runs:
        cls = r.get("class") or "unknown"
        by_class[cls] = by_class.get(cls, 0) + 1
        total_s += int(r.get("duration_s") or 0)
        if int(r.get("exit") or 0) != 0:
            failed += 1
        if cls == "destructive" and not r.get("blast_radius"):
            destructive += 1
        dby = r.get("decided_by")
        if dby:
            by_decided[dby] = by_decided.get(dby, 0) + 1

    print(f"engagement: {eng.name}")
    print(f"  commands executed: {len(runs)}  ({', '.join(f'{k}={v}' for k, v in sorted(by_class.items()))})")
    if by_decided:
        print(f"  decided_by: {', '.join(f'{k}={v}' for k, v in sorted(by_decided.items()))}")
    print(f"  failed (non-zero exit): {failed}")
    print(f"  total command time: {total_s}s")
    sessions = read_sessions(eng)
    open_sessions = [s for s in sessions if s.get("status") == "open"]
    print(f"  bypass events: {bypass}")
    # 3.5 per-host noise accounting (state in the guard store; duplicates_avoided from the GET cache)
    noise_path = root / ".pentest" / "guard" / eng.name / "noise.json"
    if noise_path.is_file():
        try:
            noise = json.loads(noise_path.read_text(encoding="utf-8-sig"))
            hosts = noise.get("hosts") or {}
            if hosts:
                print("  noise (per host):")
                for host, h in sorted(hosts.items()):
                    print(f"    {host}: rpm={h.get('rpm', 0)} peak_rpm={h.get('peak_rpm', 0)} "
                          f"peak_inflight={h.get('peak_inflight', 0)} backoffs={h.get('backoffs', 0)} "
                          f"duplicates_avoided={h.get('dupes', 0)}")
        except (OSError, json.JSONDecodeError):
            pass
    # 3.7 budget remaining (per-engagement; task budget is per KRATOS_TASK)
    try:
        import os as _os
        cfg = root / "pentest.json"
        if cfg.is_file():
            b = (json.loads(cfg.read_text(encoding="utf-8-sig")).get("budgets") or {})
            max_cmd = int(b.get("max_commands") or 0)
            if max_cmd > 0:
                remaining = max(0, max_cmd - len(runs))
                print(f"  budget: commands used {len(runs)} of {max_cmd} ({remaining} remaining)")
            max_task = int(b.get("max_task_commands") or 0)
            if max_task > 0:
                task_filter = _os.environ.get("KRATOS_TASK")
                task_runs = sum(1 for r in runs
                                if (task_filter is None or r.get("task") == task_filter))
                print(f"  budget: task commands {task_runs} of {max_task} "
                      f"({max(0, max_task - task_runs)} remaining)")
            print("  note: token spend is not tracked by this layer (the harness does not expose it)")
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    if sessions:
        print(f"  c2 sessions: {len(sessions)} ({len(open_sessions)} open)")
        for s in open_sessions:
            sid, stool, stgt = s.get("id"), s.get("tool"), s.get("target")
            print(f"    OPEN {sid} {stool} -> {stgt}")
    if destructive:
        print(f"  WARNING: {destructive} destructive run(s) with no blast-radius note recorded")
    return 0


def resume(root: Path, slug: str | None):
    """Print everything a fresh session needs to continue without chat history."""
    eng = find_engagement(root, slug)
    slug = eng.name
    print(f"# Kratos resume - {slug}")

    meta = eng / "metadata.json"
    if meta.is_file():
        try:
            m = json.loads(meta.read_text(encoding="utf-8-sig"))
            for key in ("engagement_id", "target", "intensity", "egress", "created"):
                if key in m:
                    print(f"- {key}: {m[key]}")
        except json.JSONDecodeError:
            print("- metadata.json is not valid JSON")

    scope = read_scope(eng)
    print(f"- scope entries: {len(scope)}")

    fj = eng / "findings.json"
    if fj.is_file():
        try:
            data = json.loads(fj.read_text(encoding="utf-8-sig"))
            findings = data.get("findings", [])
            open_items = [f for f in findings if f.get("status", "open") == "open"]
            print(f"- findings: {len(findings)} ({len(open_items)} open)")
            for f in open_items[-5:]:
                print(f"    {f.get('id')} [{f.get('severity')}] {f.get('title')}")
        except json.JSONDecodeError:
            print("- findings.json is not valid JSON")

    db_path = eng / "graph.db"
    if db_path.is_file():
        try:
            db = sqlite3.connect(db_path)
            hits = db.execute(
                "SELECT severity, tool, template, matched_at FROM tool_findings"
                " ORDER BY severity, template").fetchall()
            db.close()
            if hits:
                print(f"- tool detections (unreviewed, not findings): {len(hits)}")
                for sev, tool, template, matched in hits[:5]:
                    print(f"    [{sev or 'unknown'}] {tool} {template} {matched}")
        except sqlite3.Error:
            pass

    sessions = read_sessions(eng)
    open_sessions = [s for s in sessions if s.get("status") == "open"]
    if open_sessions:
        print(f"- C2 sessions OPEN: {len(open_sessions)}")
        for s in open_sessions:
            sid, stool, stgt = s.get("id"), s.get("tool"), s.get("target")
            print(f"    {sid} {stool} -> {stgt} (teardown not recorded)")
    runs = read_runs(eng)
    if runs:
        print(f"- last commands ({min(5, len(runs))}):")
        for r in runs[-5:]:
            print(f"    {r.get('ts')}  exit={r.get('exit')}  {str(r.get('cmd'))[:90]}")

    db_path = eng / "graph.db"
    if db_path.is_file():
        db = sqlite3.connect(db_path)
        n_assets = db.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        untested = [f"{k}:{v}" for k, v, t in db.execute("SELECT kind,value,tested FROM scope WHERE tested=0")]
        db.close()
        print(f"- assets known: {n_assets}; untested scope entries: {len(untested)}")
        for entry in untested[:10]:
            print(f"    untested  {entry}")

    print("\nNext: read the playbook for the open phase, then run through kx.")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Kratos engagement state builder")
    ap.add_argument("command", nargs="?", default="build",
                    choices=["build", "coverage", "accounting", "resume"])
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    args = ap.parse_args()
    root = Path(args.root)
    return {
        "build": build,
        "coverage": coverage,
        "accounting": accounting,
        "resume": resume,
    }[args.command](root, args.engagement)


if __name__ == "__main__":
    sys.exit(main())
