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
-- Exploration graph (4.1): what we meant to find out, what we learned, and what links a node to
-- an asset. Unlike the derived tables above, these rows are never deleted by a rebuild.
CREATE TABLE IF NOT EXISTS intents (
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  asset TEXT,                      -- host:<host> | ip:<ip> | cidr:<cidr>
  text TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'   -- open|closed
);
CREATE TABLE IF NOT EXISTS facts (
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  asset TEXT,
  text TEXT NOT NULL,
  rung TEXT,                       -- E0|E1|E2|E3|E0-negative (optional)
  intent_id INTEGER REFERENCES intents(id)
);
CREATE TABLE IF NOT EXISTS exploration_edges (
  src TEXT NOT NULL,               -- intent:<id> | fact:<id> | asset:<asset>
  dst TEXT NOT NULL,
  relation TEXT NOT NULL,          -- about|resolves
  PRIMARY KEY (src, dst, relation)
);
CREATE TABLE IF NOT EXISTS anchors (
  node_type TEXT NOT NULL,         -- scope|asset|intent|fact|finding
  node_ref TEXT NOT NULL,          -- intent:<id> | fact:<id> | F-01 | kind:value
  asset TEXT NOT NULL,             -- normalized kind:value the node belongs to
  PRIMARY KEY (node_type, node_ref, asset)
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


EXPLICIT_KIND_RE = re.compile(
    r"^(host|ip|cidr|domain|subdomain|root_domain|service|endpoint|url):(.+)$", re.I)


def _host_of(value: str) -> str:
    """Host part of a URL, host:port, service value or bare host - lowercased."""
    v = value.strip()
    if "://" in v:
        m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#\s]+)", v, re.I)
        if m:
            v = m.group(1)
    v = v.split("/", 1)[0]
    if IP_RE.fullmatch(v):
        return v
    if v.startswith("[") and "]" in v:
        return v
    if v.count(":") == 1:
        v = v.split(":", 1)[0]
    return v.strip(".").lower()


def normalize_asset(raw: str) -> str:
    """Canonical asset key used by anchors: host:<host> | ip:<ip> | cidr:<cidr>."""
    s = (raw or "").strip()
    if not s:
        return ""
    m = EXPLICIT_KIND_RE.match(s)
    if m:
        kind, val = m.group(1).lower(), m.group(2).strip()
        if kind == "cidr":
            return f"cidr:{val}"
        if kind == "ip":
            return f"ip:{val}"
        if kind in ("url", "endpoint", "service"):
            h = _host_of(val)
            return f"ip:{h}" if IP_RE.fullmatch(h) else f"host:{h}"
        if kind in ("host", "domain", "subdomain", "root_domain"):
            return f"host:{_host_of(val)}"
        return f"{kind}:{val}"
    if "://" in s:
        h = _host_of(s)
        return f"ip:{h}" if IP_RE.fullmatch(h) else f"host:{h}"
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", s):
        return f"cidr:{s}"
    h = _host_of(s)
    return f"ip:{h}" if IP_RE.fullmatch(h) else f"host:{h}"


def asset_value(key: str) -> str:
    return key.split(":", 1)[1] if key and ":" in key else (key or "")


def _anchor_matches_entry(asset_key: str, entry_kind: str, entry_value: str) -> bool:
    if not asset_key:
        return False
    akind = asset_key.split(":", 1)[0] if ":" in asset_key else ""
    aval = asset_value(asset_key)
    host = aval.lower() if akind == "host" else _host_of(asset_key)
    ev = entry_value.lower()
    if akind == "ip" and entry_kind == "cidr" and _in_cidr(aval, entry_value):
        return True
    if host == ev or aval.lower() == ev:
        return True
    if entry_kind == "cidr" and IP_RE.fullmatch(host) and _in_cidr(host, entry_value):
        return True
    return False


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
    # Derived tables are rebuilt; exploration notes (intents/facts/edges) persist across builds.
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
    n_intents = db.execute("SELECT COUNT(*) FROM intents").fetchone()[0]
    n_open_intents = db.execute("SELECT COUNT(*) FROM intents WHERE status='open'").fetchone()[0]
    n_facts = db.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
    db.close()

    write_findings(eng, slug)
    refresh_derived_anchors(eng)

    print(f"engagement: {slug}")
    print(f"  assets: {sum(counts.values())} {counts}")
    print(f"  scope coverage: {tested}/{total_scope} entries observed")
    if hit_counts:
        pretty = ", ".join(f"{k or 'unknown'} {v}" for k, v in sorted(hit_counts.items()))
        print(f"  tool detections (unreviewed): {sum(hit_counts.values())} [{pretty}]")
    if n_intents or n_facts:
        print(f"  exploration: {n_intents} intents ({n_open_intents} open), {n_facts} facts")
    print(f"  runs: {len(runs)}")
    print(f"  wrote: {eng / 'graph.db'}")
    return 0


def refresh_derived_anchors(eng: Path):
    """Rebuild anchors for derived nodes (assets, scope, findings); keep intent/fact anchors."""
    db_path = eng / "graph.db"
    if not db_path.is_file():
        return
    db = sqlite3.connect(db_path)
    try:
        db.executescript(SCHEMA)
        db.execute("DELETE FROM anchors WHERE node_type IN ('asset','scope','finding')")
        for kind, value in db.execute("SELECT kind, value FROM assets").fetchall():
            db.execute("INSERT OR IGNORE INTO anchors (node_type,node_ref,asset) VALUES (?,?,?)",
                       ("asset", f"{kind}:{value}", normalize_asset(f"{kind}:{value}")))
        for kind, value in db.execute("SELECT kind, value FROM scope").fetchall():
            db.execute("INSERT OR IGNORE INTO anchors (node_type,node_ref,asset) VALUES (?,?,?)",
                       ("scope", f"{kind}:{value}", f"{kind}:{value}"))
        fj = eng / "findings.json"
        if fj.is_file():
            try:
                findings = json.loads(fj.read_text(encoding="utf-8-sig")).get("findings", [])
            except (OSError, json.JSONDecodeError):
                findings = []
            for f in findings:
                if not isinstance(f, dict) or not f.get("asset") or not f.get("id"):
                    continue
                db.execute("INSERT OR IGNORE INTO anchors (node_type,node_ref,asset) VALUES (?,?,?)",
                           ("finding", str(f["id"]), normalize_asset(str(f["asset"]))))
        db.commit()
    except sqlite3.Error:
        pass
    finally:
        db.close()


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


def note(root: Path, args) -> int:
    """Record an intent (a question to answer) or a fact (something learned) on an asset."""
    eng = find_engagement(root, args.engagement)
    subject = args.note_kind
    if subject not in ("intent", "fact"):
        print("usage: kratos-state.py note intent|fact --asset <asset> --text <text> "
              "[--rung E0..E3|E0-negative] [--closes <intent-id>]", file=sys.stderr)
        return 1
    if not args.asset or not (args.text or "").strip():
        print("note requires --asset and --text", file=sys.stderr)
        return 1
    asset = normalize_asset(args.asset)
    text = args.text.strip()
    db = sqlite3.connect(eng / "graph.db")
    db.executescript(SCHEMA)
    stamp = now()
    try:
        if subject == "intent":
            iid = db.execute(
                "INSERT INTO intents (ts, asset, text, status) VALUES (?,?,?,?)",
                (stamp, asset, text, "open")).lastrowid
            db.execute("INSERT OR IGNORE INTO anchors (node_type,node_ref,asset) VALUES (?,?,?)",
                       ("intent", f"intent:{iid}", asset))
            db.execute("INSERT OR IGNORE INTO exploration_edges (src,dst,relation) VALUES (?,?,?)",
                       (f"intent:{iid}", f"asset:{asset}", "about"))
            db.commit()
            print(f"intent {iid} recorded for {asset} (open)")
            return 0

        rung = (args.rung or "").strip() or None
        if rung:
            canon = {v.lower(): v for v in RUNG_VOCAB}
            rung = canon.get(rung.lower(), rung)
        intent_id = args.closes
        if intent_id is not None:
            row = db.execute("SELECT id, asset FROM intents WHERE id=?", (intent_id,)).fetchone()
            if not row:
                print(f"intent {intent_id} not found", file=sys.stderr)
                return 1
            if row[1]:
                asset = row[1]
        else:
            row = db.execute(
                "SELECT id FROM intents WHERE status='open' AND asset=? ORDER BY id LIMIT 1",
                (asset,)).fetchone()
            if row:
                intent_id = row[0]
        fid = db.execute(
            "INSERT INTO facts (ts, asset, text, rung, intent_id) VALUES (?,?,?,?,?)",
            (stamp, asset, text, rung, intent_id)).lastrowid
        db.execute("INSERT OR IGNORE INTO anchors (node_type,node_ref,asset) VALUES (?,?,?)",
                   ("fact", f"fact:{fid}", asset))
        db.execute("INSERT OR IGNORE INTO exploration_edges (src,dst,relation) VALUES (?,?,?)",
                   (f"fact:{fid}", f"asset:{asset}", "about"))
        if intent_id is not None:
            db.execute("UPDATE intents SET status='closed' WHERE id=?", (intent_id,))
            db.execute("INSERT OR IGNORE INTO exploration_edges (src,dst,relation) VALUES (?,?,?)",
                       (f"fact:{fid}", f"intent:{intent_id}", "resolves"))
        db.commit()
        tail = f", closes intent {intent_id}" if intent_id is not None else ""
        rung_txt = f" [{rung}]" if rung else ""
        print(f"fact {fid}{rung_txt} recorded for {asset}{tail}")
        return 0
    finally:
        db.close()


def _id_key(node_ref: str):
    _, _, num = node_ref.partition(":")
    return (0, int(num)) if num.isdigit() else (1, node_ref)


def coverage_lines(eng: Path):
    """Per scope entry: observation flag plus linked intents/facts/findings through anchors.

    Returns None when there is no graph yet, [] when the scope table is empty.
    """
    db_path = eng / "graph.db"
    if not db_path.is_file():
        return None
    db = sqlite3.connect(db_path)
    try:
        db.executescript(SCHEMA)
        rows = db.execute("SELECT kind,value,tested FROM scope ORDER BY tested, value").fetchall()
        if not rows:
            return []
        anchors = db.execute(
            "SELECT node_type,node_ref,asset FROM anchors ORDER BY node_type,node_ref").fetchall()
        intents = {f"intent:{r[0]}": r for r in db.execute(
            "SELECT id, asset, text, status, ts FROM intents ORDER BY id")}
        facts = {f"fact:{r[0]}": r for r in db.execute(
            "SELECT id, asset, text, rung, intent_id, ts FROM facts ORDER BY id")}
    finally:
        db.close()

    findings = {}
    fj = eng / "findings.json"
    if fj.is_file():
        try:
            for f in json.loads(fj.read_text(encoding="utf-8-sig")).get("findings", []):
                if isinstance(f, dict) and f.get("id"):
                    findings[str(f["id"])] = f
        except (OSError, json.JSONDecodeError):
            pass

    lines: list[str] = []
    observed = unattested = with_findings = open_intents_total = 0
    for kind, value, tested in rows:
        entry = f"{kind}:{value}"
        linked = [(nt, nr, asset) for nt, nr, asset in anchors
                  if _anchor_matches_entry(asset, kind, value)]
        intent_ids = sorted({nr for nt, nr, _ in linked if nt == "intent"}, key=_id_key)
        fact_ids = sorted({nr for nt, nr, _ in linked if nt == "fact"}, key=_id_key)
        finding_ids: list[str] = []
        for nt, nr, _ in linked:
            if nt == "finding" and nr in findings and nr not in finding_ids:
                finding_ids.append(nr)
        open_int = sum(1 for i in intent_ids
                       if intents.get(i, (None, None, None, "open"))[3] == "open")
        open_intents_total += open_int
        has_attestation = bool(intent_ids or fact_ids or finding_ids)
        if tested:
            observed += 1
        if finding_ids:
            with_findings += 1
        if not has_attestation and not tested:
            unattested += 1
        status = ["observed" if tested else "UNOBSERVED"]
        if not has_attestation:
            status.append("unexplored")
        elif open_int:
            status.append("in-progress")
        else:
            status.append("attested")
        lines.append(
            f"  {entry}  [{' '.join(status)}]  anchors={len(linked)}  "
            f"intents={len(intent_ids)} ({open_int} open)  facts={len(fact_ids)}  "
            f"findings={','.join(finding_ids) if finding_ids else 'none'}")
        for iid in intent_ids:
            _, _, text, istatus, _ = intents.get(iid, (None, None, "?", "?"))
            lines.append(f"      {iid} [{istatus}] {text}")
        for fid in fact_ids:
            _, _, text, rung, iid, _ = facts.get(fid, (None, None, "?", None, None, None))
            rung_txt = f"[{rung}] " if rung else ""
            tail = f" (resolves intent:{iid})" if iid else ""
            lines.append(f"      {fid} {rung_txt}{text}{tail}")
        for fid in finding_ids:
            f = findings.get(fid) or {}
            lines.append(f"      {fid} [{f.get('severity')}] {f.get('status', 'open')} "
                         f"{f.get('title', '')}")

    summary = (f"scope entries: {len(rows)}  observed: {observed}  unattested: {unattested}  "
               f"with findings: {with_findings}  open intents: {open_intents_total}")
    return [summary] + lines


def coverage(root: Path, slug: str | None, write: bool = False):
    eng = find_engagement(root, slug)
    lines = coverage_lines(eng)
    if not lines:
        print("no scope entries recorded - run the build first")
        return 2
    print("\n".join(lines))
    if write:
        out = eng / "coverage.md"
        md = [
            f"# Coverage - {eng.name}",
            "",
            f"Generated {now()}. Per scope entry: observation flag plus the intents, facts and "
            "findings linked through the anchor table (not a binary tested flag).",
            "",
            "```",
        ] + lines + ["```", ""]
        out.write_text("\n".join(md), encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    return 0


def build_export(eng: Path):
    """Assemble the export graph (nodes + edges) from graph.db and findings.json."""
    db_path = eng / "graph.db"
    if not db_path.is_file():
        return None
    db = sqlite3.connect(db_path)
    try:
        db.executescript(SCHEMA)
        assets = db.execute(
            "SELECT id, kind, value, parent_id FROM assets ORDER BY id").fetchall()
        asset_edges = db.execute(
            "SELECT src, dst, rel FROM edges ORDER BY src, dst, rel").fetchall()
        scope = db.execute(
            "SELECT kind, value, tested, asset_id FROM scope ORDER BY kind, value").fetchall()
        intents = db.execute(
            "SELECT id, ts, asset, text, status FROM intents ORDER BY id").fetchall()
        facts = db.execute(
            "SELECT id, ts, asset, text, rung, intent_id FROM facts ORDER BY id").fetchall()
        xedges = db.execute(
            "SELECT src, dst, relation FROM exploration_edges ORDER BY src, dst, relation").fetchall()
        anchors = db.execute(
            "SELECT node_type, node_ref, asset FROM anchors ORDER BY node_type, node_ref").fetchall()
    finally:
        db.close()

    findings: list[dict] = []
    fj = eng / "findings.json"
    if fj.is_file():
        try:
            findings = [f for f in json.loads(fj.read_text(encoding="utf-8-sig")).get("findings", [])
                        if isinstance(f, dict) and f.get("id")]
        except (OSError, json.JSONDecodeError):
            findings = []

    nodes: dict[str, dict] = {}
    edges: set[tuple[str, str, str]] = set()

    def add_edge(src: str, dst: str, rel: str):
        if src in nodes and dst in nodes and src != dst:
            edges.add((src, dst, rel))

    # assets (hierarchy preserved through the edges table)
    aid_to_nid: dict[int, str] = {}
    for a_id, kind, value, _parent_id in assets:
        nid = f"asset:{kind}:{value}"
        aid_to_nid[a_id] = nid
        nodes[nid] = {"id": nid, "type": "asset", "label": str(value),
                      "kind": kind, "value": str(value)}
    for src, dst, rel in asset_edges:
        if src in aid_to_nid and dst in aid_to_nid:
            add_edge(aid_to_nid[src], aid_to_nid[dst], rel)

    # scope entries, with an edge to the observed asset when one exists
    scope_links = []
    for kind, value, tested, asset_id in scope:
        nid = f"scope:{kind}:{value}"
        nodes[nid] = {"id": nid, "type": "scope", "label": f"{kind}:{value}",
                      "kind": kind, "value": str(value), "tested": bool(tested)}
        if asset_id in aid_to_nid:
            scope_links.append((nid, aid_to_nid[asset_id]))
    for nid, aid_nid in scope_links:
        add_edge(nid, aid_nid, "observed")

    # normalized anchor targets (host:... / ip:... / cidr:...)
    target_keys = {asset for _nt, _nr, asset in anchors if asset}
    for src, dst, _rel in xedges:
        for key in (src, dst):
            if key.startswith("asset:"):
                target_keys.add(key[len("asset:"):])
    for key in sorted(target_keys):
        nid = f"target:{key}"
        nodes[nid] = {"id": nid, "type": "target", "label": key, "asset": key}

    for iid, ts, asset, text, status in intents:
        nid = f"intent:{iid}"
        nodes[nid] = {"id": nid, "type": "intent", "label": f"intent {iid}: {text[:60]}",
                      "ts": ts, "asset": asset, "text": text, "status": status}
    for fid, ts, asset, text, rung, intent_id in facts:
        nid = f"fact:{fid}"
        node = {"id": nid, "type": "fact", "label": f"fact {fid}: {text[:60]}",
                "ts": ts, "asset": asset, "text": text}
        if rung:
            node["rung"] = rung
        if intent_id is not None:
            node["intent_id"] = intent_id
        nodes[nid] = node
    for f in findings:
        nid = f"finding:{f['id']}"
        node = {"id": nid, "type": "finding",
                "label": f"{f['id']} [{f.get('severity', '?')}] {f.get('title', '')[:60]}",
                "finding_id": str(f["id"]), "title": str(f.get("title", "")),
                "severity": str(f.get("severity") or ""),
                "status": str(f.get("status") or "open")}
        if f.get("asset"):
            node["asset"] = str(f["asset"])
        if f.get("rung"):
            node["rung"] = str(f["rung"])
        nodes[nid] = node

    # anchors: bind derived and note nodes to the normalized target they belong to
    def ref_to_nid(node_type: str, node_ref: str) -> str:
        if node_type in ("intent", "fact"):
            return node_ref
        if node_type == "finding":
            return f"finding:{node_ref}"
        if node_type in ("asset", "scope"):
            return f"{node_type}:{node_ref}"
        return node_ref

    for node_type, node_ref, asset in anchors:
        if asset:
            add_edge(ref_to_nid(node_type, node_ref), f"target:{asset}", "anchored_to")

    # exploration edges (about / resolves) mapped onto the exported node ids
    def xnode(key: str) -> str:
        if key.startswith("asset:"):
            return f"target:{key[len('asset:'):]}"
        return key

    for src, dst, rel in xedges:
        add_edge(xnode(src), xnode(dst), rel)

    node_list = sorted(nodes.values(), key=lambda n: n["id"])
    edge_list = [{"src": s, "dst": d, "rel": r} for s, d, r in sorted(edges)]
    return {"engagement": eng.name, "generated": now(),
            "nodes": node_list, "edges": edge_list}


def export_graphml(graph: dict) -> str:
    """Render the export graph as GraphML (XML, namespaced, parseable by NetworkX/yEd)."""
    import xml.etree.ElementTree as ET
    ns = "http://graphml.graphdrawing.org/xmlns"
    ET.register_namespace("", ns)

    def q(tag: str) -> str:
        return f"{{{ns}}}{tag}"

    root = ET.Element(q("graphml"))
    node_keys = [("d_label", "label"), ("d_type", "type"), ("d_kratos_id", "kratos_id"),
                 ("d_kind", "kind"), ("d_value", "value"), ("d_asset", "asset"),
                 ("d_text", "text"), ("d_status", "status"), ("d_rung", "rung"),
                 ("d_severity", "severity"), ("d_title", "title"), ("d_tested", "tested"),
                 ("d_ts", "ts")]
    for kid, name in node_keys:
        ET.SubElement(root, q("key"), {"id": kid, "for": "node", "attr.name": name,
                                        "attr.type": "string"})
    ET.SubElement(root, q("key"), {"id": "d_relation", "for": "edge",
                                   "attr.name": "relation", "attr.type": "string"})
    graph_el = ET.SubElement(root, q("graph"),
                             {"id": str(graph["engagement"]), "edgedefault": "directed"})

    idmap: dict[str, str] = {}
    used: set[str] = set()
    for node in graph["nodes"]:
        raw = str(node["id"])
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)
        if not safe or safe[0].isdigit():
            safe = "n_" + safe
        base, i = safe, 1
        while safe in used:
            safe = f"{base}_{i}"
            i += 1
        used.add(safe)
        idmap[raw] = safe
        el = ET.SubElement(graph_el, q("node"), {"id": safe})
        props = {
            "d_label": node.get("label", ""), "d_type": node.get("type", ""),
            "d_kratos_id": raw, "d_kind": node.get("kind", ""),
            "d_value": node.get("value", ""), "d_asset": node.get("asset", ""),
            "d_text": node.get("text", ""), "d_status": node.get("status", ""),
            "d_rung": node.get("rung", ""), "d_severity": node.get("severity", ""),
            "d_title": node.get("title", ""), "d_ts": node.get("ts", ""),
        }
        if "tested" in node:
            props["d_tested"] = "true" if node["tested"] else "false"
        for kid, val in props.items():
            if val is not None and str(val) != "":
                d = ET.SubElement(el, q("data"), {"key": kid})
                d.text = str(val)
    for edge in graph["edges"]:
        if edge["src"] not in idmap or edge["dst"] not in idmap:
            continue
        el = ET.SubElement(graph_el, q("edge"),
                           {"source": idmap[edge["src"]], "target": idmap[edge["dst"]]})
        d = ET.SubElement(el, q("data"), {"key": "d_relation"})
        d.text = str(edge["rel"])
    ET.indent(root, space="  ")
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            + ET.tostring(root, encoding="unicode") + "\n")


CYPHER_LABELS = {
    "scope": "Scope", "asset": "Asset", "target": "Target",
    "intent": "Intent", "fact": "Fact", "finding": "Finding",
}


def _cypher_str(value) -> str:
    s = str(value if value is not None else "")
    s = (s.replace("\\", "\\\\").replace("'", "\\'")
         .replace("\r", "\\r").replace("\n", "\\n"))
    return "'" + s + "'"


def _cypher_ident(rel: str) -> str:
    r = re.sub(r"[^A-Za-z0-9_]", "_", str(rel)).upper()
    return r if r and not r[0].isdigit() else "REL_" + r


def export_cypher(graph: dict) -> str:
    """Render the export graph as runnable Neo4j Cypher (MERGE nodes, MATCH+MERGE edges)."""
    lines = [
        f"// Kratos graph export - {graph['engagement']}",
        f"// generated {graph['generated']}  nodes={len(graph['nodes'])} "
        f"edges={len(graph['edges'])}",
        "// Load in Neo4j: cypher-shell -f graph.cypher   (one statement per ';')",
        "",
    ]
    for label in sorted(set(CYPHER_LABELS.values())):
        lines.append(
            f"CREATE CONSTRAINT kratos_{label.lower()}_id IF NOT EXISTS "
            f"FOR (n:{label}) REQUIRE n.kratos_id IS UNIQUE;")
    lines.append("")
    id_to_label: dict[str, str] = {}
    for node in graph["nodes"]:
        label = CYPHER_LABELS.get(node.get("type"), "Node")
        id_to_label[node["id"]] = label
        props = {k: v for k, v in node.items()
                 if k not in ("id", "type") and v is not None and v != ""}
        set_clause = ", ".join(f"n.{k} = {_cypher_str(v)}" for k, v in sorted(props.items()))
        stmt = f"MERGE (n:{label} {{kratos_id: {_cypher_str(node['id'])}}})"
        if set_clause:
            stmt += f" SET {set_clause}"
        lines.append(stmt + ";")
    lines.append("")
    for edge in graph["edges"]:
        a = id_to_label.get(edge["src"])
        b = id_to_label.get(edge["dst"])
        if not a or not b:
            continue
        rel = _cypher_ident(edge["rel"])
        lines.append(
            f"MATCH (a:{a} {{kratos_id: {_cypher_str(edge['src'])}}}), "
            f"(b:{b} {{kratos_id: {_cypher_str(edge['dst'])}}}) "
            f"MERGE (a)-[:{rel}]->(b);")
    return "\n".join(lines) + "\n"


def export_graph(root: Path, slug: str | None, fmt: str = "json", out: str | None = None):
    eng = find_engagement(root, slug)
    graph = build_export(eng)
    if graph is None:
        print("no graph.db yet - run the state build first", file=sys.stderr)
        return 2
    fmt = (fmt or "json").lower()
    if fmt == "json":
        payload = json.dumps(graph, indent=2) + "\n"
    elif fmt == "graphml":
        payload = export_graphml(graph)
    elif fmt == "cypher":
        payload = export_cypher(graph)
    else:
        print(f"unknown format: {fmt} (use json|graphml|cypher)", file=sys.stderr)
        return 1
    if out:
        dest = Path(out)
        if not dest.is_absolute():
            dest = Path.cwd() / dest
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(payload, encoding="utf-8", newline="\n")
        print(f"wrote {dest} ({len(graph['nodes'])} nodes, {len(graph['edges'])} edges)",
              file=sys.stderr)
    else:
        sys.stdout.write(payload)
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
        try:
            open_intents = db.execute(
                "SELECT id, asset, text FROM intents WHERE status='open' ORDER BY id").fetchall()
            n_facts = db.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
        except sqlite3.OperationalError:
            open_intents, n_facts = [], 0
        db.close()
        print(f"- assets known: {n_assets}; untested scope entries: {len(untested)}")
        for entry in untested[:10]:
            print(f"    untested  {entry}")
        if open_intents or n_facts:
            print(f"- exploration: {len(open_intents)} open intent(s), {n_facts} fact(s)")
            for iid, asset, text in open_intents[:10]:
                print(f"    intent:{iid} {asset}  {text}")

    print("\nNext: read the playbook for the open phase, then run through kx.")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Kratos engagement state builder")
    ap.add_argument("command", nargs="?", default="build",
                    choices=["build", "coverage", "accounting", "resume", "note", "export"])
    ap.add_argument("note_kind", nargs="?", default=None, choices=["intent", "fact"],
                    help="note subject: intent (question to answer) or fact (what was learned)")
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--asset", default=None,
                    help="note: host, ip, cidr or kind:value the note is about")
    ap.add_argument("--text", default=None, help="note: the intent/fact text")
    ap.add_argument("--rung", default=None,
                    help="note fact: evidence rung (E0, E1, E2, E3, E0-negative)")
    ap.add_argument("--closes", type=int, default=None,
                    help="note fact: intent id to close (default: oldest open intent on the asset)")
    ap.add_argument("--write", action="store_true", help="coverage: also write coverage.md")
    ap.add_argument("--format", choices=["json", "graphml", "cypher"], default="json",
                    help="export: output format (default json)")
    ap.add_argument("--out", default=None, help="export: write to a file instead of stdout")
    args = ap.parse_args()
    root = Path(args.root)
    if args.command == "note":
        return note(root, args)
    if args.command == "coverage":
        return coverage(root, args.engagement, args.write)
    if args.command == "export":
        return export_graph(root, args.engagement, args.format, args.out)
    return {
        "build": build,
        "accounting": accounting,
        "resume": resume,
    }[args.command](root, args.engagement)


if __name__ == "__main__":
    sys.exit(main())
