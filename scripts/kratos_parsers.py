#!/usr/bin/env python3
"""kratos-parsers -- turn real tool output into graph observations.

`kratos-state.py` used to regex the whole log text. That finds hosts and URLs but throws away
everything the tools already tell us in structured form: nmap's product/version, httpx's status and
tech, ffuf's response sizes, nuclei's template and severity.

These are pure functions over text: no filesystem, no network, no clock. A malformed line is skipped,
never fatal -- a half-written log must not break the state build. Stdlib only.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
URL_HOST_RE = re.compile(r"^https?://([^/:]+)(?::(\d+))?(/[^?#\s]*)?", re.I)

# nmap's human output
NMAP_HOST_RE = re.compile(r"^Nmap scan report for\s+(\S+?)\s*(?:\((\d{1,3}(?:\.\d{1,3}){3})\))?\s*$", re.I)
NMAP_PORT_RE = re.compile(
    r"^(\d{1,5})/(tcp|udp)\s+open\s+(\S+)?(?:\s+(.*?))?\s*$", re.I)

# httpx text mode: https://host [200] [title] [tech,tech]
HTTPX_LINE_RE = re.compile(r"^(https?://\S+)\s+\[(\d{3})\]\s*(?:\[([^\]]*)\])?\s*(?:\[([^\]]*)\])?")


@dataclass
class Parsed:
    """Observations extracted from one log file."""

    hosts: set = field(default_factory=set)        # (kind, value)
    services: list = field(default_factory=list)   # (host, port, proto, name, product, version)
    endpoints: set = field(default_factory=set)    # full URL without query
    hits: list = field(default_factory=list)       # detection dicts: tool/template/severity/...
    tools: set = field(default_factory=set)        # which parsers recognised the text

    def host(self, value: str):
        value = (value or "").strip().lower()
        if not value:
            return
        self.hosts.add(("ip", value) if IP_RE.fullmatch(value) else (classify(value), value))

    def endpoint(self, url: str):
        url = (url or "").strip()
        if not url.lower().startswith(("http://", "https://")):
            return
        self.endpoints.add(url.split("?")[0].split("#")[0])
        m = URL_HOST_RE.match(url)
        if m:
            self.host(m.group(1))


def classify(host: str) -> str:
    host = host.lower().split(":")[0]
    if IP_RE.fullmatch(host):
        return "ip"
    return "root_domain" if len(host.split(".")) <= 2 else "subdomain"


# ---------------------------------------------------------------- nmap

def parse_nmap_xml(text: str) -> Parsed:
    p = Parsed()
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return p
    if root.tag != "nmaprun":
        return p
    p.tools.add("nmap-xml")
    for host in root.iter("host"):
        addr = None
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                break
        names = [h.get("name") for h in host.findall("./hostnames/hostname") if h.get("name")]
        if addr:
            p.host(addr)
        for name in names:
            p.host(name)
        label = addr or (names[0] if names else None)
        if not label:
            continue
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            p.services.append((
                label,
                port.get("portid") or "",
                (port.get("protocol") or "").lower(),
                (svc.get("name") if svc is not None else "") or "",
                (svc.get("product") if svc is not None else "") or "",
                (svc.get("version") if svc is not None else "") or "",
            ))
    return p


def parse_nmap_text(text: str) -> Parsed:
    p = Parsed()
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        hm = NMAP_HOST_RE.match(line)
        if hm:
            current = (hm.group(2) or hm.group(1) or "").lower()
            p.host(current)
            if hm.group(1) and hm.group(2) and not IP_RE.fullmatch(hm.group(1)):
                p.host(hm.group(1))
            continue
        pm = NMAP_PORT_RE.match(line)
        if pm and current:
            name = (pm.group(3) or "").strip()
            rest = (pm.group(4) or "").strip()
            product, version = "", ""
            if rest:
                parts = rest.split(None, 1)
                product = parts[0]
                version = parts[1] if len(parts) > 1 else ""
            p.services.append((current, pm.group(1), pm.group(2).lower(), name, product, version))
    if p.services or p.hosts:
        p.tools.add("nmap-text")
    return p


# ---------------------------------------------------------------- nuclei

def parse_nuclei_jsonl(text: str) -> Parsed:
    p = Parsed()
    for raw in text.splitlines():
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            row = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        template = row.get("template-id") or row.get("templateID") or row.get("template")
        if not template:
            continue
        matched = row.get("matched-at") or row.get("matched") or row.get("host") or ""
        host = row.get("host") or ""
        p.tools.add("nuclei")
        if host:
            m = URL_HOST_RE.match(host)
            p.host(m.group(1) if m else host)
        if matched:
            p.endpoint(matched)
        p.hits.append({
            "tool": "nuclei",
            "template": str(template),
            "severity": str(info.get("severity") or "").lower(),
            "name": str(info.get("name") or template),
            "host": str(host),
            "matched_at": str(matched),
        })
    return p


# ---------------------------------------------------------------- http probes

def parse_httpx(text: str) -> Parsed:
    """httpx -json (JSONL) and httpx's default text mode."""
    p = Parsed()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict) or not row.get("url"):
                continue
            p.tools.add("httpx")
            p.endpoint(str(row["url"]))
            continue
        m = HTTPX_LINE_RE.match(line)
        if m:
            p.tools.add("httpx")
            p.endpoint(m.group(1))
    return p


def parse_ffuf(text: str) -> Parsed:
    p = Parsed()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return p
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return p
    p.tools.add("ffuf")
    for row in data["results"]:
        if not isinstance(row, dict):
            continue
        url = row.get("url") or ""
        p.endpoint(str(url))
    return p


# ---------------------------------------------------------------- masscan

MASSCAN_LIST_RE = re.compile(r"^open\s+(tcp|udp)\s+(\d{1,5})\s+(\S+)\s*(.*)$", re.I)


def parse_masscan(text: str) -> Parsed:
    """masscan -oJ (a JSON array) and -oL (one open port per line)."""
    p = Parsed()
    body = text.lstrip("\ufeff").strip()
    if body.startswith("["):
        try:
            rows = json.loads(body)
        except json.JSONDecodeError:
            rows = None
        if isinstance(rows, list):
            p.tools.add("masscan")
            for row in rows:
                if not isinstance(row, dict):
                    continue
                ip = str(row.get("ip") or row.get("host") or "").strip()
                if ip:
                    p.host(ip)
                for port in row.get("ports") or []:
                    if not isinstance(port, dict):
                        continue
                    if str(port.get("status") or "open").lower() != "open":
                        continue
                    p.services.append((
                        ip,
                        str(port.get("port") or ""),
                        str(port.get("proto") or "tcp").lower(),
                        str(port.get("service") or ""),
                        "",
                        "",
                    ))
            return p
    for raw in text.splitlines():
        m = MASSCAN_LIST_RE.match(raw.strip())
        if not m:
            continue
        p.tools.add("masscan")
        ip = m.group(3)
        p.host(ip)
        p.services.append((ip, m.group(2), m.group(1).lower(), (m.group(4) or "").strip(), "", ""))
    return p


# ---------------------------------------------------------------- testssl

TESTSSL_SEVERITIES = {"critical", "high", "medium", "low"}


def parse_testssl(text: str) -> Parsed:
    """testssl.sh --jsonfile: a scanResult array of per-test objects."""
    p = Parsed()
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except json.JSONDecodeError:
        return p
    if not isinstance(data, dict) or not isinstance(data.get("scanResult"), list):
        return p
    p.tools.add("testssl")
    for row in data["scanResult"]:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("ip") or "")
        port = str(row.get("port") or "443")
        if ip:
            p.host(ip)
        if str(row.get("id") or "") == "service" and ip:
            p.services.append((ip, port, "tcp", "tls", str(row.get("finding") or ""), ""))
        sev = str(row.get("severity") or "").lower()
        if sev not in TESTSSL_SEVERITIES:
            continue
        p.hits.append({
            "tool": "testssl",
            "template": str(row.get("id") or "testssl"),
            "severity": sev,
            "name": str(row.get("finding") or row.get("id") or ""),
            "host": ip,
            "matched_at": f"{ip}:{port}" if ip else port,
        })
    return p


# ---------------------------------------------------------------- nikto

NIKTO_TARGET_RE = re.compile(r"^\+ Target (IP|Hostname|Port):\s*(.+?)\s*$", re.I)
NIKTO_PATH_RE = re.compile(r"^\+\s+(/[^:]*?):\s*(.*)$")
NIKTO_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def parse_nikto(text: str) -> Parsed:
    p = Parsed()
    ip = host = port = ""
    for raw in text.splitlines():
        line = raw.strip()
        m = NIKTO_TARGET_RE.match(line)
        if m:
            key, value = m.group(1).lower(), m.group(2)
            if key == "ip":
                ip = value
                p.host(ip)
            elif key == "hostname":
                host = value
                p.host(host)
            else:
                port = value
            continue
        path_m = NIKTO_PATH_RE.match(line)
        if path_m and (host or ip):
            base = host or ip
            if port and port not in ("80", "443"):
                base = f"{base}:{port}"
            path = path_m.group(1).rstrip("/") or "/"
            p.endpoint(f"https://{base}{path}")
        if NIKTO_CVE_RE.search(line):
            cve = NIKTO_CVE_RE.search(line).group(0).upper()
            p.hits.append({
                "tool": "nikto",
                "template": cve,
                "severity": "",
                "name": line.lstrip("+ ")[:120],
                "host": host or ip,
                "matched_at": f"{host or ip}:{port}" if port else (host or ip),
            })
    if ip or host:
        p.tools.add("nikto")
    return p


# ---------------------------------------------------------------- feroxbuster

FEROX_TEXT_RE = re.compile(
    r"^(\d{3})\s+(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH)\s+.*?\s(https?://\S+)", re.I)


def parse_feroxbuster(text: str) -> Parsed:
    """feroxbuster --json (JSONL) and its default table output."""
    p = Parsed()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict) and row.get("url"):
                p.tools.add("feroxbuster")
                p.endpoint(str(row["url"]))
            continue
        m = FEROX_TEXT_RE.match(line)
        if m and m.group(1) not in ("000", "404"):
            p.tools.add("feroxbuster")
            p.endpoint(m.group(3))
    return p


# ---------------------------------------------------------------- katana


def parse_katana(text: str) -> Parsed:
    """katana -jsonl: one request/response object per line."""
    p = Parsed()
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        req = row.get("request")
        endpoint = None
        if isinstance(req, dict):
            endpoint = req.get("endpoint") or req.get("url")
        endpoint = endpoint or row.get("url")
        if not endpoint:
            continue
        p.tools.add("katana")
        p.endpoint(str(endpoint))
    return p


# ---------------------------------------------------------------- dispatch

def sniff(text: str) -> str:
    """Best-effort format detection. Returns a parser name or '' for the generic scan."""
    head = text.lstrip()[:400]
    if head.startswith("<"):
        return "nmap_xml" if "<nmaprun" in head or "<nmaprun" in text[:4000] else ""
    if head.startswith("[") and '"ports"' in text[:6000]:
        return "masscan"
    if '"scanResult"' in text[:6000]:
        return "testssl"
    if "Nmap scan report for" in text[:4000]:
        return "nmap_text"
    if "+ Target IP:" in text[:4000] or "+ Target Hostname:" in text[:4000]:
        return "nikto"
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()][:40]
    for line in lines:
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                if "template-id" in row or "templateID" in row:
                    return "nuclei"
                if isinstance(row.get("request"), dict):
                    return "katana"
                if "url" in row and "status" in row and "status_code" not in row:
                    return "feroxbuster"
                if "url" in row and ("status_code" in row or "tech" in row or "title" in row):
                    return "httpx"
                if isinstance(row.get("results"), list):
                    return "ffuf"
    for line in lines:
        if HTTPX_LINE_RE.match(line):
            return "httpx"
        if FEROX_TEXT_RE.match(line) and line[:3] not in ("000", "404"):
            return "feroxbuster"
    return ""


PARSERS = {
    "nmap_xml": parse_nmap_xml,
    "nmap_text": parse_nmap_text,
    "nuclei": parse_nuclei_jsonl,
    "httpx": parse_httpx,
    "ffuf": parse_ffuf,
    "masscan": parse_masscan,
    "testssl": parse_testssl,
    "nikto": parse_nikto,
    "feroxbuster": parse_feroxbuster,
    "katana": parse_katana,
}


def parse(text: str) -> Parsed:
    """Parse one log file, whatever format it turns out to be."""
    # A BOM survives a copy through PowerShell/Notepad and would defeat the '<' sniff below.
    text = text.lstrip("\ufeff")
    name = sniff(text)
    if not name:
        return Parsed()
    try:
        return PARSERS[name](text)
    except Exception:  # a broken fixture must not stop the state build
        return Parsed()


def merge(*parts: Parsed) -> Parsed:
    out = Parsed()
    for p in parts:
        out.hosts |= p.hosts
        out.services.extend(p.services)
        out.endpoints |= p.endpoints
        out.hits.extend(p.hits)
        out.tools |= p.tools
    return out
