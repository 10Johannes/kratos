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


# ---------------------------------------------------------------- dispatch

def sniff(text: str) -> str:
    """Best-effort format detection. Returns a parser name or '' for the generic scan."""
    head = text.lstrip()[:400]
    if head.startswith("<"):
        return "nmap_xml" if "<nmaprun" in head or "<nmaprun" in text[:4000] else ""
    if "Nmap scan report for" in text[:4000]:
        return "nmap_text"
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
                if "url" in row and ("status_code" in row or "tech" in row or "title" in row):
                    return "httpx"
                if isinstance(row.get("results"), list):
                    return "ffuf"
    for line in lines:
        if HTTPX_LINE_RE.match(line):
            return "httpx"
    return ""


PARSERS = {
    "nmap_xml": parse_nmap_xml,
    "nmap_text": parse_nmap_text,
    "nuclei": parse_nuclei_jsonl,
    "httpx": parse_httpx,
    "ffuf": parse_ffuf,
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
