#!/usr/bin/env python3
"""Golden-file tests for kratos-parsers.

Each fixture asserts the graph nodes the state build would gain. Exits non-zero on any failure so
`verify.ps1` can gate on it.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIX = ROOT / "scripts" / "fixtures"

sys.path.insert(0, str(ROOT / "scripts"))
import kratos_parsers as kp  # noqa: E402  (path is set up first)

results = []


def check(name, condition, detail=""):
    results.append((name, bool(condition), detail))


def load(name):
    return (FIX / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------- nmap XML
p = kp.parse(load("nmap.xml"))
check("nmap.xml detected", p.tools == {"nmap-xml"}, str(p.tools))
check("nmap.xml host ip", ("ip", "10.0.0.5") in p.hosts, str(sorted(p.hosts)))
check("nmap.xml host name", ("subdomain", "app.example.test") in p.hosts)
ports = {s[1] for s in p.services}
check("nmap.xml open ports only", ports == {"22", "443"}, str(ports))
svc = {s[1]: s for s in p.services}
check("nmap.xml product/version",
      svc["443"][3:6] == ("https", "nginx", "1.18.0"), str(svc.get("443")))
check("nmap.xml ssh version", svc["22"][5] == "8.9p1", str(svc.get("22")))

# ---------------------------------------------------------------- nmap text
p = kp.parse(load("nmap.txt"))
check("nmap.txt detected", p.tools == {"nmap-text"}, str(p.tools))
check("nmap.txt hosts", {("ip", "10.0.0.5"), ("subdomain", "app.example.test")} <= p.hosts, str(sorted(p.hosts)))
ports = {s[1] for s in p.services}
check("nmap.txt open ports only", ports == {"22", "443"}, str(ports))
svc = {s[1]: s for s in p.services}
check("nmap.txt https product", svc["443"][3] == "https" and svc["443"][4] == "nginx", str(svc.get("443")))

# ---------------------------------------------------------------- nuclei
p = kp.parse(load("nuclei.jsonl"))
check("nuclei detected", p.tools == {"nuclei"}, str(p.tools))
check("nuclei hit count (junk lines skipped)", len(p.hits) == 2, str(len(p.hits)))
sev = sorted(h["severity"] for h in p.hits)
check("nuclei severities", sev == ["critical", "info"], str(sev))
check("nuclei template", any(h["template"] == "CVE-2021-41773" for h in p.hits))
check("nuclei host observed", ("subdomain", "app.example.test") in p.hosts)
check("nuclei matched-at endpoint",
      "https://app.example.test/cgi-bin/.%2e/.%2e/etc/passwd" in p.endpoints)

# ---------------------------------------------------------------- httpx
p = kp.parse(load("httpx.jsonl"))
check("httpx jsonl detected", p.tools == {"httpx"}, str(p.tools))
check("httpx jsonl endpoints", len(p.endpoints) == 2, str(sorted(p.endpoints)))
check("httpx jsonl two hosts",
      {("subdomain", "app.example.test"), ("subdomain", "api.example.test")} <= p.hosts,
      str(sorted(p.hosts)))

p = kp.parse(load("httpx.txt"))
check("httpx text detected", p.tools == {"httpx"}, str(p.tools))
check("httpx text endpoints", p.endpoints == {"https://app.example.test",
                                              "https://app.example.test/admin"},
      str(sorted(p.endpoints)))

# ---------------------------------------------------------------- ffuf
p = kp.parse(load("ffuf.json"))
check("ffuf detected", p.tools == {"ffuf"}, str(p.tools))
check("ffuf endpoints",
      p.endpoints == {"https://app.example.test/admin", "https://app.example.test/login"},
      str(sorted(p.endpoints)))

# ---------------------------------------------------------------- masscan
p = kp.parse(load("masscan.json"))
check("masscan detected", p.tools == {"masscan"}, str(p.tools))
check("masscan host", ("ip", "203.0.113.10") in p.hosts, str(sorted(p.hosts)))
check("masscan ports", {s[1] for s in p.services} == {"443", "8080"}, str(sorted(s[1] for s in p.services)))
check("masscan service name", {s[1]: s[3] for s in p.services}.get("443") == "https",
      str({s[1]: s[3] for s in p.services}))

# ---------------------------------------------------------------- testssl
p = kp.parse(load("testssl.json"))
check("testssl detected", p.tools == {"testssl"}, str(p.tools))
check("testssl host", ("ip", "203.0.113.10") in p.hosts, str(sorted(p.hosts)))
check("testssl finding severities", [h["severity"] for h in p.hits] == ["low"],
      str([h["severity"] for h in p.hits]))
check("testssl service node", any(s[3] == "tls" for s in p.services), str(p.services))

# ---------------------------------------------------------------- nikto
p = kp.parse(load("nikto.txt"))
check("nikto detected", p.tools == {"nikto"}, str(p.tools))
check("nikto host", ("subdomain", "app.example.test") in p.hosts, str(sorted(p.hosts)))
check("nikto endpoints", {"https://app.example.test/admin",
                           "https://app.example.test/server-status"} <= p.endpoints,
      str(sorted(p.endpoints)))
check("nikto cve hit", any(h["template"] == "CVE-2021-41773" for h in p.hits), str(p.hits))

# ---------------------------------------------------------------- katana
p = kp.parse(load("katana.jsonl"))
check("katana detected", p.tools == {"katana"}, str(p.tools))
check("katana endpoints (query stripped, junk line skipped)",
      p.endpoints == {"https://app.example.test/admin", "https://app.example.test/api/v1/users"},
      str(sorted(p.endpoints)))

# ---------------------------------------------------------------- feroxbuster
p = kp.parse(load("feroxbuster.txt"))
check("feroxbuster detected", p.tools == {"feroxbuster"}, str(p.tools))
check("feroxbuster endpoints",
      p.endpoints == {"https://app.example.test/admin", "https://app.example.test/old",
                      "https://app.example.test/backup"},
      str(sorted(p.endpoints)))

# ---------------------------------------------------------------- safety
check("garbage returns empty", kp.parse("\x00\x01 not a log at all").tools == set())
check("truncated xml does not raise", kp.parse('<nmaprun><host><address addr="1.1.1.1"').hosts == set())
check("truncated json line skipped", kp.parse('{"template-id":"x","info":').hits == [])

# ---------------------------------------------------------------- report
failed = [r for r in results if not r[1]]
for name, ok, detail in results:
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if not ok and detail else ""))
print()
print(f"{len(results) - len(failed)} passed, {len(failed)} failed")
sys.exit(1 if failed else 0)
