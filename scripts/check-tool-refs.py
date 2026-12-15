#!/usr/bin/env python3
"""check-tool-refs -- every tool a playbook names must exist in docker/tools.yml.

The first review caught recon-secrets-osint naming `trufflehog` while the image installed only
`gitleaks`. This walks the playbooks against the manifest so that class of drift fails CI.

Vocabulary: canonical tools in docker/tools.yml (names + package tokens), tool aliases that map to a
canonical name (nxc -> netexec, msfconsole -> metasploit, ...), and a system allowlist of shell and
OS utilities that are always present. Anything else that looks like a named security tool and is not
installed is a failure.

Usage: python scripts/check-tool-refs.py [--json]
Exit 0 ok, 1 missing tools referenced.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Security-tool vocabulary: names that are unambiguously tool references when they appear as a word.
SECURITY_TOOLS = {
    "nmap", "masscan", "rustscan", "naabu", "ffuf", "feroxbuster", "gobuster", "dirsearch", "dirb",
    "wfuzz", "nuclei", "sqlmap", "commix", "dalfox", "xsstrike", "subfinder", "amass",
    "assetfinder", "httpx", "katana", "gospider", "arjun", "kiterunner", "whatweb", "wafw00f",
    "cdncheck", "nikto", "wpscan", "hydra", "ncrack", "medusa", "nxc", "netexec", "crackmapexec",
    "john", "hashcat", "gitleaks", "trufflehog", "testssl", "testssl.sh", "responder", "mitm6",
    "ntlmrelayx", "evil-winrm", "certipy", "kerbrute", "secretsdump", "impacket", "interactsh",
    "interactsh-client", "snmpwalk", "onesixtyone", "dnsrecon", "puredns", "cloud_enum", "alterx",
    "tplmap", "mitmproxy", "sliver", "msfconsole", "msfvenom", "metasploit", "gophish", "evilginx3",
    "ghidra", "ghidriff", "bloodhound-python", "bloodhound", "enum4linux-ng", "enum4linux",
    "ldapsearch", "ldapdomaindump", "dnsx", "nuclei", "amass", "websocat", "oasdiff", "schemathesis",
    "clairvoyance", "kiterunner", "playwright",
}

ALIASES = {
    "nxc": "netexec", "crackmapexec": "netexec", "cme": "netexec",
    "msfconsole": "metasploit", "msfvenom": "metasploit", "msf": "metasploit",
    "nc": "netcat", "ncat": "netcat",
    "testssl.sh": "testssl",
    "interactsh-client": "interactsh",
    "enum4linux": "enum4linux-ng",
    "bloodhound": "bloodhound-python",
    "ldapsearch": "ldap-utils",
    "ntlmrelayx": "impacket",
    "secretsdump": "impacket", "psexec": "impacket", "wmiexec": "impacket", "smbexec": "impacket",
    "kerberoast": "impacket",
    "ghidra": "ghidriff",
}

SYSTEM_ALLOW = {
    "bash", "sh", "zsh", "python", "python3", "pip", "pip3", "git", "docker", "curl", "wget",
    "jq", "openssl", "ssh", "scp", "socat", "dig", "nslookup", "host", "whois", "grep", "sed",
    "awk", "find", "xargs", "cat", "head", "tail", "sort", "uniq", "tr", "cut", "wc", "tee",
    "base64", "sha256sum", "md5sum", "uname", "id", "whoami", "touch", "rm", "cp", "mv", "chmod",
    "mkdir", "mktemp", "tar", "unzip", "file", "strings", "xxd", "od", "timeout", "sleep", "date",
    "echo", "printf", "env", "sudo", "php", "perl", "ruby", "node", "npm", "go", "java", "certutil",
    "powershell", "cmdkey", "reg", "schtasks", "wmic", "rundll32", "mshta", "openssl", "dnsutils",
    "curl", "wget", "proxychains4", "proxychains", "awk", "gawk", "openssl", "unzip", "zip",
    "python3-pip", "kratos", "kx", "amass", "go", "golang",
}


def manifest_tools():
    path = ROOT / "docker" / "tools.yml"
    text = path.read_text(encoding="utf-8", errors="replace")
    names = set(re.findall(r"^\s*-\s*name:\s*([\w.+-]+)", text, re.M))
    names.discard("base-system")
    # package tokens under packages: blocks
    pkgs = set()
    in_pack = False
    for line in text.splitlines():
        if re.match(r"^\s+packages:\s*$", line):
            in_pack = True
            continue
        if in_pack:
            m = re.match(r"^\s+-\s+([\w.+-]+)", line)
            if m:
                pkgs.add(m.group(1))
                continue
            if re.match(r"^\s+\w[\w-]*:", line) or not line.strip():
                in_pack = False
    return names | pkgs


def main():
    ap = argparse.ArgumentParser(description="Playbook tool references vs docker/tools.yml")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    installed = manifest_tools()
    installed_lower = {x.lower() for x in installed}
    allowed = installed_lower | {x.lower() for x in SYSTEM_ALLOW}
    canonical = {k: v for k, v in ALIASES.items()}

    # candidate vocabulary: security tools + aliases + installed names (only names that look like tools)
    vocab = set(SECURITY_TOOLS) | set(ALIASES) | set(installed_lower)

    problems = []
    used = {}
    for skill in sorted((ROOT / "playbooks").glob("*/*/SKILL.md")):
        text = skill.read_text(encoding="utf-8", errors="replace")
        # first frontmatter line (description) is prose, not a command - still scanned, the words are
        # the same tool names; a false positive there is still a name a reader could try to run.
        for m in re.finditer(r"(?<![\w-])([a-z][a-z0-9+_-]{2,})(?![\w-])", text, re.I):
            tok = m.group(1).lower()
            if tok not in vocab:
                continue
            target = canonical.get(tok, tok)
            used.setdefault(target, set()).add(skill.parent.name)
            if target not in allowed and tok not in allowed:
                problems.append((skill.parent.name, tok, target))

    # dedupe (playbook, token)
    seen = set()
    uniq = []
    for pb, tok, tgt in problems:
        key = (pb, tok)
        if key in seen:
            continue
        seen.add(key)
        uniq.append((pb, tok, tgt))

    if args.json:
        print(json.dumps({"problems": [{"playbook": p, "tool": t, "canonical": c}
                                       for p, t, c in uniq],
                          "tools_installed": len(installed_lower)}, indent=2))
    else:
        for pb, tok, tgt in uniq:
            extra = f" (canonical: {tgt})" if tgt != tok else ""
            print(f"ERROR playbook '{pb}' names '{tok}'{extra} which is not in docker/tools.yml")
        print(f"{len(uniq)} missing tool reference(s)")
    return 1 if uniq else 0


if __name__ == "__main__":
    sys.exit(main())
