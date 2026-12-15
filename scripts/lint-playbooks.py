#!/usr/bin/env python3
"""lint-playbooks -- conformance checker for Kratos playbooks.

Checks every playbooks/<domain>/<name>/SKILL.md against the format spec:
frontmatter fields, tag vocabularies, required sections, token budget,
and the host-shell-agnostic command rule (target-touching tools must run
inside the kratos-tools container).

Exit code 1 if any errors. Warnings do not fail the run.
Usage: python scripts/lint-playbooks.py [path-to-playbooks-dir]
"""

import json
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOKS = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "playbooks"

KEBAB = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
WSTG_RE = re.compile(r"^WSTG-[A-Z]{4}-\d{2}$")
CWE_RE = re.compile(r"^CWE-\d+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RISKS = {"low", "medium", "high"}
INTENSITY = {"stealth", "balanced", "aggressive"}

# Exploitation-family prefixes: PoC + Continuation + risk field required
POC_PREFIXES = ("vuln-", "ad-", "cred-", "privesc", "c2-", "evasion-",
                "phishing-", "net-", "post-")

# Domains that are process/reporting playbooks, not techniques: tags optional
NO_TAG_DOMAINS = {"_meta", "report"}

# Text that caps continuation. Superseded by AGENTS.md "Execution authority"; a playbook that
# still carries it contradicts the governing policy, and rule 1 says that is fixed by editing the
# repo, not by deviating at runtime.
SUPERSEDED = (
    (re.compile(r"never chain past", re.I),
     "superseded: continuation is permitted when the finding requires it (AGENTS.md)"),
    (re.compile(r"even when the next step looks safe", re.I),
     "superseded: remove the ceiling, keep the blast-radius condition"),
    (re.compile(r"do not chain past", re.I),
     "superseded: continuation is permitted when the finding requires it (AGENTS.md)"),
)

# Target-touching tools: must appear on a line that routes through the container
# (invocation = tool name followed by whitespace or EOL; "host:x" labels don't match)
NET_TOOLS = re.compile(
    r"^(nmap|masscan|rustscan|naabu|ffuf|feroxbuster|gobuster|dirsearch|"
    r"nuclei|sqlmap|commix|dalfox|xsstrike|subfinder|amass|assetfinder|"
    r"httpx|katana|gospider|arjun|kiterunner|whatweb|wafw00f|cdncheck|"
    r"nikto|hydra|ncrack|medusa|nxc|netexec|crackmapexec|john|hashcat|"
    r"gitleaks|trufflehog|testssl|dig|whois|nslookup|host|responder|mitm6|"
    r"ntlmrelayx|evil-winrm|certipy|kerbrute|secretsdump|impacket|"
    r"interactsh|curl|wget|nc|netcat|snmpwalk|onesixtyone|dnsrecon|"
    r"puredns|cloud_enum|alterx|tplmap)\b(?=\s|$)", re.IGNORECASE)

ERROR = "ERROR"
WARN = "WARN "


def parse_frontmatter(text):
    """Return (fm_dict, body) or (None, reason)."""
    if not text.startswith("---"):
        return None, "file must start with '---' frontmatter delimiter"
    lines = text.splitlines()
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        return None, "unterminated frontmatter (missing closing '---')"
    fm = {}
    for line in lines[1:end]:
        m = re.match(r"^([a-zA-Z_][\w-]*):\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).strip()
        if val.startswith("[") and val.endswith("]"):
            items = [v.strip().strip("'\"") for v in val[1:-1].split(",") if v.strip()]
            fm[key] = items
        else:
            fm[key] = val.strip("'\"")
    return fm, "\n".join(lines[end + 1:])


def split_tags(val):
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [v.strip() for v in str(val).split(",") if v.strip()]


def check_playbook(domain, dirname, path):
    """Return list of (severity, message) for one playbook."""
    issues = []
    name = dirname
    text = path.read_text(encoding="utf-8")

    parsed, body = parse_frontmatter(text)
    if parsed is None:
        return [(ERROR, f"{domain}/{name}: {body}")], False
    fm = parsed
    body = str(body)

    # ── name ────────────────────────────────────────────────────────────
    if "name" not in fm:
        issues.append((ERROR, f"{domain}/{name}: frontmatter missing 'name'"))
    elif fm["name"] != name:
        issues.append((ERROR, f"{domain}/{name}: frontmatter name '{fm['name']}' != directory '{name}'"))
    elif not KEBAB.match(str(fm["name"])):
        issues.append((ERROR, f"{domain}/{name}: name must be kebab-case"))

    # ── description ─────────────────────────────────────────────────────
    desc = str(fm.get("description", ""))
    if not desc:
        issues.append((ERROR, f"{domain}/{name}: frontmatter missing 'description'"))
    else:
        if len(desc) > 1024:
            issues.append((ERROR, f"{domain}/{name}: description exceeds 1024 chars ({len(desc)})"))
        if "triggers:" not in desc.lower():
            issues.append((ERROR, f"{domain}/{name}: description must include a 'Triggers:' keyword list"))

    # ── tags ────────────────────────────────────────────────────────────
    attack = split_tags(fm.get("attack"))
    wstg = split_tags(fm.get("wstg"))
    for t in attack:
        if not ATTACK_RE.match(t):
            issues.append((ERROR, f"{domain}/{name}: bad ATT&CK tag '{t}' (expected T#### or T####.###)"))
    for t in wstg:
        if not WSTG_RE.match(t):
            issues.append((ERROR, f"{domain}/{name}: bad WSTG tag '{t}' (expected WSTG-XXXX-##)"))
    if domain not in NO_TAG_DOMAINS and not attack and not wstg:
        issues.append((ERROR, f"{domain}/{name}: needs at least one valid 'attack' or 'wstg' tag"))
    cwe = split_tags(fm.get("cwe"))
    if not cwe:
        issues.append((ERROR, f"{domain}/{name}: frontmatter missing 'cwe' (list of CWE-### tags)"))
    for tag in cwe:
        if not CWE_RE.match(str(tag).upper()):
            issues.append((ERROR, f"{domain}/{name}: bad CWE tag '{tag}' (expected CWE-###)"))
    last_reviewed = str(fm.get("last_reviewed") or "").strip()
    if not last_reviewed:
        issues.append((ERROR, f"{domain}/{name}: frontmatter missing 'last_reviewed' (YYYY-MM-DD)"))
    elif not DATE_RE.match(last_reviewed):
        issues.append((ERROR, f"{domain}/{name}: bad last_reviewed '{last_reviewed}' (expected YYYY-MM-DD)"))
    else:
        try:
            date.fromisoformat(last_reviewed)
        except ValueError:
            issues.append((ERROR, f"{domain}/{name}: bad last_reviewed '{last_reviewed}' (not a real date)"))

    # ── risk / intensity ────────────────────────────────────────────────
    exploitation = name.startswith(POC_PREFIXES)
    if "risk" in fm and str(fm["risk"]) not in RISKS:
        issues.append((ERROR, f"{domain}/{name}: risk must be one of {sorted(RISKS)}"))
    if exploitation and "risk" not in fm:
        issues.append((ERROR, f"{domain}/{name}: exploitation playbook requires a 'risk' field"))
    intensity = fm.get("intensity", [])
    if isinstance(intensity, str):
        intensity = [intensity] if intensity else []
    for p in intensity:
        if p not in INTENSITY:
            issues.append((ERROR, f"{domain}/{name}: bad intensity '{p}' (expected subset of {sorted(INTENSITY)})"))

    # ── headings ────────────────────────────────────────────────────────
    headings = re.findall(r"^##\s+(.+?)\s*$", body, re.MULTILINE)
    low = [h.lower() for h in headings]
    if not re.search(r"^#\s+", body, re.MULTILINE):
        issues.append((ERROR, f"{domain}/{name}: missing '# <Title>' H1"))
    required_titles = {
        "preconditions": "Preconditions",
        "evidence": "Evidence",
        "references": "References",
        "expected output": "Expected output",
        "definition of done": "Definition of done",
        "limitations": "Limitations",
    }
    for required, title in required_titles.items():
        if required not in low:
            issues.append((ERROR, f"{domain}/{name}: missing '## {title}' section"))
    for heading, needle in (("definition of done", "- [ ]"), ("limitations", "- ")):
        m = re.search(rf"(?ims)^##\s+{re.escape(heading)}\s*\n(.*?)(?=^##\s|\Z)", body)
        if not m or needle not in m.group(1):
            issues.append((ERROR, f"{domain}/{name}: '## {heading.title()}' section is empty "
                                  f"(expected '{needle}' bullet(s))"))
    if not any(h.startswith("phase") for h in low):
        issues.append((ERROR, f"{domain}/{name}: missing '## Phases' or '## Phase N' sections"))
    if exploitation:
        if "poc" not in low:
            issues.append((ERROR, f"{domain}/{name}: exploitation playbook missing '## PoC' section"))
        if not any(h.startswith(("continuation", "escalation")) for h in low):
            issues.append((ERROR, f"{domain}/{name}: exploitation playbook missing '## Continuation' section"))

    # ── superseded policy text ──────────────────────────────────────────
    for rx, msg in SUPERSEDED:
        if rx.search(body):
            issues.append((ERROR, f"{domain}/{name}: {msg}"))

    # ── token budget ────────────────────────────────────────────────────
    nchars = len(text)
    if nchars > 24000:
        issues.append((ERROR, f"{domain}/{name}: SKILL.md too large ({nchars} chars ≈ {nchars // 4} tokens; keep < 5k tokens / ~20k chars)"))
    elif nchars > 18000:
        issues.append((WARN, f"{domain}/{name}: close to token budget ({nchars} chars) — consider moving detail to docs/"))

    # ── host-shell-agnostic commands ────────────────────────────────────
    in_fence = False
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            continue
        cmd = stripped.lstrip("$").strip()
        if cmd.startswith("#"):
            continue
        m = NET_TOOLS.match(cmd)
        if m:
            routed = ("docker exec" in cmd) or cmd.startswith("kx ") or ("kx " in cmd[:6])
            if not routed:
                issues.append((ERROR, f"{domain}/{name}: line {lineno}: host-level '{m.group(1)}' must run via docker exec / kx — got: {cmd[:80]}"))

    # ── heredocs are a quoting hazard across PowerShell/bash ────────────
    if re.search(r"<<\s*'?(\w+)'?", text):
        issues.append((WARN, f"{domain}/{name}: heredoc detected — prefer single-quoted one-liners or base64 payloads (see conventions)"))

    # ── references contain links ────────────────────────────────────────
    refs_idx = body.lower().rfind("## references")
    if refs_idx != -1:
        refs = body[refs_idx:]
        if "http" not in refs and "playbooks/" not in refs:
            issues.append((WARN, f"{domain}/{name}: References section has no links"))

    return issues, True


def build_index():
    """Machine-readable skill routing index. Deterministic: sorted by domain then name."""
    out = {"version": 1, "playbooks": []}
    for domain_dir in sorted(p for p in PLAYBOOKS.iterdir() if p.is_dir()):
        for pb_dir in sorted(p for p in domain_dir.iterdir() if p.is_dir()):
            skill = pb_dir / "SKILL.md"
            if not skill.exists():
                continue
            try:
                text = skill.read_text(encoding="utf-8")
            except OSError:
                continue
            fm, _ = parse_frontmatter(text)
            if not fm:
                continue
            desc = str(fm.get("description", ""))
            triggers = []
            m = re.search(r"Triggers:\s*(.+?)(?:\.\s*$|$)", desc)
            if m:
                triggers = [t.strip().strip("'\"") for t in m.group(1).split(",") if t.strip()]
            out["playbooks"].append({
                "name": fm.get("name") or pb_dir.name,
                "domain": domain_dir.name,
                "description": desc,
                "triggers": triggers,
                "attack": fm.get("attack") or [],
                "wstg": fm.get("wstg") or [],
                "cwe": fm.get("cwe") or [],
                "last_reviewed": fm.get("last_reviewed") or "",
                "risk": fm.get("risk") or "",
                "intensity": fm.get("intensity") or [],
            })
    return out


def write_index():
    target = PLAYBOOKS / "index.json"
    body = json.dumps(build_index(), indent=2, sort_keys=False) + "\n"
    target.write_text(body, encoding="utf-8", newline="\n")
    return len(build_index()["playbooks"])


def main():
    if not PLAYBOOKS.exists():
        print(f"lint-playbooks: playbooks dir not found: {PLAYBOOKS}")
        return 2
    errors = 0
    warnings = 0
    checked = 0
    for domain_dir in sorted(p for p in PLAYBOOKS.iterdir() if p.is_dir()):
        for pb_dir in sorted(p for p in domain_dir.iterdir() if p.is_dir()):
            skill = pb_dir / "SKILL.md"
            if not skill.exists():
                print(f"ERROR {domain_dir.name}/{pb_dir.name}: missing SKILL.md")
                errors += 1
                continue
            issues, _ = check_playbook(domain_dir.name, pb_dir.name, skill)
            checked += 1
            for sev, msg in issues:
                print(f"{sev}  {msg}")
                if sev == ERROR:
                    errors += 1
                else:
                    warnings += 1
    print(f"\n{checked} playbook(s) checked — {errors} error(s), {warnings} warning(s)")
    if errors:
        print("FAIL")
        return 1
    n = write_index()
    print(f"index: playbooks/index.json ({n} playbooks)")
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
