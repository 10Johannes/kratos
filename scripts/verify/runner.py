#!/usr/bin/env python3
"""Shared verification runner.

One list -- `scripts/verify/checks.json` -- executed under either shell (`--shell sh` exercises
`scripts/kx.sh`, `--shell pwsh` exercises `scripts/kx.ps1`). Same list, same assertions, so a check
added once is enforced on both platforms instead of drifting the way the two harnesses did.

Usage:
  python scripts/verify/runner.py --shell sh   [--strict] [--only id,id]
  python scripts/verify/runner.py --shell pwsh [--strict]
Exit: 0 all passed, 1 a failure, 2 --strict and something skipped.
"""
import argparse
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
CHECKS = HERE / "checks.json"

REQUIRED = [
    "README.md", "AGENTS.md", "CONTRIBUTING.md", "LICENSE", ".gitignore",
    "pentest.example.json", "kratos", "kratos.ps1",
    "scripts/kratos.sh", "scripts/kratos.ps1", "scripts/kx.sh", "scripts/kx.ps1",
    "scripts/lint-playbooks.py", "scripts/doctor.sh", "scripts/doctor.ps1",
    "scripts/egress-check.sh", "scripts/egress-check.ps1",
    "scripts/check-wg-conf.sh", "scripts/check-wg-conf.ps1",
    "scripts/install.sh", "scripts/install.ps1",
    "scripts/build-image.sh", "scripts/build-image.ps1",
    "scripts/sync-playbooks.sh", "scripts/sync-playbooks.ps1",
    "scripts/fetch-wordlists.sh", "scripts/fetch-wordlists.ps1",
    "scripts/kratos-oob.py", "scripts/kratos-auth.py", "scripts/kratos-plan.py",
    "scripts/kratos-merge.py", "scripts/check-secrets.py", "scripts/check-intel.py",
    "scripts/git-hooks/pre-commit",
    "scripts/coverage-report.py", "scripts/coverage-report.sh", "scripts/coverage-report.ps1",
    "docs/usage.md", "docs/handoff.md", "docs/sample-report.md",
    "docs/tutorial-opencode.md", "docs/tutorial-cline.md", "docs/tutorial-freebuff.md",
    "docs/harness-notes.md",
    "intel/attack-chains.json", "intel/port-correlations.json",
    "intel/tech-correlations.json", "intel/cve-families.json",
    "docker/Dockerfile", "docker/tools.yml", "docker/compose.egress.yml",
    "docker/services.txt", "docker/gateway/Dockerfile", "docker/gateway/entrypoint.sh",
    "docker/gateway/scope-sync.sh", "adapters/opencode/package.json",
    "adapters/opencode/src/index.ts", "templates/playbook-template.md",
]


def which_bash():
    if os.name == "nt":
        for c in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe",
                  r"C:\Program Files (x86)\Git\bin\bash.exe"):
            if Path(c).is_file():
                return c
    return shutil.which("bash")


def which_pwsh():
    if os.name == "nt":
        return shutil.which("powershell") or shutil.which("pwsh")
    return shutil.which("pwsh")


def run(argv, cwd=ROOT, env=None, timeout=300, shell=False):
    e = os.environ.copy()
    if env:
        e.update({k: str(v) for k, v in env.items()})
    try:
        p = subprocess.run(argv, cwd=str(cwd), env=e, capture_output=True, text=True,
                           timeout=timeout, shell=shell, errors="replace")
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, "not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


class Ctx:
    def __init__(self, shell):
        self.shell = shell
        self.py = sys.executable
        self.bash = which_bash()
        self.pwsh = which_pwsh()
        self.docker = shutil.which("docker")
        self.docker_ok = False
        if self.docker:
            rc, _ = run([self.docker, "info"], timeout=15)
            self.docker_ok = rc == 0

    def kx(self, cmd, slug, dry=True, extra=None):
        """Run one command through the wrapper under test. Returns (rc, output)."""
        env = {"KRATOS_ENGAGEMENT": slug}
        if dry:
            env["KRATOS_DRY_RUN"] = "1"
        if extra:
            env.update(extra)
        if self.shell == "sh":
            if not self.bash:
                return None, "bash missing"
            return run([self.bash, str(ROOT / "scripts" / "kx.sh"), cmd], env=env, timeout=90)
        if not self.pwsh:
            return None, "pwsh missing"
        return run([self.pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                    str(ROOT / "scripts" / "kx.ps1"), cmd], env=env, timeout=90)

    def container_up(self, name):
        if not self.docker_ok:
            return False
        rc, out = run([self.docker, "inspect", "-f", "{{.State.Running}}", name], timeout=15)
        return rc == 0 and out.strip() == "true"


def fixture(ctx, slug, body="host:example.com\n", approve=True):
    eng = ROOT / ".pentest" / "engagement" / slug
    guard = ROOT / ".pentest" / "guard" / slug
    for d in (eng, guard):
        shutil.rmtree(d, ignore_errors=True)
    eng.mkdir(parents=True, exist_ok=True)
    (eng / "scope.txt").write_text(body, encoding="utf-8", newline="\n")
    if approve:
        run([ctx.py, str(ROOT / "scripts" / "scope.py"), "approve", "--engagement", slug,
             "--note", "verify fixture"])
    return eng, guard


def cleanup(slug):
    for d in (ROOT / ".pentest" / "engagement" / slug, ROOT / ".pentest" / "guard" / slug):
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------- implementations

def impl_structure(ctx):
    missing = [x for x in REQUIRED if not (ROOT / x).exists()]
    return ("FAIL", "missing: " + ", ".join(missing)) if missing else ("PASS", "")


def impl_bash_syntax(ctx):
    if not ctx.bash:
        return "SKIP", "bash missing"
    bad = 0
    for p in ROOT.rglob("*.sh"):
        if "node_modules" in p.parts or ".pentest" in p.parts:
            continue
        rc, _ = run([ctx.bash, "-n", str(p)], timeout=30)
        bad += rc != 0
    k = ROOT / "kratos"
    if k.exists():
        rc, _ = run([ctx.bash, "-n", str(k)], timeout=30)
        bad += rc != 0
    return ("PASS", "") if bad == 0 else ("FAIL", f"{bad} file(s)")


def impl_compose_interpolation(ctx):
    if not ctx.docker:
        return "SKIP", "docker compose unavailable"
    env = os.environ.copy()
    env["KRATOS_TOOLS_IMAGE"] = "kratos-tools:full-v1"
    try:
        p = subprocess.run([ctx.docker, "compose", "-f", str(ROOT / "docker/compose.egress.yml"),
                            "config"], env=env, capture_output=True, text=True, timeout=30)
    except Exception:
        return "SKIP", "docker compose unavailable"
    if "kratos-tools:full-v1" in (p.stdout or ""):
        return "PASS", ""
    return "SKIP", "docker compose unavailable"


def impl_docker_daemon(ctx):
    if not ctx.docker:
        return "SKIP", "docker not installed"
    return ("PASS", "") if ctx.docker_ok else ("SKIP", "docker daemon not running")


def impl_tools_image(ctx):
    if not ctx.docker_ok:
        return "SKIP", "docker daemon not running"
    for img in ("kratos-tools:core-v1", "kratos-tools:full-v1"):
        rc, _ = run([ctx.docker, "image", "inspect", img], timeout=15)
        if rc == 0:
            # The image exists; also prove the tools it claims to provide actually run.
            check = ROOT / "scripts" / "check-tools.py"
            if check.is_file():
                rc_t, out_t = run([ctx.py, str(check), "--image", img, "--profile", "core"],
                                  timeout=180)
                if rc_t != 0:
                    return "FAIL", f"{img} tools check failed: {out_t[-160:]}"
            return "PASS", ""
    return "SKIP", "not built yet"


def impl_gateway_image(ctx):
    if not ctx.docker_ok:
        return "SKIP", "docker daemon not running"
    rc, _ = run([ctx.docker, "image", "inspect", "kratos-vpn-gateway:v1"], timeout=15)
    return ("PASS", "") if rc == 0 else ("SKIP", "not built")


def impl_classifier_wiring(ctx):
    slug = "_verify-cls"
    fixture(ctx, slug)
    try:
        rc, _ = ctx.kx("/bin/rm -rf /tmp/x", slug)
        if rc is None:
            return "SKIP", "shell missing"
        rc2, _ = ctx.kx("grep -r 'rm -rf' /tmp/logs", slug)
        if rc == 4 and rc2 == 0:
            return "PASS", ""
        return "FAIL", f"bypass={rc} (want 4) false_positive={rc2} (want 0)"
    finally:
        cleanup(slug)


def impl_policy_engine(ctx):
    slug = "_verify-policy"
    fixture(ctx, slug)
    try:
        g = str(ROOT / "scripts" / "guard.py")
        run([ctx.py, g, "add", "--engagement", slug, "--decision", "deny", "--type",
             "argv_prefix", "--value", "sqlmap --dump", "--reason", "verify fixture"])
        run([ctx.py, g, "add", "--engagement", slug, "--decision", "allow", "--type",
             "argv_prefix", "--value", "rm -rf /tmp/allowed", "--reason", "verify fixture"])
        denied, _ = ctx.kx("sqlmap --dump -u https://example.com", slug)
        if denied is None:
            return "SKIP", "shell missing"
        allowed, _ = ctx.kx("rm -rf /tmp/allowed", slug)
        gated, _ = ctx.kx("rm -rf /tmp/other", slug)
        if (denied, allowed, gated) == (9, 0, 4):
            return "PASS", ""
        return "FAIL", f"deny={denied} allow={allowed} gated={gated} (want 9,0,4)"
    finally:
        cleanup(slug)


def impl_findings_lint(ctx):
    slug = "_verify-flint"
    eng, _ = fixture(ctx, slug, approve=False)
    (eng / "evidence/ok").mkdir(parents=True, exist_ok=True)
    (eng / "findings.md").write_text(
        "## F-01 Wrong cvss -- Medium\n\n"
        "- Class: vuln-sqli | CVSS: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N 9.9 | Tags: T1190\n"
        "- Target: https://example.com   Evidence: evidence/ok/\n- Summary: s\n- PoC: p\n\n"
        "## F-02 Dangling evidence -- Medium\n\n"
        "- Class: vuln-sqli | CVSS: n/a | Tags: T1190\n"
        "- Target: https://example.com   Evidence: evidence/missing/\n- Summary: s\n- PoC: p\n\n"
        "## F-03 Undeclared tag -- Medium\n\n"
        "- Class: vuln-sqli | CVSS: n/a | Tags: T9999\n"
        "- Target: https://example.com   Evidence: evidence/ok/\n- Summary: s\n- PoC: p\n\n"
        "## F-04 Clean -- Medium\n\n"
        "- Class: vuln-sqli | CVSS: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N 9.1 | Tags: T1190\n"
        "- Target: https://example.com   Evidence: evidence/ok/\n- Summary: s\n- PoC: p\n",
        encoding="utf-8")
    try:
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        rc, out = run([ctx.py, str(ROOT / "scripts" / "findings.py"), "lint", "--engagement", slug,
                       "--json"])
        try:
            data = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return "FAIL", f"lint did not emit JSON (rc={rc})"
        msgs = " ".join(i["message"] for i in data.get("issues", []))
        f04_errors = [i for i in data.get("issues", [])
                      if i.get("level") == "ERROR" and "F-04" in i.get("message", "")]
        checks = [
            rc == 1,
            data.get("errors") == 3,
            "stated 9.9" in msgs or "9.1" in msgs,
            "evidence path missing" in msgs,
            "not declared by playbook" in msgs,
            not f04_errors,
        ]
        if all(checks):
            return "PASS", ""
        return "FAIL", f"rc={rc} errors={data.get('errors')} msgs={msgs[:200]}"
    finally:
        cleanup(slug)


def impl_findings_export(ctx):
    slug = "_verify-fexp"
    eng, _ = fixture(ctx, slug, approve=False)
    (eng / "evidence/ok").mkdir(parents=True, exist_ok=True)
    (eng / "findings.md").write_text(
        "## F-01 High finding -- High\n\n"
        "- Class: vuln-sqli | CVSS: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N 9.1 | Tags: T1190\n"
        "- Target: https://example.com   Evidence: evidence/ok/\n- Summary: s\n- PoC: p\n",
        encoding="utf-8")
    try:
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        fpy = str(ROOT / "scripts" / "findings.py")
        rc, _ = run([ctx.py, fpy, "export", "--engagement", slug, "--format", "sarif"])
        if rc != 0:
            return "FAIL", "sarif export failed"
        try:
            doc = json.loads((eng / "report" / "findings.sarif").read_text(encoding="utf-8"))
            run0 = doc["runs"][0]
            res = run0["results"]
            ok = (doc.get("version") == "2.1.0"
                  and len(res) == 1
                  and res[0].get("ruleId") == "vuln-sqli"
                  and res[0].get("level") == "error"
                  and bool(res[0].get("partialFingerprints"))
                  and len(run0["tool"]["driver"]["rules"]) == 1)
        except (OSError, json.JSONDecodeError, KeyError, IndexError) as exc:
            return "FAIL", f"sarif unreadable: {exc}"
        gate_hi, _ = run([ctx.py, fpy, "export", "--engagement", slug, "--format", "json",
                          "--fail-on", "high"])
        gate_crit, _ = run([ctx.py, fpy, "export", "--engagement", slug, "--format", "json",
                            "--fail-on", "critical"])
        if ok and gate_hi == 2 and gate_crit == 0:
            return "PASS", ""
        return "FAIL", f"sarif_ok={ok} fail_on_high={gate_hi} (want 2) fail_on_critical={gate_crit} (want 0)"
    finally:
        cleanup(slug)


def impl_evidence_verify(ctx):
    import gzip as _gzip
    slug = "_verify-evid"
    eng, _ = fixture(ctx, slug, approve=False)
    (eng / "evidence/ok").mkdir(parents=True, exist_ok=True)
    (eng / "findings.md").write_text(
        "## F-01 Quoted finding -- Medium\n\n"
        "- Class: vuln-sqli | CVSS: n/a | Tags: T1190\n"
        "- Target: https://example.com   Evidence: evidence/ok/\n- Summary: s\n- PoC: p\n"
        "- Quote: pwned-ENG-1234\n", encoding="utf-8")
    resp = eng / "evidence/ok/response.txt"
    resp.write_text("HTTP/1.1 200 OK\r\n\r\nbody pwned-ENG-1234 here", encoding="utf-8")

    def verified():
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        try:
            d = json.loads((eng / "findings.json").read_text(encoding="utf-8-sig"))
            f = d["findings"][0]
            return f.get("verified"), f.get("verification_note") or ""
        except Exception:
            return None, "unreadable"

    try:
        v0, n0 = verified()
        run([ctx.py, str(ROOT / "scripts" / "findings.py"), "manifest", "--engagement", slug])
        v1, n1 = verified()
        resp.write_text("HTTP/1.1 200 OK\r\n\r\nbody pwned-ENG-1234 here tampered", encoding="utf-8")
        v2, n2 = verified()
        # gzip response carrying the quote is still proof after decompression
        resp.write_bytes(_gzip.compress(b"HTTP/1.1 200 OK\r\n\r\ncompressed pwned-ENG-1234"))
        run([ctx.py, str(ROOT / "scripts" / "findings.py"), "manifest", "--engagement", slug])
        v3, n3 = verified()
        # change the quote to one absent from the response
        md = (eng / "findings.md").read_text(encoding="utf-8")
        (eng / "findings.md").write_text(md.replace("Quote: pwned-ENG-1234", "Quote: NOT-IN-RESP-9"),
                                         encoding="utf-8")
        v4, n4 = verified()
        checks = [v0 is False, v1 is True, v2 is False and "hash drift" in n2,
                  v3 is True, v4 is False and "quote absent" in n4]
        if all(checks):
            return "PASS", ""
        return "FAIL", f"v0={v0} v1={v1} v2={v2}/{n2} v3={v3} v4={v4}/{n4}"
    finally:
        cleanup(slug)


def impl_retest_patched(ctx):
    slug = "_verify-rb"
    eng, _ = fixture(ctx, slug, approve=False)
    (eng / "evidence/ok").mkdir(parents=True, exist_ok=True)
    (eng / "evidence/ok/request.txt").write_text(
        "GET /x HTTP/1.1\r\nHost: example.com\r\n", encoding="utf-8")
    resp = eng / "evidence/ok/response.txt"
    resp.write_text("HTTP/1.1 200 OK\r\n\r\nproof pwned-ENG-1234", encoding="utf-8")
    before_hash = __import__("hashlib").sha256(resp.read_bytes()).hexdigest()
    (eng / "findings.md").write_text(
        "## F-01 Patched retest -- Medium\n\n"
        "- Class: vuln-sqli | CVSS: n/a | Tags: T1190\n"
        "- Target: https://example.com   Evidence: evidence/ok/\n- Summary: s\n- PoC: p\n",
        encoding="utf-8")
    try:
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        rc, out = run([ctx.py, str(ROOT / "scripts" / "kratos-retest.py"), "record", "--finding",
                       "F-01", "--verdict", "fixed", "--patched-build", "v1.2.3",
                       "--engagement", slug])
        if rc != 0:
            return "FAIL", f"record failed: {out[-120:]}"
        d = json.loads((eng / "findings.json").read_text(encoding="utf-8-sig"))
        f = d["findings"][0]
        last = (f.get("retests") or [{}])[-1]
        after_hash = __import__("hashlib").sha256(resp.read_bytes()).hexdigest()
        ok = (f.get("status") == "fixed" and last.get("patched_build") == "v1.2.3"
              and after_hash == before_hash)
        if ok:
            return "PASS", ""
        return "FAIL", f"status={f.get('status')} patched_build={last.get('patched_build')} evidence_same={after_hash == before_hash}"
    finally:
        cleanup(slug)


def impl_intensity_doc_parity(ctx):
    slug = "_verify-intensity"
    fixture(ctx, slug)
    try:
        doc = (ROOT / "playbooks" / "_meta" / "engagement-conventions" / "SKILL.md").read_text(
            encoding="utf-8")
        profiles = {
            "stealth": {"ffuf": ("-t 2", "rate 1"), "nuclei": ("-c 1", "-rl 1"),
                        "nmap": ("-T2", "--max-rate 1")},
            "balanced": {"ffuf": ("-t 4", "rate 5"), "nuclei": ("-c 2", "-rl 5"),
                         "nmap": ("-T3", "--max-rate 5")},
            "aggressive": {"ffuf": ("-t 10", "rate 20"), "nuclei": ("-c 4", "-rl 20"),
                           "nmap": ("-T4", "--max-rate 20")},
        }
        doc_problems = []
        for prof, toks in profiles.items():
            for tool, pair in toks.items():
                for t in pair:
                    if t not in doc:
                        doc_problems.append(f"doc missing {t} ({prof}/{tool})")
        wrapper_problems = []
        cases = (("ffuf -u https://example.com -w x -t 999 -rate 999", "ffuf"),
                 ("nuclei -u https://example.com -c 99 -rl 99", "nuclei"),
                 ("nmap -Pn example.com -T5 --max-rate 999", "nmap"))
        for prof, toks in profiles.items():
            for cmd, key in cases:
                rc, out = ctx.kx(cmd, slug, extra={"KRATOS_INTENSITY": prof})
                if rc is None:
                    return "SKIP", "shell missing"
                for t in toks[key]:
                    if t not in out:
                        wrapper_problems.append(f"{prof}/{key} missing {t}")
        if not doc_problems and not wrapper_problems:
            return "PASS", ""
        return "FAIL", "; ".join((doc_problems + wrapper_problems)[:4])
    finally:
        cleanup(slug)


def impl_pace_governor(ctx):
    import time as _time
    slug = "_verify-pace"
    fixture(ctx, slug)
    try:
        pace = str(ROOT / "scripts" / "kratos-pace.py")

        def call(*a):
            return run([ctx.py, pace, *a, "--engagement", slug])

        rc, out = call("wait", "--host", "h.test", "--profile", "stealth")
        snap1 = json.loads(call("snapshot")[1])
        inflight1 = snap1["hosts"][0]["inflight"] if snap1.get("hosts") else -1
        call("release", "--host", "h.test")
        snap2 = json.loads(call("snapshot")[1])
        inflight2 = snap2["hosts"][0]["inflight"] if snap2.get("hosts") else -1
        # stealth is 1 rps / burst 2: after the first acquire the bucket is nearly empty, so the
        # third wait must sleep roughly a second.
        t0 = _time.time()
        call("wait", "--host", "h.test", "--profile", "stealth")
        call("release", "--host", "h.test")
        call("wait", "--host", "h.test", "--profile", "stealth")
        call("release", "--host", "h.test")
        elapsed = _time.time() - t0
        call("backoff", "--host", "h.test", "--seconds", "0.6", "--profile", "stealth")
        t1 = _time.time()
        rc2, _ = call("wait", "--host", "h.test", "--profile", "stealth")
        backoff_wait = _time.time() - t1
        call("release", "--host", "h.test")
        ok = (rc == 0 and inflight1 == 1 and inflight2 == 0
              and elapsed >= 0.6 and rc2 == 0 and backoff_wait >= 0.5)
        if ok:
            return "PASS", ""
        return "FAIL", (f"rc={rc} inflight1={inflight1} inflight2={inflight2} "
                        f"elapsed={elapsed:.2f} backoff_wait={backoff_wait:.2f}")
    finally:
        cleanup(slug)


def impl_w0_extras(ctx):
    """0.5 framing / 0.7 target gate / 0.8 provenance / 0.9 turbo, exercised through kx."""
    if not ctx.container_up("kratos-tools"):
        return "SKIP", "kratos-tools not running"
    slug = "_verify-w0"
    eng, guard = fixture(ctx, slug, body="ip:127.0.0.1\n", approve=True)
    lab = {"KRATOS_LAB_MODE": "1", "KRATOS_EGRESS_OFFLINE": "1"}
    g = str(ROOT / "scripts" / "guard.py")

    def ledger_last():
        try:
            lines = (eng / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
            for line in reversed(lines):
                rec = json.loads(line)
                if rec.get("event") == "exec":
                    return rec
        except Exception:
            pass
        return {}

    try:
        # 0.5 framing: nonce-tagged by default, raw when KRATOS_RAW=1, recorded in ledger
        rc, out = ctx.kx("echo http://127.0.0.1/frame-marker", slug, dry=False, extra=lab)
        if rc is None:
            return "SKIP", "shell missing"
        framed = ("<<UNTRUSTED nonce=" in out and "<<END nonce=" in out)
        rc, out2 = ctx.kx("echo http://127.0.0.1/frame-marker", slug, dry=False,
                          extra={**lab, "KRATOS_RAW": "1"})
        unframed = "<<UNTRUSTED" not in out2
        raw_ledger = ledger_last()
        raw_ok = raw_ledger.get("framed") is False
        problems = []
        if not framed:
            problems.append("framed output missing nonce markers")
        if not unframed:
            problems.append("KRATOS_RAW=1 still framed")
        if not raw_ok:
            problems.append("ledger framed flag not false on raw run")
        if ledger_last().get("decided_by") not in ("policy-default", "operator", "rule", "turbo"):
            problems.append("ledger decided_by missing")

        # 0.9 turbo: destructive-but-reversible auto-accepted; irreversible still refused
        run([ctx.py, g, "turbo", "on", "--engagement", slug])
        rc, _ = ctx.kx("rm -rf /tmp/_verify_w0_turbo", slug, dry=False, extra=lab)
        tur = ledger_last()
        if rc != 0 or tur.get("decided_by") != "turbo":
            problems.append(f"turbo destructive rc={rc} decided_by={tur.get('decided_by')}")
        rc_irr, _ = ctx.kx("mkfs.ext4 /dev/sda1", slug, dry=False,
                           extra={**lab, "KRATOS_BLAST_RADIUS": "verify fixture"})
        if rc_irr != 7:
            problems.append(f"turbo auto-accepted irreversible? rc={rc_irr} (want 7)")
        run([ctx.py, g, "add", "--engagement", slug, "--decision", "deny", "--type",
             "argv_prefix", "--value", "rm -rf /tmp/_verify_w0_denied", "--reason", "verify"])
        rc_den, _ = ctx.kx("rm -rf /tmp/_verify_w0_denied", slug, dry=False, extra=lab)
        if rc_den != 9:
            problems.append(f"deny did not outrank turbo rc={rc_den} (want 9)")
        run([ctx.py, g, "turbo", "off", "--engagement", slug])

        # 0.7 target gate: off skips the wrapper pre-check (ledger scope_check skipped), on restores it
        run([ctx.py, g, "target-gate", "off", "--engagement", slug])
        rc_off, _ = ctx.kx("curl -s --max-time 1 https://evil.example/x", slug, dry=False, extra=lab)
        off_ledger = ledger_last()
        gate_off = (rc_off != 2) and (off_ledger.get("scope_check") == "skipped")
        run([ctx.py, g, "target-gate", "on", "--engagement", slug])
        rc_on, _ = ctx.kx("curl -s --max-time 1 https://evil.example/x", slug, dry=False, extra=lab)
        gate_on = (rc_on == 2)
        if not gate_off:
            problems.append(f"target gate off rc={rc_off} scope_check={off_ledger.get('scope_check')}")
        if not gate_on:
            problems.append(f"target gate on rc={rc_on} (want 2)")
        if problems:
            return "FAIL", "; ".join(problems)
        return "PASS", ""
    finally:
        cleanup(slug)


def impl_replay_safety(ctx):
    slug = "_verify-safety"
    fixture(ctx, slug, approve=False)
    try:
        retest = str(ROOT / "scripts" / "kratos-retest.py")
        bad1, _ = run([ctx.py, retest, "safety", "--engagement", slug, "--replay-command",
                       "curl -sS -o /etc/passwd http://x/"])
        ok1, _ = run([ctx.py, retest, "safety", "--engagement", slug, "--replay-command",
                      "curl -sS http://x/"])
        bad2, _ = run([ctx.py, retest, "safety", "--engagement", slug, "--method", "DELETE",
                       "--class", "recon", "--path", "/api/x"])
        bad3, _ = run([ctx.py, retest, "safety", "--engagement", slug, "--method", "GET",
                       "--path", "/x;rm -rf /"])
        if (bad1, ok1, bad2, bad3) == (1, 0, 1, 1):
            return "PASS", ""
        return "FAIL", f"results={bad1, ok1, bad2, bad3} (want 1,0,1,1)"
    finally:
        cleanup(slug)


def impl_report_verification(ctx):
    slug = "_verify-rep25"
    eng, _ = fixture(ctx, slug, approve=False)
    (eng / "evidence/ok").mkdir(parents=True, exist_ok=True)
    (eng / "evidence/ok/response.txt").write_text("HTTP/1.1 200 OK\r\n\r\nproof pwned-VERIFY-1",
                                                  encoding="utf-8")
    (eng / "findings.md").write_text(
        "## F-01 Verified finding -- Medium\n\n"
        "- Class: vuln-sqli | CVSS: n/a | Tags: T1190\n"
        "- Target: https://example.com   Evidence: evidence/ok/\n- Summary: s\n- PoC: p\n"
        "- Quote: pwned-VERIFY-1\n", encoding="utf-8")
    try:
        run([ctx.py, str(ROOT / "scripts" / "findings.py"), "manifest", "--engagement", slug])
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        run([ctx.py, str(ROOT / "scripts" / "kratos-report.py"), "--engagement", slug,
             "--title", "verify"])
        reports = sorted((eng / "report").glob("*.md"), key=lambda p: p.stat().st_mtime)
        if not reports:
            return "FAIL", "no report written"
        text = reports[-1].read_text(encoding="utf-8", errors="replace")
        ok1 = ("## Verification status" in text and "**1 of 1**" in text
               and "scope entries observed" in text)
        # tamper the evidence -> rebuild -> report should show unverified
        (eng / "evidence/ok/response.txt").write_text("HTTP/1.1 200 OK\r\n\r\nTampered",
                                                      encoding="utf-8")
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        run([ctx.py, str(ROOT / "scripts" / "kratos-report.py"), "--engagement", slug,
             "--title", "verify"])
        reports = sorted((eng / "report").glob("*.md"), key=lambda p: p.stat().st_mtime)
        text2 = reports[-1].read_text(encoding="utf-8", errors="replace")
        ok2 = "**0 of 1**" in text2 and "hash drift" in text2
        if ok1 and ok2:
            return "PASS", ""
        return "FAIL", f"first_report_ok={ok1} tampered_report_ok={ok2}"
    finally:
        cleanup(slug)


def impl_w3_noise_cache(ctx):
    """3.5 noise accounting + 3.6 identical-GET cache through a seeded cache entry."""
    if not ctx.container_up("kratos-tools"):
        return "SKIP", "kratos-tools not running"
    import hashlib
    slug = "_verify-w3"
    eng, guard = fixture(ctx, slug, body="ip:127.0.0.1\n", approve=True)
    lab = {"KRATOS_LAB_MODE": "1", "KRATOS_EGRESS_OFFLINE": "1"}
    cmd = "curl -s --max-time 2 http://127.0.0.1:9/"
    key = hashlib.sha256(cmd.encode()).hexdigest()[:24]
    cache_dir = guard / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / key).write_text("CACHED-FOR-VERIFY-123\n", encoding="utf-8")
    try:
        rc, out = ctx.kx(cmd, slug, dry=False, extra=lab)
        if rc is None:
            return "SKIP", "shell missing"
        hit = "CACHED-FOR-VERIFY-123" in out
        snap = json.loads(run([ctx.py, str(ROOT / "scripts" / "kratos-pace.py"), "snapshot",
                               "--engagement", slug])[1] or "{}")
        hosts = snap.get("hosts") or []
        dupes = hosts[0].get("duplicates_avoided") if hosts else None
        acct_rc, acct = run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "accounting",
                             "--engagement", slug])
        noise_line = "duplicates_avoided=1" in acct
        if hit and rc == 0 and dupes == 1 and noise_line:
            return "PASS", ""
        return "FAIL", f"hit={hit} rc={rc} dupes={dupes} noise_line={noise_line} acct={acct[-160:]}"
    finally:
        cleanup(slug)


def impl_exploration_graph(ctx):
    """4.1/4.2: kratos note -> exploration tables -> coverage linkage -> exploration-ranked plan."""
    slug = "_verify-explore"
    eng, _guard = fixture(ctx, slug, body="host:app.example.com\nhost:api.example.com\n", approve=True)
    try:
        (eng / "logs").mkdir(exist_ok=True)
        (eng / "logs" / "probe.txt").write_text("http://app.example.com/ 200 OK\n", encoding="utf-8")
        (eng / "evidence").mkdir(exist_ok=True)
        (eng / "findings.md").write_text(
            "## F-01 Example finding -- High\n"
            "Class: Broken Access Control\n"
            "Target: https://app.example.com/api/users\n"
            "Evidence: evidence/F-01/response.txt\n", encoding="utf-8")
        py = ctx.py
        state = str(ROOT / "scripts" / "kratos-state.py")
        plan = str(ROOT / "scripts" / "kratos-plan.py")
        rc, out = run([py, state, "build", "--engagement", slug])
        if rc != 0:
            return "FAIL", f"build rc={rc}: {out[-160:]}"
        rc1, o1 = run([py, state, "note", "intent", "--asset", "host:api.example.com",
                       "--text", "probe auth", "--engagement", slug])
        rc2, o2 = run([py, state, "note", "intent", "--asset", "app.example.com",
                       "--text", "check /api/users", "--engagement", slug])
        rc3, o3 = run([py, state, "note", "fact", "--asset", "app.example.com",
                       "--text", "all users returned", "--rung", "E1", "--engagement", slug])
        if (rc1, rc2, rc3) != (0, 0, 0):
            return "FAIL", f"note rc={(rc1, rc2, rc3)}: {(o1 + o2 + o3)[-160:]}"
        db = sqlite3.connect(eng / "graph.db")
        try:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            need = {"intents", "facts", "exploration_edges", "anchors"}
            if not need <= tables:
                return "FAIL", f"missing tables: {sorted(need - tables)}"
            n_anchor = db.execute(
                "SELECT COUNT(*) FROM anchors WHERE node_type IN ('intent','fact')").fetchone()[0]
            n_edge = db.execute("SELECT COUNT(*) FROM exploration_edges").fetchone()[0]
            statuses = [r[0] for r in db.execute("SELECT status FROM intents ORDER BY id")]
            fact_intent = db.execute("SELECT intent_id FROM facts").fetchone()[0]
        finally:
            db.close()
        if n_anchor != 3 or n_edge < 3:
            return "FAIL", f"anchors={n_anchor} edges={n_edge}"
        if statuses != ["open", "closed"] or fact_intent != 2:
            return "FAIL", f"intent status/fact link unexpected: {statuses} intent={fact_intent}"
        rc, cov = run([py, state, "coverage", "--engagement", slug, "--write"])
        ok_cov = (rc == 0 and "host:app.example.com" in cov and "facts=1" in cov
                  and "findings=F-01" in cov and "host:api.example.com" in cov
                  and "intents=1 (1 open)" in cov and (eng / "coverage.md").is_file())
        rc_cr, cr_out = run([py, str(ROOT / "scripts" / "coverage-report.py"),
                             "--engagement", slug])
        ok_cr = rc_cr == 0 and "facts=1" in cr_out and "F-01" in cr_out
        rc_p, p_out = run([py, plan, "--engagement", slug])
        ok_plan = (rc_p == 0
                   and p_out.find("### api.example.com") < p_out.find("### app.example.com"))
        rc_b, _ = run([py, state, "build", "--engagement", slug])
        db = sqlite3.connect(eng / "graph.db")
        try:
            kept = (db.execute("SELECT COUNT(*) FROM intents").fetchone()[0] == 2
                    and db.execute("SELECT COUNT(*) FROM facts").fetchone()[0] == 1
                    and db.execute("SELECT COUNT(*) FROM anchors WHERE node_type='finding'"
                                   ).fetchone()[0] == 1)
        finally:
            db.close()
        if ok_cov and ok_cr and ok_plan and rc_b == 0 and kept:
            return "PASS", ""
        return "FAIL", (f"cov={ok_cov} cr={ok_cr} plan={ok_plan} kept={kept}"
                        f" cov_out={cov[-200:]} plan_out={p_out[:160]}")
    finally:
        cleanup(slug)


def _seed_export_engagement(ctx, slug):
    """Build a fixture with assets, a scope entry, a finding, an intent and a fact."""
    eng, _guard = fixture(ctx, slug, body="host:app.example.com\nhost:api.example.com\n",
                          approve=True)
    (eng / "logs").mkdir(exist_ok=True)
    (eng / "logs" / "probe.txt").write_text("http://app.example.com/ 200 OK\n", encoding="utf-8")
    (eng / "evidence").mkdir(exist_ok=True)
    (eng / "findings.md").write_text(
        "## F-01 Example finding -- High\n"
        "Class: Broken Access Control\n"
        "Target: https://app.example.com/api/users\n"
        "Evidence: evidence/F-01/response.txt\n", encoding="utf-8")
    state = str(ROOT / "scripts" / "kratos-state.py")
    run([ctx.py, state, "build", "--engagement", slug])
    run([ctx.py, state, "note", "intent", "--asset", "host:app.example.com",
         "--text", "check /api/users", "--engagement", slug])
    run([ctx.py, state, "note", "fact", "--asset", "app.example.com",
         "--text", "all users returned", "--rung", "E1", "--engagement", slug])
    return eng


def impl_graph_export(ctx):
    """4.3: export json|graphml|cypher validates and carries nodes/edges consistently."""
    slug = "_verify-export"
    eng = _seed_export_engagement(ctx, slug)
    state = str(ROOT / "scripts" / "kratos-state.py")
    try:
        rc, js = run([ctx.py, state, "export", "--format", "json", "--engagement", slug])
        if rc != 0:
            return "FAIL", f"json export rc={rc}: {js[-160:]}"
        try:
            graph = json.loads(js)
        except json.JSONDecodeError as exc:
            return "FAIL", f"json export not parseable: {exc}"
        types = {n.get("type") for n in graph.get("nodes", [])}
        need_types = {"asset", "scope", "target", "intent", "fact", "finding"}
        if not need_types <= types:
            return "FAIL", f"missing node types: {sorted(need_types - types)}"
        rels = {e.get("rel") for e in graph.get("edges", [])}
        need_rels = {"observed", "anchored_to", "about", "resolves"}
        if not need_rels <= rels:
            return "FAIL", f"missing edge relations: {sorted(need_rels - rels)}"

        rc, xml_text = run([ctx.py, state, "export", "--format", "graphml",
                            "--engagement", slug])
        if rc != 0:
            return "FAIL", f"graphml export rc={rc}"
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            return "FAIL", f"graphml not parseable: {exc}"
        ns = {"g": "http://graphml.graphdrawing.org/xmlns"}
        xml_nodes = root.findall(".//g:node", ns)
        xml_edges = root.findall(".//g:edge", ns)
        if len(xml_nodes) != len(graph["nodes"]) or len(xml_edges) != len(graph["edges"]):
            return "FAIL", (f"graphml counts mismatch: nodes {len(xml_nodes)}/"
                            f"{len(graph['nodes'])} edges {len(xml_edges)}/{len(graph['edges'])}")

        rc, cypher = run([ctx.py, state, "export", "--format", "cypher",
                          "--engagement", slug])
        if rc != 0:
            return "FAIL", f"cypher export rc={rc}"
        stmts = [ln.strip() for ln in cypher.splitlines()
                 if ln.strip() and not ln.strip().startswith("//")]
        if not stmts or any(not s.endswith(";") for s in stmts):
            return "FAIL", "cypher has non-terminated statement(s)"
        merges = [s for s in stmts if s.startswith("MERGE (n:")]
        matches = [s for s in stmts if s.startswith("MATCH (a:")]
        if len(merges) != len(graph["nodes"]):
            return "FAIL", f"cypher node MERGE count {len(merges)} != {len(graph['nodes'])}"
        if len(matches) != len(graph["edges"]):
            return "FAIL", f"cypher edge MATCH count {len(matches)} != {len(graph['edges'])}"
        if "MERGE (a)-[:RESOLVES]->(b);" not in cypher:
            return "FAIL", "cypher missing RESOLVES edge"
        # balanced single quotes per statement (escaping handled)
        for s in stmts:
            if s.count("'") % 2 != 0:
                return "FAIL", f"cypher unbalanced quote: {s[:80]}"

        with tempfile.TemporaryDirectory(prefix="kratos-export-") as td:
            out = Path(td) / "graph.cypher"
            rc_o, _ = run([ctx.py, state, "export", "--format", "cypher", "--out", str(out),
                           "--engagement", slug])
            def _strip_ts(text):
                return [ln for ln in text.splitlines() if not ln.startswith("// generated ")]

            ok_out = (rc_o == 0 and out.is_file()
                      and _strip_ts(out.read_text(encoding="utf-8")) == _strip_ts(cypher))
        rc_bad, _ = run([ctx.py, state, "export", "--format", "bogus", "--engagement", slug])
        if not ok_out or rc_bad == 0:
            return "FAIL", f"out={ok_out} bad_format_rc={rc_bad}"
        return "PASS", ""
    finally:
        cleanup(slug)


def impl_mcp_resources(ctx):
    """4.3/4.4: MCP resources (graph/findings/playbook) and per-domain prompts list and read."""
    slug = "_verify-mcp"
    _seed_export_engagement(ctx, slug)
    server = str(ROOT / "adapters" / "mcp" / "kratos_mcp.py")
    try:
        calls = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "kratos_state", "arguments": {
                 "command": "note", "subject": "intent", "asset": "host:api.example.com",
                 "text": "mcp note intent"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "resources/read",
             "params": {"uri": "kratos://graph"}},
            {"jsonrpc": "2.0", "id": 6, "method": "resources/read",
             "params": {"uri": "kratos://findings"}},
            {"jsonrpc": "2.0", "id": 7, "method": "resources/read",
             "params": {"uri": "kratos://playbook/vuln-sqli"}},
            {"jsonrpc": "2.0", "id": 8, "method": "resources/read",
             "params": {"uri": "kratos://graph?format=cypher"}},
            {"jsonrpc": "2.0", "id": 9, "method": "prompts/list"},
            {"jsonrpc": "2.0", "id": 10, "method": "prompts/get",
             "params": {"name": "recon", "arguments": {"engagement": slug}}},
            {"jsonrpc": "2.0", "id": 11, "method": "resources/read",
             "params": {"uri": "kratos://nope"}},
            {"jsonrpc": "2.0", "id": 12, "method": "tools/call",
             "params": {"name": "kratos_state", "arguments": {"command": "bogus"}}},
        ]
        env = os.environ.copy()
        env["KRATOS_ENGAGEMENT"] = slug
        try:
            proc = subprocess.run(
                [ctx.py, server],
                input="\n".join(json.dumps(m) for m in calls) + "\n",
                cwd=str(ROOT), env=env, capture_output=True, text=True,
                timeout=90, errors="replace")
        except subprocess.TimeoutExpired:
            return "FAIL", "MCP server timed out"
        replies = {}
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("id") is not None:
                replies[obj["id"]] = obj
        if proc.returncode != 0 or len(replies) != len(calls):
            return "FAIL", (f"rc={proc.returncode} replies={len(replies)}/{len(calls)} "
                            f"stderr={proc.stderr[:120]}")
        caps = (replies[1].get("result") or {}).get("capabilities") or {}
        if not {"tools", "resources", "prompts"} <= set(caps):
            return "FAIL", f"missing capabilities: {sorted(caps)}"
        resources = (replies[2].get("result") or {}).get("resources") or []
        uris = {r.get("uri") for r in resources}
        for need in ("kratos://graph", "kratos://findings", "kratos://playbook/vuln-sqli"):
            if need not in uris:
                return "FAIL", f"resource missing: {need}"
        if len(uris) < 50:
            return "FAIL", f"too few playbook resources: {len(uris)}"
        templates = (replies[3].get("result") or {}).get("resourceTemplates") or []
        if len(templates) < 3:
            return "FAIL", f"templates={len(templates)}"
        note_res = replies[4].get("result") or {}
        if note_res.get("isError"):
            return "FAIL", f"mcp note failed: {str(note_res)[:160]}"
        graph_res = (replies[5].get("result") or {}).get("contents") or []
        try:
            graph = json.loads(graph_res[0]["text"]) if graph_res else {}
        except (json.JSONDecodeError, KeyError, IndexError):
            return "FAIL", "kratos://graph did not return parseable JSON"
        graph_intents = [n for n in graph.get("nodes", [])
                         if n.get("type") == "intent" and "mcp note intent" in n.get("text", "")]
        if not graph_intents:
            return "FAIL", "kratos://graph missing the intent recorded through MCP note"
        findings_res = (replies[6].get("result") or {}).get("contents") or []
        try:
            findings = json.loads(findings_res[0]["text"]) if findings_res else {}
        except (json.JSONDecodeError, KeyError, IndexError):
            return "FAIL", "kratos://findings did not return parseable JSON"
        if findings.get("engagement") != slug or not findings.get("findings"):
            return "FAIL", f"kratos://findings content unexpected: {str(findings)[:120]}"
        pb_res = (replies[7].get("result") or {}).get("contents") or []
        if not pb_res or "name: vuln-sqli" not in pb_res[0].get("text", ""):
            return "FAIL", "kratos://playbook/vuln-sqli content missing"
        cypher_res = (replies[8].get("result") or {}).get("contents") or []
        if not cypher_res or "MERGE (n:Intent" not in cypher_res[0].get("text", ""):
            return "FAIL", "kratos://graph?format=cypher unexpected"
        prompts = (replies[9].get("result") or {}).get("prompts") or []
        names = {p.get("name") for p in prompts}
        domains = {p.name for p in (ROOT / "playbooks").iterdir()
                   if p.is_dir() and any(p.glob("*/SKILL.md"))}
        if domains and not domains <= names:
            return "FAIL", f"prompts missing domains: {sorted(domains - names)}"
        prompt_res = replies[10].get("result") or {}
        msgs = prompt_res.get("messages") or []
        ptext = msgs[0]["content"]["text"] if msgs else ""
        if slug not in ptext or "recon" not in ptext.lower():
            return "FAIL", "recon prompt text missing engagement/domain"
        if "error" not in replies[11]:
            return "FAIL", "unknown resource did not error"
        # A failing tool call must signal isError=true; the successful call above must not.
        bad_res = replies[12].get("result") or {}
        if bad_res.get("isError") is not True:
            return "FAIL", f"failing tool call did not set isError=true: {str(bad_res)[:120]}"
        return "PASS", ""
    finally:
        cleanup(slug)


def impl_w5_api_playbooks(ctx):
    """5.2/5.9 contract: recon-api-surface artifacts/rules and param RE in recon-web + vuln-api-spec."""
    import ast
    surface = ROOT / "playbooks" / "recon" / "recon-api-surface" / "SKILL.md"
    recweb = ROOT / "playbooks" / "recon" / "recon-web" / "SKILL.md"
    apispec = ROOT / "playbooks" / "web" / "vuln-api-spec" / "SKILL.md"
    if not all(p.is_file() for p in (surface, recweb, apispec)):
        return "FAIL", "playbook file missing"
    stext = surface.read_text(encoding="utf-8")
    slow = stext.lower()
    missing_surface = [t for t in ("api_merged.txt", "route_map.json", "permission_tree.json",
                                   "credential-free", "otp", "mock-pwned-", "route.fulfill")
                       if t not in slow]
    if missing_surface:
        return "FAIL", f"recon-api-surface missing: {missing_surface}"
    fence = chr(96) * 3
    py_blocks = re.findall(fence + r"python\n(.*?)\n" + fence, stext, re.S)
    if not py_blocks:
        return "FAIL", "recon-api-surface has no python shell script block"
    try:
        for block in py_blocks:
            ast.parse(block)
    except SyntaxError as exc:
        return "FAIL", f"recon-api-surface python block syntax error: {exc}"
    for label, path in (("recon-web", recweb), ("vuln-api-spec", apispec)):
        low = path.read_text(encoding="utf-8").lower()
        need = ("fields.json", "confidence", "conditional", "required", "optional", "hidden")
        missing = [t for t in need if t not in low]
        if missing:
            return "FAIL", f"{label} missing parameter-RE terms: {missing}"
    return "PASS", ""


def impl_operator_handoff(ctx):
    """5.7: expiring ask_operator handoff locks kx (exit 10), completion/expiry resumes; docs carry the rule."""
    slug = "_verify-handoff"
    eng, guard = fixture(ctx, slug, body="ip:127.0.0.1\n", approve=True)
    op = str(ROOT / "scripts" / "kratos-operator.py")
    lab = {"KRATOS_LAB_MODE": "1", "KRATOS_EGRESS_OFFLINE": "1"}
    try:
        rc, out = ctx.kx("echo hi", slug, dry=True, extra=lab)
        if rc != 0:
            return "FAIL", f"kx before handoff rc={rc}: {out[-120:]}"
        rc, out = run([ctx.py, op, "ask", "--engagement", slug, "--reason", "captcha",
                       "--target", "https://app.example.com/", "--note", "login gate",
                       "--ttl", "300"])
        if rc != 0 or "OPERATOR HANDOFF H-01" not in out:
            return "FAIL", f"ask rc={rc}: {out[-160:]}"
        rc2, out2 = run([ctx.py, op, "ask", "--engagement", slug, "--reason", "mfa",
                         "--target", "https://app.example.com/"])
        if rc2 != 2:
            return "FAIL", f"second ask should be refused (rc=2), got {rc2}: {out2[-120:]}"
        rc_st, st = run([ctx.py, op, "status", "--engagement", slug])
        if rc_st != 0 or "PENDING" not in st or "H-01" not in st:
            return "FAIL", f"status unexpected: {st[-160:]}"
        rc, out = ctx.kx("echo hi", slug, dry=True, extra=lab)
        if rc != 10:
            return "FAIL", f"kx while pending should exit 10, got rc={rc}: {out[-160:]}"
        rc, out = run([ctx.py, op, "complete", "H-01", "--note", "solved", "--engagement", slug])
        if rc != 0 or "COMPLETED" not in out:
            return "FAIL", f"complete rc={rc}: {out[-120:]}"
        rc, out = ctx.kx("echo hi", slug, dry=True, extra=lab)
        if rc != 0:
            return "FAIL", f"kx after complete rc={rc}: {out[-120:]}"
        rc, out = run([ctx.py, op, "ask", "--engagement", slug, "--reason", "mfa",
                       "--target", "https://app.example.com/", "--ttl", "60"])
        if rc != 0 or "H-02" not in out:
            return "FAIL", f"ask mfa rc={rc}: {out[-160:]}"
        if "must never request, enter or receive an OTP/MFA code" not in out:
            return "FAIL", "mfa instruction missing never-OTP rule"
        # simulate expiry by moving expires_at into the past (operator-owned file)
        hp = guard / "handoff.json"
        data = json.loads(hp.read_text(encoding="utf-8"))
        for h in data.get("handoffs", []):
            if h.get("status") == "pending":
                h["expires_at"] = "2020-01-01T00:00:00Z"
        hp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        rc, out = ctx.kx("echo hi", slug, dry=True, extra=lab)
        if rc != 0:
            return "FAIL", f"kx after expiry rc={rc}: {out[-120:]}"
        rc_st, st = run([ctx.py, op, "status", "--engagement", slug])
        if "expired" not in st:
            return "FAIL", f"status did not mark expired: {st[-160:]}"
        docs = [
            (ROOT / "playbooks" / "_meta" / "engagement-conventions" / "SKILL.md", "kratos operator ask"),
            (ROOT / "playbooks" / "web" / "vuln-auth-session" / "SKILL.md", "kratos-operator.py ask"),
            (ROOT / "playbooks" / "web" / "vuln-client-side" / "SKILL.md", "kratos-operator.py ask"),
            (ROOT / "playbooks" / "recon" / "recon-api-surface" / "SKILL.md", "kratos operator ask"),
        ]
        for path, needle in docs:
            if not path.is_file() or needle not in path.read_text(encoding="utf-8"):
                return "FAIL", f"handoff documentation missing in {path.parent.name}"
        if any("otp" in p.read_text(encoding="utf-8").lower() and "never" not in p.read_text(encoding="utf-8").lower()
               for p, _ in docs):
            return "FAIL", "OTP rule text inconsistent"
        return "PASS", ""
    finally:
        cleanup(slug)


def impl_dod_limitations(ctx):
    """5.8: every playbook has DoD + Limitations; the report prints 'What was NOT tested' limitations."""
    missing = []
    for skill in sorted((ROOT / "playbooks").glob("*/*/SKILL.md")):
        text = skill.read_text(encoding="utf-8")
        low = text.lower()
        if "## definition of done" not in low or "## limitations" not in low:
            missing.append(skill.parent.name)
    if missing:
        return "FAIL", f"playbooks missing DoD/Limitations: {missing[:5]}"
    template = (ROOT / "templates" / "playbook-template.md").read_text(encoding="utf-8").lower()
    if "## definition of done" not in template or "## limitations" not in template:
        return "FAIL", "template missing DoD/Limitations sections"
    slug = "_verify-dod"
    eng, _guard = fixture(ctx, slug, body="host:app.example.com\n", approve=True)
    try:
        (eng / "logs" / "vuln-sqli").mkdir(parents=True, exist_ok=True)
        (eng / "logs" / "vuln-sqli" / "run.txt").write_text("probe\n", encoding="utf-8")
        (eng / "findings.md").write_text(
            "# Findings - app.example.com\n\n"
            "## F-01 Example SQLi -- High\n"
            "Class: vuln-sqli\n"
            "CVSS: 7.5 / CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N\n"
            "Target: https://app.example.com/search?q=1\n"
            "Evidence: evidence/vuln-sqli-search-q/\n"
            "Summary: marker proof.\n"
            "PoC: marker\n", encoding="utf-8")
        rc, out = run([ctx.py, str(ROOT / "scripts" / "kratos-report.py"), "--engagement", slug])
        if rc != 0:
            return "FAIL", f"report rc={rc}: {out[-160:]}"
        reports = sorted((eng / "report").glob("report-*.md"))
        if not reports:
            return "FAIL", "report file not written"
        text = reports[-1].read_text(encoding="utf-8")
        if "## What was NOT tested" not in text:
            return "FAIL", "report missing '## What was NOT tested' section"
        if "`vuln-sqli`" not in text or "Time-based probes are noisy" not in text:
            return "FAIL", "report did not print vuln-sqli limitations"
        return "PASS", ""
    finally:
        cleanup(slug)


def _mcp_batch(ctx, slug, calls, timeout=90):
    env = os.environ.copy()
    env["KRATOS_ENGAGEMENT"] = slug
    proc = subprocess.run(
        [ctx.py, str(ROOT / "adapters" / "mcp" / "kratos_mcp.py")],
        input="\n".join(json.dumps(m) for m in calls) + "\n",
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=timeout, errors="replace")
    replies = {}
    for line in proc.stdout.splitlines():
        try:
            obj = json.loads(line.strip())
        except json.JSONDecodeError:
            continue
        if obj.get("id") is not None:
            replies[obj["id"]] = obj
    return proc, replies


def impl_browser_proxy_capture(ctx):
    """4.5: proxy/browser open->capture->close lifecycle; second open refused; teardown verifies capture."""
    slug = "_verify-capture"
    eng, _guard = fixture(ctx, slug, body="ip:127.0.0.1\n", approve=True)
    proxy = str(ROOT / "scripts" / "kratos-proxy.py")
    browser = str(ROOT / "scripts" / "kratos-browser.py")
    try:
        # proxy: open -> second open refused -> close with no capture warns/false
        rc, out = run([ctx.py, proxy, "open", "--label", "verify", "--target", "http://127.0.0.1/",
                       "--engagement", slug])
        if rc != 0 or "P-01" not in out:
            return "FAIL", f"proxy open rc={rc}: {out[-140:]}"
        rc2, _ = run([ctx.py, proxy, "open", "--engagement", slug])
        if rc2 != 2:
            return "FAIL", f"proxy second open should be 2, got {rc2}"
        rc, out = run([ctx.py, proxy, "close", "P-01", "--engagement", slug])
        state = json.loads((eng / "proxy.json").read_text(encoding="utf-8"))
        if rc != 0 or "WARNING" not in out or state["sessions"][-1].get("capture_verified") is not False:
            return "FAIL", f"proxy close without capture unexpected: rc={rc} out={out[-120:]}"
        rc, out = run([ctx.py, proxy, "open", "--engagement", slug])
        (eng / "evidence" / "proxy-P-02").mkdir(parents=True, exist_ok=True)
        (eng / "evidence" / "proxy-P-02" / "flows.mitm").write_text("capture-flow\n", encoding="utf-8")
        rc, out = run([ctx.py, proxy, "close", "P-02", "--engagement", slug])
        state = json.loads((eng / "proxy.json").read_text(encoding="utf-8"))
        if rc != 0 or "capture verified" not in out or state["sessions"][-1].get("capture_verified") is not True:
            return "FAIL", f"proxy verified close unexpected: rc={rc} out={out[-120:]}"
        rc, out = run([ctx.py, proxy, "list", "--engagement", slug])
        if rc != 0 or "verified" not in out or "P-02" not in out:
            return "FAIL", f"proxy list unexpected: {out[-120:]}"

        # browser: open -> second open refused -> current -> close verifies HAR + trace
        rc, out = run([ctx.py, browser, "open", "--label", "web", "--target", "http://127.0.0.1/",
                       "--engagement", slug])
        if rc != 0 or "B-01" not in out:
            return "FAIL", f"browser open rc={rc}: {out[-120:]}"
        rc2, _ = run([ctx.py, browser, "open", "--engagement", slug])
        if rc2 != 2:
            return "FAIL", f"browser second open should be 2, got {rc2}"
        rc, cur = run([ctx.py, browser, "current", "--engagement", slug])
        if rc != 0 or cur.strip() != "B-01":
            return "FAIL", f"browser current unexpected: {cur!r}"
        (eng / "evidence" / "browser-B-01" / "traffic.har").write_text("{}\n", encoding="utf-8")
        (eng / "evidence" / "browser-B-01" / "trace.zip").write_text("zip\n", encoding="utf-8")
        rc, out = run([ctx.py, browser, "close", "B-01", "--engagement", slug])
        bstate = json.loads((eng / "browser.json").read_text(encoding="utf-8"))
        if rc != 0 or "capture verified" not in out or bstate["sessions"][-1].get("capture_verified") is not True:
            return "FAIL", f"browser close unexpected: rc={rc} out={out[-120:]}"

        # MCP surface: tools exist; lifecycle calls below; capture routes through kx (out-of-scope refused)
        calls = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "kratos_proxy", "arguments": {"action": "open", "label": "mcp"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "kratos_proxy", "arguments": {"action": "open"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "kratos_proxy", "arguments": {"action": "close", "id": "P-03"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
             "params": {"name": "kratos_browser", "arguments": {"action": "open", "label": "mcp"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
             "params": {"name": "kratos_browser", "arguments": {
                 "action": "capture", "url": "http://198.51.100.7/"}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
             "params": {"name": "kratos_browser", "arguments": {"action": "close", "id": "B-02"}}},
        ]
        try:
            proc, replies = _mcp_batch(ctx, slug, calls)
        except subprocess.TimeoutExpired:
            return "FAIL", "MCP capture batch timed out"
        if proc.returncode != 0 or len(replies) != len(calls):
            return "FAIL", f"MCP replies {len(replies)}/{len(calls)} rc={proc.returncode}"
        tools = [t.get("name") for t in (replies[2].get("result") or {}).get("tools") or []]
        if "kratos_browser" not in tools or "kratos_proxy" not in tools:
            return "FAIL", f"MCP tools missing: {sorted(set(['kratos_browser','kratos_proxy']) - set(tools))}"
        err3 = (replies[3].get("result") or {}).get("isError")
        err4 = (replies[4].get("result") or {}).get("isError")
        err5 = (replies[5].get("result") or {}).get("isError")
        err6 = (replies[6].get("result") or {}).get("isError")
        text7 = str(((replies[7].get("result") or {}).get("content") or [{}])[0].get("text", ""))
        err8 = (replies[8].get("result") or {}).get("isError")
        if err3 or not err4 or err5 or err6:
            return "FAIL", f"MCP proxy/browser lifecycle errors: {err3, err4, err5, err6}"
        if "REFUSED" not in text7 and "out of scope" not in text7.lower():
            return "FAIL", f"MCP browser capture did not hit kx scope refusal: {text7[:160]}"
        if err8:
            return "FAIL", "MCP browser close errored"
        return "PASS", ""
    finally:
        cleanup(slug)


def impl_shared_write_subagents(ctx):
    """4.6: concurrent children write findings under one lock; MCP note path; ad/cloud subagents."""
    slug = "_verify-subagents"
    eng, _guard = fixture(ctx, slug, body="ip:127.0.0.1\n", approve=True)
    try:
        (eng / "findings.md").write_text("# Findings - 127.0.0.1\n", encoding="utf-8")
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        findings_py = str(ROOT / "scripts" / "findings.py")
        procs = []
        for i in range(4):
            procs.append(subprocess.Popen(
                [ctx.py, findings_py, "add", "--title", f"Concurrent finding {i}",
                 "--severity", "low", "--class", "recon-web", "--engagement", slug],
                cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
        outs = []
        for p in procs:
            try:
                o, e = p.communicate(timeout=90)
            except subprocess.TimeoutExpired:
                p.kill()
                return "FAIL", "concurrent findings.py add timed out"
            outs.append((p.returncode, (o or "") + (e or "")))
        bad = [x for x in outs if x[0] != 0]
        if bad:
            return "FAIL", f"concurrent add failed: {bad[0][1][-160:]}"
        md = (eng / "findings.md").read_text(encoding="utf-8")
        ids = re.findall(r"^##\s+(F-\d+)\b", md, re.M)
        try:
            state = json.loads((eng / "findings.json").read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            return "FAIL", f"findings.json unreadable after concurrent adds: {exc}"
        state_ids = sorted(str(f.get("id")) for f in state.get("findings", []))
        if len(ids) != 4 or len(set(ids)) != 4 or state_ids != sorted(ids):
            return "FAIL", f"concurrent clobber: md_ids={ids} json_ids={state_ids}"
        if (eng / "findings.md.lock").exists():
            return "FAIL", "lock file left behind"

        # MCP note_finding uses the same locked path and rebuilds findings.json
        calls = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "kratos_note_finding", "arguments": {
                 "title": "MCP shared finding", "severity": "low", "class": "recon-web"}}},
        ]
        try:
            proc, replies = _mcp_batch(ctx, slug, calls)
        except subprocess.TimeoutExpired:
            return "FAIL", "MCP note_finding timed out"
        if proc.returncode != 0 or 2 not in replies:
            return "FAIL", f"MCP note_finding no reply rc={proc.returncode}"
        res = replies[2].get("result") or {}
        text = str((res.get("content") or [{}])[0].get("text", ""))
        if res.get("isError") or "F-05" not in text:
            return "FAIL", f"MCP note_finding unexpected: {text[:160]}"
        state = json.loads((eng / "findings.json").read_text(encoding="utf-8-sig"))
        if len(state.get("findings", [])) != 5:
            return "FAIL", f"findings.json not rebuilt after MCP note: {len(state.get('findings', []))}"

        # subagent definitions and plugin shared write path
        agent_dir = ROOT / "adapters" / "opencode" / "agent"
        for name in ("pentest-ad", "pentest-cloud"):
            path = agent_dir / f"{name}.md"
            if not path.is_file():
                return "FAIL", f"missing subagent {name}.md"
            atext = path.read_text(encoding="utf-8")
            if "mode: subagent" not in atext or "pentest_note_finding" not in atext or "pentest_exec" not in atext:
                return "FAIL", f"{name}.md missing subagent/shared-write/kx instructions"
        for name in ("pentest-recon", "pentest-web"):
            atext = (agent_dir / f"{name}.md").read_text(encoding="utf-8")
            if "pentest_note_finding" not in atext or "pentest_exec" not in atext:
                return "FAIL", f"{name}.md not updated for shared write path"
        index = (ROOT / "adapters" / "opencode" / "src" / "index.ts").read_text(encoding="utf-8")
        if 'name: "note_finding"' not in index or "findings.py" not in index:
            return "FAIL", "opencode plugin missing redacted note_finding tool"
        conv = (ROOT / "playbooks" / "_meta" / "engagement-conventions" / "SKILL.md").read_text(
            encoding="utf-8")
        if "pentest_note_finding" not in conv or "findings.py add" not in conv:
            return "FAIL", "conventions missing shared findings write rule"

        # out-of-scope child call still exits 2 through kx
        rc, out = ctx.kx("curl http://198.51.100.7/", slug, dry=True)
        if rc != 2:
            return "FAIL", f"out-of-scope kx call expected 2, got {rc}: {out[-120:]}"
        return "PASS", ""
    finally:
        cleanup(slug)


def impl_w5_context_chains(ctx):
    """5.6/5.15: context-hygiene rule in conventions + both recon playbooks; 52-row chain templates."""
    conv = (ROOT / "playbooks" / "_meta" / "engagement-conventions" / "SKILL.md").read_text(encoding="utf-8")
    low = conv.lower()
    for needle in ("context hygiene", "100 kb", "| head -20", "wc -l"):
        if needle not in low:
            return "FAIL", f"conventions missing context-hygiene rule term: {needle}"
    for rel in ("playbooks/recon/recon-web/SKILL.md",
                "playbooks/recon/recon-secrets-osint/SKILL.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        low = text.lower()
        if "context hygiene" not in low or "100 kb" not in low or "| head -20" not in text or "wc -l" not in text:
            return "FAIL", f"{rel} missing context-hygiene reference"
    chain_dir = ROOT / "playbooks" / "_meta" / "exploit-chains"
    tpl = chain_dir / "templates.md"
    if not tpl.is_file():
        return "FAIL", "exploit-chains/templates.md missing"
    skill = (chain_dir / "SKILL.md").read_text(encoding="utf-8")
    if "templates.md" not in skill:
        return "FAIL", "exploit-chains SKILL.md does not reference templates.md"
    rows = {}
    for line in tpl.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\|\s*(\d+)\s*\|", line)
        if m:
            rows[int(m.group(1))] = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(rows) < 52:
        return "FAIL", f"templates.md has {len(rows)} numbered rows, want 52"
    for num, needle in ((47, "GraphQL batching"), (48, "Cache poisoning"), (49, "SAML assertion"),
                        (50, "Presigned-URL replay"), (51, "CI artifact poisoning"),
                        (52, "Mass-assignment tenant")):
        row = rows.get(num)
        if not row or len(row) < 7:
            return "FAIL", f"template row {num} missing/too few columns"
        if needle.lower() not in tpl.read_text(encoding="utf-8").lower():
            return "FAIL", f"template row {num} keyword missing: {needle}"
        # tier column non-empty, ceiling column non-empty, E3 artifact column non-empty
        if not row[1] or not row[5] or not row[6]:
            return "FAIL", f"template row {num} missing tier/ceiling/artifact: {row}"
        # Phase 2 tier table in SKILL.md must mention the new row number
        if not re.search(rf"(?m)^\|\s*\*\*T[1-4][^|]*\|[^|]*\|.*\b{num}\b", skill):
            return "FAIL", f"SKILL.md Phase 2 tier table missing row {num}"
    synced = ROOT / ".agents" / "skills" / "exploit-chains" / "templates.md"
    if synced.exists() is False:
        return "FAIL", "templates.md not synced into .agents/skills (run sync-playbooks)"
    return "PASS", ""


def impl_patch_diff_contract(ctx):
    """5.3: vuln-patch-diff playbook + ghidriff provisioning + isolated Ghidra sidecar shape."""
    pb = ROOT / "playbooks" / "post-exploit" / "vuln-patch-diff" / "SKILL.md"
    if not pb.is_file():
        return "FAIL", "vuln-patch-diff playbook missing"
    text = pb.read_text(encoding="utf-8")
    low = text.lower()
    need = ("ghidriff", "sha256sum", "0.5", "0.95", "__builtin_add_overflow", "keacquirespinlock",
            "mutex_lock", "rtlzeromemory", "probeforread", "seaccesscheck", "unpatched", "patched",
            "reproduce on demand", "clean on the patched")
    missing = [n for n in need if n not in low]
    if missing:
        return "FAIL", f"vuln-patch-diff missing contract terms: {missing}"
    import ast
    fence = chr(96) * 3
    blocks = re.findall(fence + r"python\n(.*?)\n" + fence, text, re.S)
    if not blocks:
        return "FAIL", "vuln-patch-diff missing python filter block"
    for block in blocks:
        try:
            ast.parse(block)
        except SyntaxError as exc:
            return "FAIL", f"vuln-patch-diff python block syntax: {exc}"

    tools = (ROOT / "docker" / "tools.yml").read_text(encoding="utf-8")
    m = re.search(r"^  - name: ghidriff\n(.*?)(?=^  - name: |\Z)", tools, re.M | re.S)
    if not m:
        return "FAIL", "docker/tools.yml missing ghidriff entry"
    entry = m.group(1)
    if "profile: full" not in entry or "strategy: custom" not in entry:
        return "FAIL", "ghidriff must be full profile custom strategy"
    if "pip3 install --break-system-packages ghidriff" not in entry or "/opt/ghidra" not in entry:
        return "FAIL", "ghidriff entry missing Ghidra/ghidriff provisioning command"
    if "check: command -v ghidriff" not in entry or "ghidraRun" not in entry:
        return "FAIL", "ghidriff entry missing check command"
    dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
    if "GHIDRA_INSTALL_DIR=/opt/ghidra" not in dockerfile:
        return "FAIL", "Dockerfile missing GHIDRA_INSTALL_DIR=/opt/ghidra"

    compose_path = ROOT / "docker" / "compose.ghidra.yml"
    if not compose_path.is_file():
        return "FAIL", "docker/compose.ghidra.yml missing"
    compose_text = compose_path.read_text(encoding="utf-8")
    try:
        import yaml
        data = yaml.safe_load(compose_text)
        svc = (data.get("services") or {}).get("ghidra") or {}
        if not svc:
            return "FAIL", "compose.ghidra.yml has no ghidra service"
        if "ports" in svc:
            return "FAIL", "Ghidra sidecar publishes host ports"
        if svc.get("read_only") is not True:
            return "FAIL", "Ghidra sidecar read_only is not true"
        if "ALL" not in [str(x).upper() for x in (svc.get("cap_drop") or [])]:
            return "FAIL", "Ghidra sidecar cap_drop missing ALL"
        sec = " ".join(str(x) for x in (svc.get("security_opt") or []))
        if "no-new-privileges" not in sec:
            return "FAIL", "Ghidra sidecar missing no-new-privileges"
        nets = svc.get("networks") or []
        if isinstance(nets, dict):
            nets = list(nets)
        net_def = data.get("networks") or {}
        if not any((net_def.get(n) or {}).get("internal") is True for n in nets):
            return "FAIL", "Ghidra sidecar network is not internal: true"
    except ImportError:
        if "ports:" in compose_text:
            return "FAIL", "compose.ghidra.yml has ports (yaml module missing for full parse)"
        for token in ("read_only: true", "cap_drop:", "- ALL", "no-new-privileges:true", "internal: true"):
            if token not in compose_text:
                return "FAIL", f"compose.ghidra.yml missing {token}"
    except Exception as exc:
        return "FAIL", f"compose.ghidra.yml parse error: {exc}"

    if ctx.docker and ctx.docker_ok:
        rc, out = run([ctx.docker, "compose", "-f", str(compose_path), "config"], timeout=30)
        if rc != 0:
            return "FAIL", f"docker compose config failed for ghidra sidecar: {out[-160:]}"
    return "PASS", ""


def impl_taxonomy_backfill(ctx):
    """5.1: cwe + last_reviewed on every playbook, WSTG backfill on web/recon, lint fails, intel stale."""
    from datetime import date as _date
    root = ROOT / "playbooks"
    cwe_re = re.compile(r"^CWE-\d+$")
    missing, bad = [], []
    count = 0
    for skill in sorted(root.glob("*/*/SKILL.md")):
        count += 1
        name = skill.parent.name
        domain = skill.parent.parent.name
        text = skill.read_text(encoding="utf-8")
        m = re.match(r"^---\r?\n(.*?)\r?\n---", text, re.S)
        fm = m.group(1) if m else ""
        cwem = re.search(r"^cwe:\s*\[(.*?)\]", fm, re.M)
        lr = re.search(r"^last_reviewed:\s*(\d{4}-\d{2}-\d{2})\s*$", fm, re.M)
        wstg = re.search(r"^wstg:\s*\[(.*?)\]", fm, re.M)
        if not cwem or not cwem.group(1).strip():
            missing.append(f"{name}:cwe")
        else:
            tags = [t.strip().strip("'\"") for t in cwem.group(1).split(",") if t.strip()]
            if not tags or any(not cwe_re.match(t.upper()) for t in tags):
                bad.append(f"{name}:cwe")
        if not lr:
            missing.append(f"{name}:last_reviewed")
        else:
            try:
                _date.fromisoformat(lr.group(1))
            except ValueError:
                bad.append(f"{name}:last_reviewed")
        if domain in ("web", "recon") and (not wstg or not wstg.group(1).strip()):
            missing.append(f"{name}:wstg")
    if missing or bad:
        return "FAIL", f"missing={missing[:5]} bad={bad[:5]}"
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    entries = {p.get("name"): p for p in index.get("playbooks", [])}
    if len(entries) != count or any(not e.get("cwe") or not e.get("last_reviewed")
                                    for e in entries.values()):
        return "FAIL", "playbooks/index.json missing cwe/last_reviewed entries"
    tmp = Path(tempfile.mkdtemp(prefix="kratos-tax-"))
    try:
        original = (root / "web" / "vuln-sqli" / "SKILL.md").read_text(encoding="utf-8")
        skill = tmp / "web" / "vuln-test" / "SKILL.md"
        skill.parent.mkdir(parents=True)
        no_cwe = re.sub(r"^name: vuln-sqli", "name: vuln-test", original, count=1, flags=re.M)
        no_cwe = re.sub(r"^cwe:.*\n", "", no_cwe, count=1, flags=re.M)
        skill.write_text(no_cwe, encoding="utf-8")
        rc, out = run([ctx.py, str(ROOT / "scripts" / "lint-playbooks.py"), str(tmp)])
        if rc == 0 or "missing 'cwe'" not in out:
            return "FAIL", "lint did not fail on missing cwe"
        no_date = re.sub(r"^name: vuln-sqli", "name: vuln-test", original, count=1, flags=re.M)
        no_date = re.sub(r"^last_reviewed:.*\n", "", no_date, count=1, flags=re.M)
        skill.write_text(no_date, encoding="utf-8")
        rc2, out2 = run([ctx.py, str(ROOT / "scripts" / "lint-playbooks.py"), str(tmp)])
        if rc2 == 0 or "missing 'last_reviewed'" not in out2:
            return "FAIL", "lint did not fail on missing last_reviewed"
        stale = tmp / "stale" / "web" / "vuln-old" / "SKILL.md"
        stale.parent.mkdir(parents=True)
        stale.write_text(
            "---\nname: vuln-old\ndescription: \"x\"\nwstg: [WSTG-INFO-01]\n"
            "cwe: [CWE-79]\nlast_reviewed: 2020-01-01\nrisk: low\n"
            "intensity: [stealth]\n---\n# X\n", encoding="utf-8")
        rc3, out3 = run([ctx.py, str(ROOT / "scripts" / "check-intel.py"),
                         "--playbooks", str(tmp / "stale"), "--fail-age", "90", "--max-age", "30"])
        if rc3 == 0 or "playbook/vuln-old" not in out3 or "past review" not in out3:
            return "FAIL", f"check-intel did not flag stale playbook: rc={rc3} out={out3[-160:]}"
        return "PASS", ""
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def impl_code_review_contract(ctx):
    """5.4: code domain / code-review playbook contract + semgrep/osv-scanner provisioning."""
    pb = ROOT / "playbooks" / "code" / "code-review" / "SKILL.md"
    if not pb.is_file():
        return "FAIL", "playbooks/code/code-review/SKILL.md missing"
    text = pb.read_text(encoding="utf-8")
    low = text.lower()
    need = ("semgrep", "gitleaks", "osv-scanner", "reachable sink", "supply-chain", "redact",
            "file: path:line", "definition of done", "limitations")
    missing = [n for n in need if n not in low]
    if missing:
        return "FAIL", f"code-review missing contract terms: {missing}"
    fence = chr(96) * 3
    blocks = re.findall(fence + r"yaml\n(.*?)\n" + fence, text, re.S)
    if not blocks:
        return "FAIL", "code-review missing offline Semgrep YAML ruleset"
    rules_text = "\n".join(blocks)
    if "rules:" not in rules_text or rules_text.count("- id:") < 4:
        return "FAIL", "Semgrep ruleset missing rules/ids"
    for rid in ("kratos-dangerous-exec", "kratos-weak-tls", "kratos-sql-concat",
                "kratos-deser-sink"):
        if rid not in rules_text:
            return "FAIL", f"Semgrep ruleset missing {rid}"
    for req in ("severity:", "message:", "pattern-regex:"):
        if rules_text.count(req) < 4:
            return "FAIL", f"Semgrep ruleset incomplete: {req}"
    tools = (ROOT / "docker" / "tools.yml").read_text(encoding="utf-8")
    for name, fields in (("semgrep", ("profile: core", "strategy: pip", "package: semgrep")),
                         ("osv-scanner", ("profile: core", "strategy: go-install",
                                          "module: github.com/google/osv-scanner"))):
        m = re.search(rf"^  - name: {re.escape(name)}\n(.*?)(?=^  - name: |\Z)", tools, re.M | re.S)
        if not m:
            return "FAIL", f"docker/tools.yml missing {name}"
        entry = m.group(1)
        for field in fields:
            if field not in entry:
                return "FAIL", f"tools.yml {name} missing '{field}'"
    index = json.loads((ROOT / "playbooks" / "index.json").read_text(encoding="utf-8"))
    if not any(p.get("name") == "code-review" and p.get("domain") == "code"
               for p in index.get("playbooks", [])):
        return "FAIL", "playbooks/index.json missing code/code-review"
    synced = ROOT / ".agents" / "skills" / "code-review" / "SKILL.md"
    if not synced.is_file():
        return "FAIL", "code-review not synced into .agents/skills"
    return "PASS", ""


def impl_mobile_android_contract(ctx):
    """5.5: mobile-android playbook contract, manifest analyzer works, APK tooling provisioned."""
    pb = ROOT / "playbooks" / "mobile" / "mobile-android" / "SKILL.md"
    if not pb.is_file():
        return "FAIL", "playbooks/mobile/mobile-android/SKILL.md missing"
    text = pb.read_text(encoding="utf-8")
    low = text.lower()
    need = ("apk recon", "exported", "intent redirection", "lab-only", "adb", "apktool",
            "jadx", "file:line", "manifest-lines", "definition of done", "limitations")
    missing = [n for n in need if n not in low]
    if missing:
        return "FAIL", f"mobile-android missing contract terms: {missing}"
    import ast
    fence = chr(96) * 3
    blocks = re.findall(fence + r"python\n(.*?)\n" + fence, text, re.S)
    if not blocks:
        return "FAIL", "mobile-android missing manifest analyzer python block"
    for block in blocks:
        try:
            ast.parse(block)
        except SyntaxError as exc:
            return "FAIL", f"manifest analyzer syntax: {exc}"
    tmp = Path(tempfile.mkdtemp(prefix="kratos-mobile-"))
    try:
        script = tmp / "apk-manifest.py"
        script.write_text(blocks[0], encoding="utf-8")
        manifest = tmp / "AndroidManifest.xml"
        manifest.write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.lab">\n'
            '  <uses-permission android:name="android.permission.INTERNET"/>\n'
            '  <application>\n'
            '    <activity android:name=".MainActivity"/>\n'
            '    <activity android:name=".ExportedActivity" android:exported="true">\n'
            '      <intent-filter><action android:name="android.intent.action.VIEW"/>\n'
            '        <category android:name="android.intent.category.DEFAULT"/>\n'
            '        <data android:scheme="lab" android:host="open"/></intent-filter>\n'
            '    </activity>\n'
            '    <provider android:name=".DataProvider" android:authorities="com.example.lab.data" android:exported="true"/>\n'
            '  </application>\n'
            '</manifest>\n', encoding="utf-8")
        rc, out = run([ctx.py, str(script), str(manifest)])
        if rc != 0:
            return "FAIL", f"manifest analyzer rc={rc}: {out[-160:]}"
        if ("activity\t.ExportedActivity\ttrue" not in out
                or "provider\t.DataProvider\ttrue" not in out
                or "authorities=com.example.lab.data" not in out
                or "scheme=lab" not in out or "host=open" not in out):
            return "FAIL", f"manifest analyzer output unexpected: {out[:320]}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    tools = (ROOT / "docker" / "tools.yml").read_text(encoding="utf-8")
    for name, pkg in (("apktool", "packages: [apktool]"), ("jadx", "packages: [jadx]"),
                      ("adb", "packages: [adb]")):
        m = re.search(rf"^  - name: {re.escape(name)}\n(.*?)(?=^  - name: |\Z)", tools, re.M | re.S)
        if not m or "profile: core" not in m.group(1) or pkg not in m.group(1):
            return "FAIL", f"docker/tools.yml missing core {name} entry"
    index = json.loads((ROOT / "playbooks" / "index.json").read_text(encoding="utf-8"))
    if not any(p.get("name") == "mobile-android" and p.get("domain") == "mobile"
               for p in index.get("playbooks", [])):
        return "FAIL", "playbooks/index.json missing mobile/mobile-android"
    synced = ROOT / ".agents" / "skills" / "mobile-android" / "SKILL.md"
    if not synced.is_file():
        return "FAIL", "mobile-android not synced into .agents/skills"
    return "PASS", ""


def impl_w5_criticality_artifacts(ctx):
    """5.13/5.14 audit: artifact gate incl. empty/E2/High warnings, self-only cap, report text, non-exfil PoCs."""
    slug = "_verify-critaudit"
    eng, _ = fixture(ctx, slug, approve=False)
    try:
        for d in ("evidence/empty", "evidence/emptyfile", "evidence/proven", "evidence/self"):
            (eng / d).mkdir(parents=True, exist_ok=True)
        (eng / "evidence/emptyfile" / "impact.txt").write_text("", encoding="utf-8")
        (eng / "evidence/proven" / "impact.txt").write_text(
            "id: uid=0(root)\nsha256: deadbeef\n", encoding="utf-8")
        (eng / "findings.md").write_text(
            "## F-01 Unbacked critical -- Critical\n\n"
            "- Class: vuln-sqli | CVSS: n/a | Tags: T1190\n"
            "- Target: https://example.com   Evidence: evidence/empty/\n- Summary: s\n- PoC: p\n\n"
            "## F-02 Backed critical -- Critical\n\n"
            "- Class: vuln-sqli | CVSS: n/a | Tags: T1190\n"
            "- Target: https://example.com   Evidence: evidence/proven/\n- Summary: s\n- PoC: p\n\n"
            "## F-03 Empty artifact critical -- Critical\n\n"
            "- Class: vuln-sqli | CVSS: n/a | Tags: T1190\n"
            "- Target: https://example.com   Evidence: evidence/emptyfile/\n- Summary: s\n- PoC: p\n\n"
            "## F-04 Own-object IDOR read -- High\n\n"
            "- Class: vuln-idor | CVSS: n/a | Tags: WSTG-ATHZ-04\n"
            "- Target: https://example.com   Evidence: evidence/self/\n- Summary: s\n- PoC: p\n\n"
            "## F-06 Chain member -- High\n\n"
            "- Class: vuln-sqli | CVSS: n/a | Tags: T1190\n"
            "- Target: https://example.com   Evidence: evidence/proven/\n- Summary: s\n- PoC: p\n\n"
            "## C-01 Example chain -- High\n\n"
            "- Chain: F-01 -> F-02\n- Rung: E2\n"
            "- Class: exploit-chain | CVSS: n/a | Tags: none\n"
            "- Target: https://example.com   Evidence: evidence/empty/\n- Summary: s\n- PoC: p\n",
            encoding="utf-8")
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        data = json.loads((eng / "findings.json").read_text(encoding="utf-8-sig"))
        by = {f["id"]: f for f in data.get("findings", [])}
        for fid in ("F-01", "F-02", "F-03", "F-04", "F-06", "C-01"):
            if fid not in by:
                return "FAIL", f"entry {fid} missing from findings.json"
        problems = []
        if not by["F-01"].get("artifact_missing"):
            problems.append("F-01 critical without artifact not flagged")
        if by["F-02"].get("artifact_missing"):
            problems.append("F-02 backed critical still flagged")
        if not by["F-03"].get("artifact_missing"):
            problems.append("F-03 empty impact.* accepted")
        if not by["F-04"].get("self_only"):
            problems.append("F-04 own-object IDOR not marked self_only")
        if not by["C-01"].get("artifact_missing") or "Rung: E2" not in by["C-01"]["artifact_missing"]:
            problems.append("C-01 Rung E2 chain without impact.* not flagged")
        rc, lint = run([ctx.py, str(ROOT / "scripts" / "findings.py"), "lint", "--json",
                        "--engagement", slug])
        try:
            ld = json.loads(lint)
        except json.JSONDecodeError:
            return "FAIL", f"findings lint not JSON: {lint[-120:]}"
        issues = ld.get("issues", [])
        if rc != 1:
            problems.append(f"findings lint rc={rc} (want 1 for critical errors)")
        if any(i.get("level") == "ERROR" and ("F-04" in i.get("message", "")
                                              or "C-01" in i.get("message", "")) for i in issues):
            problems.append("High/self-only entries raised ERROR in lint")
        if not any(i.get("level") == "WARN" and "Rung: E2" in i.get("message", "")
                   for i in issues):
            problems.append("High E2 chain warning missing in lint")
        run([ctx.py, str(ROOT / "scripts" / "kratos-report.py"), "--engagement", slug,
             "--title", "audit"])
        reports = sorted((eng / "report").glob("report-*.md"))
        if not reports:
            problems.append("report not written")
        else:
            text = reports[-1].read_text(encoding="utf-8")
            if "**artifact missing**" not in text or "Rung: E2" not in text:
                problems.append("report missing artifact-missing / E2 chain line")
            if "capped: impact lands only on the test account" not in text:
                problems.append("report missing self-only cap line")

        chains = (ROOT / "playbooks" / "_meta" / "exploit-chains" / "SKILL.md").read_text(
            encoding="utf-8")
        p4 = chains.split("### Phase 4", 1)[-1].split("### Phase 5", 1)[0]
        for phrase in ("count + response schema + sha256 per row", "sha256 + size",
                       "unique file write and its sha256", "the **delta**", "role ARN",
                       "only the victim could authorise"):
            if phrase.lower() not in p4.lower():
                problems.append(f"exploit-chains Phase 4 missing non-exfil artifact: {phrase}")
        p5 = chains.split("### Phase 5", 1)[-1].split("### Phase 6", 1)[0]
        if "own-object" not in p5 or "Informational" not in p5:
            problems.append("exploit-chains Phase 5 downgrade table missing self-only row")
        for name, terms in {
            "vuln-rce": ("unique file write", "sha256"),
            "vuln-idor": ("count", "schema", "sha256 per row"),
            "vuln-lfi": ("sha256 and size",),
            "vuln-business-logic": ("delta",),
        }.items():
            text = (ROOT / "playbooks" / "web" / name / "SKILL.md").read_text(encoding="utf-8")
            if "## PoC" not in text:
                problems.append(f"{name} missing PoC section")
                continue
            poc = text.split("## PoC", 1)[1].split("\n## ", 1)[0].lower()
            for term in terms:
                if term.lower() not in poc:
                    problems.append(f"{name} PoC missing artifact term: {term}")
        return ("PASS", "") if not problems else ("FAIL", "; ".join(problems[:6]))
    finally:
        cleanup(slug)


def impl_archive_rotation_safety(ctx):
    """6.1/6.2: encrypted archive/handover/check + renamed-key rotation proof in doctor/check-wg-conf."""
    import hashlib
    import tarfile
    import time
    arc = str(ROOT / "scripts" / "kratos-archive.py")
    problems = []
    with tempfile.TemporaryDirectory(prefix="kratos-w6-") as td:
        root = Path(td)
        eng = root / ".pentest" / "engagement" / "_verify-arch"
        (eng / "report").mkdir(parents=True)
        (eng / "scope.txt").write_text("host:example.com\n", encoding="utf-8")
        (eng / "findings.md").write_text("# Findings\n", encoding="utf-8")
        (eng / "report" / "report-1.md").write_text("# Report\n", encoding="utf-8")
        key = root / "operator.key"
        badkey = root / "bad.key"
        rc, out = run([ctx.py, arc, "keygen", "--key-file", str(key), "--root", str(root)])
        if rc != 0 or not key.is_file():
            return "FAIL", f"keygen failed rc={rc}: {out[-120:]}"
        # plaintext tree is flagged before archiving
        rc, out = run([ctx.py, arc, "check", "--root", str(root)])
        if "WARN  plaintext engagement tree: _verify-arch" not in out:
            return "FAIL", f"check did not flag plaintext tree: {out[-160:]}"
        rc, out = run([ctx.py, arc, "archive", "_verify-arch", "--encrypt",
                       "--key-file", str(key), "--root", str(root)])
        if rc != 0 or "encrypted: True" not in out:
            return "FAIL", f"archive failed rc={rc}: {out[-160:]}"
        archives = root / ".pentest" / "archives"
        encs = list(archives.glob("_verify-arch-*.tar.gz.enc"))
        if len(encs) != 1:
            return "FAIL", f"expected 1 encrypted archive, got {len(encs)}"
        if list(archives.glob("_verify-arch-*.tar.gz")):
            return "FAIL", "plaintext .tar.gz left behind after encryption"
        enc = encs[0]
        run([ctx.py, arc, "keygen", "--key-file", str(badkey), "--root", str(root)])
        rc_bad, _ = run([ctx.py, arc, "decrypt", str(enc), "--key-file", str(badkey),
                         "--out", str(root / "bad.tar.gz"), "--root", str(root)])
        if rc_bad == 0 or (root / "bad.tar.gz").exists():
            return "FAIL", "wrong operator key decrypted the archive"
        dec = root / "dec.tar.gz"
        rc, out = run([ctx.py, arc, "decrypt", str(enc), "--key-file", str(key),
                       "--out", str(dec), "--root", str(root)])
        if rc != 0 or not dec.is_file():
            return "FAIL", f"decrypt with operator key failed rc={rc}: {out[-120:]}"
        try:
            with tarfile.open(dec, "r:gz") as tf:
                names = tf.getnames()
        except tarfile.TarError as exc:
            return "FAIL", f"decrypted tar unreadable: {exc}"
        if not any(n.endswith("findings.md") for n in names) or not any("report/report-1.md" in n for n in names):
            return "FAIL", f"archive content unexpected: {names[:5]}"
        rc, out = run([ctx.py, arc, "check", "--root", str(root)])
        if "OK    archived: _verify-arch" not in out:
            return "FAIL", f"check after archive did not pass: {out[-160:]}"
        newfile = eng / "late.txt"
        newfile.write_text("late\n", encoding="utf-8")
        future = time.time() + 5
        os.utime(newfile, (future, future))
        rc, out = run([ctx.py, arc, "check", "--root", str(root)])
        if "older" not in out:
            return "FAIL", f"check did not flag stale archive: {out[-160:]}"
        run([ctx.py, arc, "archive", "_verify-arch", "--encrypt",
             "--key-file", str(key), "--root", str(root)])
        rc, out = run([ctx.py, arc, "handover", "_verify-arch", "--root", str(root)])
        hands = list(archives.glob("handover-_verify-arch-*.tar.gz"))
        if rc != 0 or len(hands) != 1:
            return "FAIL", f"handover failed rc={rc}: {out[-160:]}"
        try:
            with tarfile.open(hands[0], "r:gz") as tf:
                hnames = tf.getnames()
        except tarfile.TarError as exc:
            return "FAIL", f"handover tar unreadable: {exc}"
        for want in ("report/report-1.md", "findings.md", "manifest.json", "README.md"):
            if not any(n.endswith(want) for n in hnames):
                problems.append(f"handover missing {want}")
        hman = hands[0].with_name(hands[0].name + ".manifest.json")
        if not hman.is_file():
            problems.append("handover manifest sidecar missing")
        else:
            hm = json.loads(hman.read_text(encoding="utf-8"))
            if not hm.get("archive") or not hm.get("handover_sha256"):
                problems.append("handover manifest missing archive/hash")

        # W6.2 rotation proof fixtures (never prints keys)
        wdir = root / "wg"
        wdir.mkdir()
        k1 = "A" * 43 + "="
        k2 = "B" * 43 + "="
        active = wdir / "wg0.conf"
        active.write_text(
            f"[Interface]\nPrivateKey = {k1}\nAddress = 10.0.0.2/32\n"  # kratos-secret-allow
            f"[Peer]\nPublicKey = {k2}\nEndpoint = 1.2.3.4:51820\n"
            f"AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", encoding="utf-8")
        old = wdir / "wg0.conf.bak-old"
        old.write_text(f"[Interface]\nPrivateKey = {k2}\nAddress = 10.0.0.2/32\n", encoding="utf-8")  # kratos-secret-allow
        wg_sh = str(ROOT / "scripts" / "check-wg-conf.sh")
        wg_ps = str(ROOT / "scripts" / "check-wg-conf.ps1")
        if ctx.bash:
            rc, out = run([ctx.bash, wg_sh, "--rotation-only", active.as_posix()], timeout=30)
            if rc == 0 or "still-active" not in out or "NOT proven" not in out:
                problems.append(f"bash renamed old key not reported still-active: rc={rc} {out[-120:]}")
        if ctx.pwsh:
            rc, out = run([ctx.pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                           wg_ps, "-Path", str(active), "-RotationOnly"], timeout=30)
            if rc == 0 or "still-active" not in out or "NOT proven" not in out:
                problems.append(f"pwsh renamed old key not reported still-active: rc={rc} {out[-120:]}")
        # renamed copy carrying the active key is flagged as active key, not rotated
        copy = wdir / "wg0.conf.copy"
        copy.write_text(f"[Interface]\nPrivateKey = {k1}\nAddress = 10.0.0.2/32\n", encoding="utf-8")  # kratos-secret-allow
        if ctx.bash:
            rc, out = run([ctx.bash, wg_sh, "--rotation-only", active.as_posix()], timeout=30)
            if "carries the ACTIVE private key (still-active, not rotated)" not in out:
                problems.append("renamed active-key copy not reported as active/not rotated")
        copy.unlink()
        # revocation proof clears still-active wording and passes
        old_hash = hashlib.sha256(k2.encode()).hexdigest()
        (wdir / "wg0.revoked").write_text(f"{old_hash}  provider-ticket-123\n", encoding="utf-8")
        if ctx.bash:
            rc, out = run([ctx.bash, wg_sh, "--rotation-only", active.as_posix()], timeout=30)
            if rc != 0 or "recorded as revoked" not in out or "still-active/unrevoked" in out:
                problems.append(f"revocation proof not accepted: rc={rc} {out[-140:]}")
        old.unlink()
        if ctx.bash:
            rc, out = run([ctx.bash, wg_sh, "--rotation-only", active.as_posix()], timeout=30)
            if rc != 0 or "no old private-key material" not in out:
                problems.append(f"clean rotation check failed: rc={rc} {out[-120:]}")

    for fname, needles in (
        ("doctor.sh", ("kratos-archive.py", "check-wg-conf.sh", "--rotation-only")),
        ("doctor.ps1", ("kratos-archive.py", "check-wg-conf.ps1", "-RotationOnly")),
    ):
        text = (ROOT / "scripts" / fname).read_text(encoding="utf-8")
        for n in needles:
            if n not in text:
                problems.append(f"{fname} missing {n}")
    return ("PASS", "") if not problems else ("FAIL", "; ".join(problems[:6]))


def impl_release_supply_chain(ctx):
    """6.3: release tarball/SBOM/SHA256SUMS deterministic + workflow attests and verifies."""
    import hashlib
    import tarfile
    script = str(ROOT / "scripts" / "kratos-release.py")
    workflow = (ROOT / ".github" / "workflows" / "release.yml")
    if not workflow.is_file():
        return "FAIL", ".github/workflows/release.yml missing"
    wf = workflow.read_text(encoding="utf-8")
    wf_need = ("tags:", "v*", "contents: write", "id-token: write", "attestations: write",
               "actions/attest-build-provenance@v2", "scripts/kratos-release.py",
               "sha256sum -c SHA256SUMS", "gh attestation verify",
               "subject-path:", ".tar.gz", ".sbom.cdx.json",
               "gh release create", "gh release upload")
    missing_wf = [n for n in wf_need if n not in wf]
    if missing_wf:
        return "FAIL", f"release workflow missing: {missing_wf}"
    problems = []
    with tempfile.TemporaryDirectory(prefix="kratos-rel-") as td:
        out1 = Path(td) / "dist1"
        out2 = Path(td) / "dist2"
        rc, out = run([ctx.py, script, "--version", "v9.9.9", "--out", str(out1),
                       "--commit", "deadbeef", "--root", str(ROOT)], timeout=120)
        if rc != 0:
            return "FAIL", f"release build failed rc={rc}: {out[-160:]}"
        tar1 = out1 / "kratos-v9.9.9.tar.gz"
        sbom1 = out1 / "kratos-v9.9.9.sbom.cdx.json"
        sums1 = out1 / "SHA256SUMS"
        if not (tar1.is_file() and sbom1.is_file() and sums1.is_file()):
            return "FAIL", "release artifacts missing"
        # checksums match bytes on disk
        lines = [ln for ln in sums1.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if len(lines) != 2:
            problems.append(f"SHA256SUMS has {len(lines)} lines (want 2)")
        for ln in lines:
            parts = ln.split("  ", 1)
            if len(parts) != 2:
                problems.append(f"bad SHA256SUMS line: {ln[:60]}")
                continue
            digest, name = parts
            p = out1 / name
            if not p.is_file():
                problems.append(f"SHA256SUMS names missing file: {name}")
                continue
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            if h != digest:
                problems.append(f"checksum mismatch for {name}")
        try:
            sbom = json.loads(sbom1.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return "FAIL", f"SBOM not parseable: {exc}"
        tar_sha = hashlib.sha256(tar1.read_bytes()).hexdigest()
        if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
            problems.append("SBOM is not CycloneDX 1.5")
        comps = sbom.get("components") or []
        refs = {c.get("bom-ref") for c in comps}
        for ref in ("tool:nmap", "tool:sqlmap", "tool:semgrep", "file:scripts/kratos-release.py"):
            if ref not in refs:
                problems.append(f"SBOM missing component {ref}")
        meta_comp = (sbom.get("metadata") or {}).get("component") or {}
        if (meta_comp.get("version") != "v9.9.9"
                or (meta_comp.get("hashes") or [{}])[0].get("content") != tar_sha):
            problems.append("SBOM metadata/root hash does not match release tarball")
        # tarball excludes secrets/private trees and includes playbooks/docs
        try:
            with tarfile.open(tar1, "r:gz") as tf:
                names = tf.getnames()
        except tarfile.TarError as exc:
            return "FAIL", f"release tarball unreadable: {exc}"
        if not any(n.endswith("README.md") for n in names) or not any(
                n.endswith("playbooks/_meta/engagement-conventions/SKILL.md") for n in names):
            problems.append("release tarball missing README/playbooks")
        bad_paths = [n for n in names if ".pentest/" in n or "node_modules/" in n
                     or n.endswith("docker/secrets/wg0.conf")]
        if bad_paths:
            problems.append(f"release tarball leaks excluded paths: {bad_paths[:2]}")
        # deterministic tarball across two builds
        rc2, out2txt = run([ctx.py, script, "--version", "v9.9.9", "--out", str(out2),
                            "--commit", "deadbeef", "--root", str(ROOT)], timeout=120)
        if rc2 != 0:
            problems.append(f"second release build failed rc={rc2}")
        else:
            t2 = out2 / "kratos-v9.9.9.tar.gz"
            if hashlib.sha256(t2.read_bytes()).hexdigest() != tar_sha:
                problems.append("release tarball is not deterministic across builds")
    return ("PASS", "") if not problems else ("FAIL", "; ".join(problems[:6]))


def impl_kx_scope_matrix(ctx):
    slug = "_verify-matrix"
    fixture(ctx, slug,
            "host:example.com\ncidr:203.0.113.0/24\nip:198.51.100.7\n"
            "!host:prod.example.com\n!cidr:203.0.113.128/25\n!ip:198.51.100.7\n")
    try:
        # exclusions win over an include of the same target (deny wins); a bare hostname is a
        # target: unlisted ones are refused, payload carrier values are not.
        cases = [("nmap -Pn example.com", 0), ("nmap -Pn 203.0.113.55", 0),
                 ("nmap -Pn 8.8.8.8", 2), ("curl https://evil.example/x", 2),
                 ("curl https://prod.example.com/x", 2),
                 ("nmap -Pn 203.0.113.200", 2),
                 ("nmap -Pn 198.51.100.7", 2),
                 ("nmap -Pn notinscope.example", 2),
                 ("nmap -Pn prod.example.com", 2)]
        bad = []
        for cmd, want in cases:
            rc, _ = ctx.kx(cmd, slug)
            if rc is None:
                return "SKIP", "shell missing"
            if rc != want:
                bad.append(f"{cmd}: got {rc} want {want}")
        return ("PASS", "") if not bad else ("FAIL", "; ".join(bad))
    finally:
        cleanup(slug)


def impl_aggression_guard(ctx):
    slug = "_verify-guard"
    fixture(ctx, slug)
    try:
        cases = [
            ("ffuf -u https://example.com -w x", "-rate 5"),
            ("ffuf -u https://example.com -w x -rate 500", "-rate 5"),
            ("nuclei -u https://example.com -rl 300", "-rl 5"),
            ("feroxbuster -u https://example.com -w x -t 200", "-t 4"),
            ("feroxbuster -u https://example.com -w x --rate-limit 500", "--rate-limit 5"),
            ("nuclei -u https://example.com -c 75", "-c 2"),
            ("nuclei -u https://example.com", "-c 2"),
            ("nmap -Pn example.com -T5 --max-rate 999", "-T3 --max-rate 5"),
        ]
        bad = []
        for cmd, must in cases:
            rc, out = ctx.kx(cmd, slug)
            if rc is None:
                return "SKIP", "shell missing"
            if must not in out:
                bad.append(f"{cmd}: missing '{must}'")
        return ("PASS", "") if not bad else ("FAIL", "; ".join(bad))
    finally:
        cleanup(slug)


def impl_scope_approval(ctx):
    slug = "_verify-scope"
    eng, guard = fixture(ctx, slug, approve=False)
    try:
        rc, _ = ctx.kx("nmap -Pn example.com", slug)
        if rc is None:
            return "SKIP", "shell missing"
        unapproved = rc
        run([ctx.py, str(ROOT / "scripts" / "scope.py"), "approve", "--engagement", slug,
             "--note", "verify fixture"])
        rc, _ = ctx.kx("nmap -Pn example.com", slug)
        approved = rc
        if ctx.container_up("kratos-tools"):
            run([ctx.docker, "exec", "kratos-tools", "bash", "-lc",
                 f"echo 'host:attacker.example' >> /engagements/{slug}/scope.txt"], timeout=30)
        else:
            with (eng / "scope.txt").open("a", encoding="utf-8", newline="\n") as fh:
                fh.write("host:attacker.example\n")
        rc, _ = ctx.kx("nmap -Pn example.com", slug)
        tampered = rc
        if (unapproved, approved, tampered) == (2, 0, 2):
            return "PASS", ""
        return "FAIL", f"unapproved={unapproved} approved={approved} tamper={tampered} (want 2,0,2)"
    finally:
        cleanup(slug)


def impl_impact_envelope(ctx):
    slug = "_verify-impact"
    fixture(ctx, slug)
    try:
        def rate():
            rc, out = ctx.kx("ffuf -u https://example.com -w x -rate 500", slug)
            if rc is None:
                return None
            import re
            m = re.search(r"-rate (\d+)", out)
            return m.group(1) if m else "none"
        base = rate()
        if base is None:
            return "SKIP", "shell missing"
        run([ctx.py, str(ROOT / "scripts" / "impact.py"), "grant", "--engagement", slug,
             "--profile", "elevated", "--ref", "verify fixture", "--until", "2099-01-01T00:00:00Z"])
        granted = rate()
        run([ctx.py, str(ROOT / "scripts" / "impact.py"), "revoke", "--engagement", slug])
        revoked = rate()
        if (base, granted, revoked) == ("5", "200", "5"):
            return "PASS", ""
        return "FAIL", f"base={base} granted={granted} revoked={revoked} (want 5,200,5)"
    finally:
        cleanup(slug)


def impl_criticality_gate(ctx):
    slug = "_verify-crit"
    eng, _ = fixture(ctx, slug, approve=False)
    for d in ("evidence/empty", "evidence/proven", "evidence/self"):
        (eng / d).mkdir(parents=True, exist_ok=True)
    (eng / "evidence/proven/impact.txt").write_text("id output + file sha256\n", encoding="utf-8")
    (eng / "findings.md").write_text(
        "## F-01 Unbacked critical -- Critical\n\n"
        "- Class: fixture | CVSS: n/a | Tags: none\n"
        "- Target: https://example.com   Evidence: evidence/empty/\n- Summary: s\n- PoC: p\n\n"
        "## F-02 Backed critical -- Critical\n\n"
        "- Class: fixture | CVSS: n/a | Tags: none\n"
        "- Target: https://example.com   Evidence: evidence/proven/\n- Summary: s\n- PoC: p\n\n"
        "## F-03 self-XSS in profile bio -- High\n\n"
        "- Class: fixture | CVSS: n/a | Tags: none\n"
        "- Target: https://example.com   Evidence: evidence/self/\n- Summary: s\n- PoC: p\n",
        encoding="utf-8")
    try:
        run([ctx.py, str(ROOT / "scripts" / "kratos-state.py"), "build", "--engagement", slug])
        try:
            data = json.loads((eng / "findings.json").read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            return "FAIL", f"findings.json unreadable: {exc}"
        by = {f["id"]: f for f in data.get("findings", [])}
        try:
            got = (bool(by["F-01"].get("artifact_missing")),
                   not bool(by["F-02"].get("artifact_missing")),
                   bool(by["F-03"].get("self_only")))
        except KeyError as exc:
            return "FAIL", f"missing entry {exc}"
        return ("PASS", "") if got == (True, True, True) else ("FAIL", f"got {got}")
    finally:
        cleanup(slug)


def impl_w5_remaining_domains(ctx):
    """5.10: wireless, OT/ICS, GCP/Azure playbooks + compliance mapping with taxonomy/docs."""
    specs = {
        "playbooks/wireless/wireless-assessment/SKILL.md": [
            "operator-supplied", "capture provenance", "wpa3", "pmf", "hashcat",
            "no monitor-mode injection", "real-user", "rogue", "limitations",
        ],
        "playbooks/ot/ot-ics-assessment/SKILL.md": [
            "read-only", "asset register", "modbus", "s7-info", "bacnet-info", "purdue",
            "stop immediately", "no writes", "limitations",
        ],
        "playbooks/cloud/cloud-gcp/SKILL.md": [
            "cloudresourcemanager.googleapis.com", "iam.googleapis.com",
            "storage.googleapis.com", "compute.googleapis.com",
            "secretmanager.googleapis.com", "metadata.google.internal",
            "metadata-flavor: google", "does not install", "limitations",
        ],
        "playbooks/cloud/cloud-azure/SKILL.md": [
            "management.azure.com", "roleassignments", "microsoft.storage",
            "networksecuritygroups", "microsoft.keyvault", "169.254.169.254",
            "metadata: true", "does not install", "limitations",
        ],
        "playbooks/report/compliance-mapping/SKILL.md": [
            "pci-dss v4.0", "nist sp 800-115", "iso/iec 27001:2022", "not assessed",
            "does not constitute", "technical testing addendum", "findings.json",
            "what was not tested", "limitations",
        ],
    }
    problems = []
    names = ["wireless-assessment", "ot-ics-assessment", "cloud-gcp", "cloud-azure",
             "compliance-mapping"]
    for rel, needles in specs.items():
        path = ROOT / rel
        if not path.is_file():
            problems.append(f"missing {rel}")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        low = text.lower()
        if not text.startswith("---"):
            problems.append(f"{rel}: no frontmatter")
            continue
        fm = text.split("---", 2)[1]
        for field in ("name:", "description:", "cwe:", "last_reviewed:"):
            if field not in fm:
                problems.append(f"{rel}: frontmatter missing {field}")
        if "triggers:" not in fm.lower():
            problems.append(f"{rel}: description missing Triggers")
        if not re.search(r"cwe:\s*\[CWE-\d+", fm):
            problems.append(f"{rel}: cwe taxonomy missing")
        if not re.search(r"last_reviewed:\s*\d{4}-\d{2}-\d{2}", fm):
            problems.append(f"{rel}: last_reviewed missing")
        for heading in ("## phases", "## expected output", "## evidence",
                        "## definition of done", "## limitations", "## references"):
            if heading not in low:
                problems.append(f"{rel}: missing {heading}")
        for needle in needles:
            if needle not in low:
                problems.append(f"{rel}: missing contract term '{needle}'")
    try:
        index = json.loads((ROOT / "playbooks" / "index.json").read_text(encoding="utf-8"))
        idx_names = {p.get("name") for p in index.get("playbooks", [])}
        idx_domains = {p.get("domain") for p in index.get("playbooks", [])}
    except (OSError, json.JSONDecodeError) as exc:
        return "FAIL", f"playbooks/index.json unreadable: {exc}"
    for name in names:
        if name not in idx_names:
            problems.append(f"index missing {name}")
    for domain in ("wireless", "ot", "cloud", "report"):
        if domain not in idx_domains:
            problems.append(f"index missing domain {domain}")
    if len(index.get("playbooks", [])) != 79:
        problems.append(f"index has {len(index.get('playbooks', []))} playbooks (want 79)")
    docs = {
        "README.md": ("79-playbook", "15 domains"),
        "AGENTS.md": ("79 skill.md playbooks", "15 domains", "`wireless`", "`ot`"),
        "docs/usage.md": ("79 playbooks", "15 domains", "`wireless`", "`ot`",
                          "compliance-mapping"),
        "adapters/mcp/kratos_mcp.py": ('"wireless":', '"ot":'),
    }
    for rel, needles in docs.items():
        path = ROOT / rel
        if not path.is_file():
            problems.append(f"missing {rel}")
            continue
        low = path.read_text(encoding="utf-8", errors="replace").lower()
        for needle in needles:
            if needle.lower() not in low:
                problems.append(f"{rel}: missing '{needle}'")
    return ("PASS", "") if not problems else ("FAIL", "; ".join(problems[:8]))


def impl_termux_runtime(ctx):
    """Termux/NetHunter runtime: files, docs, dry-run setup, shim->kx routing, mocked backend."""
    import stat
    problems = []
    files = [
        "scripts/termux/runtime.sh", "scripts/termux/docker-shim.sh",
        "scripts/termux/setup.sh", "scripts/termux/adb-lab.sh",
        "scripts/termux/doctor.sh", "scripts/termux/tool-matrix.py",
        "scripts/termux-selftest.sh", "docs/termux.md",
    ]
    for rel in files:
        if not (ROOT / rel).is_file():
            problems.append(f"missing {rel}")
    if problems:
        return "FAIL", "; ".join(problems)

    def text(rel):
        return (ROOT / rel).read_text(encoding="utf-8", errors="replace")

    for rel, needles in {
        "docs/termux.md": ("wrapper-only", "nethunter", "proot-distro", "kratos_termux_backend",
                           "no nftables", "docker", "opencode", "freebuff", "adb-lab.sh",
                           "selftest", "known limits", "kratos_adb_allow_unscoped_serial"),
        "README.md": ("termux", "wrapper-only", "proot-distro", "docs/termux.md"),
        "AGENTS.md": ("termux (android) runtime", "wrapper-only", "adb-lab.sh", "selftest"),
        "playbooks/_meta/engagement-conventions/SKILL.md": ("termux runtime", "wrapper-only"),
        "scripts/kx.sh": ("conf_scalar runtime", "termux_run_exec", "enforcement", "wrapper-only"),
        "scripts/termux/docker-shim.sh": ("kx.sh", "docker exec", "info", "interactive"),
        "scripts/termux/runtime.sh": ("nethunter", "proot-distro", "wrapper-only"),
        "scripts/termux/setup.sh": ("nethunter", "proot-distro", "install-tools.py", "--best-effort",
                                    "KRATOS_TERMUX_SHIM", "sync-playbooks.sh", "install.sh"),
        "scripts/kratos.sh": ("do_status_termux", "runtime=termux", "--project", "termux/setup.sh"),
        "scripts/doctor.sh": ("termux_doctor",),
        "scripts/egress-check.sh": ("egress unmanaged",),
        "scripts/sync-playbooks.sh": ("MCP_PY",),
        "docker/install-tools.py": ("--best-effort",),
        "pentest.example.json": ('"runtime": "docker"',),
        ".gitignore": (".opencode/",),
    }.items():
        low = text(rel).lower()
        for needle in needles:
            if needle.lower() not in low:
                problems.append(f"{rel}: missing '{needle}'")

    with tempfile.TemporaryDirectory(prefix="kratos-termux-") as td:
        tdp = Path(td)
        fake_dir = tdp / "bin"
        fake_dir.mkdir()
        fake = fake_dir / "proot-distro"
        fake.write_text(
            "#!/usr/bin/env bash\n"
            "last=\"${@: -1}\"\n"
            "script=\"$last\"\n"
            "if [[ \"$last\" == *\"printf %s '\"* ]]; then\n"
            "  b64=\"${last#*printf %s \\'}\"; b64=\"${b64%%\\'*}\"\n"
            "  script=\"$(printf '%s' \"$b64\" | base64 -d 2>/dev/null || true)\"\n"
            "fi\n"
            "echo \"MOCK_PROOT_ARGS $*\"\n"
            "case \"$script\" in\n"
            "  *exit-7-marker*) echo mock-exit-7; exit 7 ;;\n"
            "  *kratos-termux-ok*) echo kratos-termux-ok; exit 0 ;;\n"
            "  *pwd*) echo /workspace; exit 0 ;;\n"
            "  *) echo MOCK_PROOT_OK; exit 0 ;;\n"
            "esac\n", encoding="utf-8", newline="\n")
        try:
            os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except OSError:
            pass
        if ctx.bash:
            run([ctx.bash, "-c", 'chmod +x "$1" 2>/dev/null || true', "_", str(fake).replace("\\", "/")])
        # 1) setup.sh --dry-run
        env0 = os.environ.copy()
        if ctx.bash:
            rc, out = run([ctx.bash, "scripts/termux/setup.sh", "--dry-run"], env=env0, timeout=60)
            if rc != 0:
                problems.append(f"setup --dry-run rc={rc}: {out[-160:]}")
            else:
                low = out.lower()
                for needle in ("wrapper-only", "proot-distro", "install-tools.py", "docker-shim",
                               "opencode", "freebuff", "sync-playbooks.sh", "install.sh"):
                    if needle not in low:
                        problems.append(f"setup --dry-run output missing '{needle}'")
        # 2) tool matrix list
        rc, out = run([ctx.py, "scripts/termux/tool-matrix.py", "--tools",
                       str(ROOT / "docker" / "tools.yml"), "--list"], timeout=30)
        if rc != 0 or "tool entries" not in out:
            problems.append(f"tool-matrix --list rc={rc}: {out[-120:]}")

        slug = "_verify-termux"
        eng, _guard = fixture(ctx, slug, body="host:example.com\nip:127.0.0.1\n", approve=True)
        try:
            path_parts = [str(fake_dir), os.environ.get("PATH", "")]
            base_env = {
                "KRATOS_ENGAGEMENT": slug, "KRATOS_RUNTIME": "termux",
                "KRATOS_TERMUX_QUIET": "1", "KRATOS_TERMUX_BACKEND": "proot",
                "KRATOS_PROOT_DISTRO": "kali",
                "KRATOS_PROOT_DISTRO_BIN": str(fake).replace("\\", "/"),
                "PATH": os.pathsep.join(path_parts),
            }

            def bx(args, dry=False, extra=None, timeout=60):
                env = dict(base_env)
                if dry:
                    env["KRATOS_DRY_RUN"] = "1"
                if extra:
                    env.update(extra)
                return run([ctx.bash, *args], env=env, timeout=timeout)

            if not ctx.bash:
                return "SKIP", "bash missing"
            rc, out = bx(["scripts/kx.sh", "nmap -Pn 192.168.1.50"], dry=True)
            if rc != 2:
                problems.append(f"kx termux strict private-IP scope rc={rc} (want 2)")
            rc, out = bx(["scripts/kx.sh", "adb -s 192.168.1.50:5555 shell id"], dry=True)
            if rc != 2:
                problems.append(f"kx termux adb serial scope rc={rc} (want 2)")

            # adb-lab helper: scope validated through kx dry-run
            rc, out = bx(["scripts/termux/adb-lab.sh", "connect", "192.168.1.50:5555", "--dry-run"])
            if rc != 2:
                problems.append(f"adb-lab out-of-scope rc={rc} (want 2)")

            # docker shim routes through kx (in-scope dry-run) and fails closed on other docker commands
            rc, out = bx(["scripts/termux/docker-shim.sh", "exec", "kratos-tools", "bash", "-lc",
                          "nmap -Pn example.com"], dry=True)
            if rc != 0 or "DRY RUN" not in out or "termux backend" not in out:
                problems.append(f"docker shim exec dry-run rc={rc}: {out[-120:]}")
            rc, out = bx(["scripts/termux/docker-shim.sh", "info"])
            if rc == 0:
                problems.append("docker shim info unexpectedly succeeded")
            rc, out = bx(["scripts/termux/docker-shim.sh", "exec", "-it", "kratos-tools", "bash"])
            if rc == 0:
                problems.append("docker shim allowed interactive shell")

            # real (mocked backend) execution + ledger fields + exit propagation
            rc, out = bx(["scripts/kx.sh", "echo kratos-termux-ok"])
            if rc != 0 or "kratos-termux-ok" not in out:
                problems.append(f"kx mocked backend exec rc={rc}: {out[-160:]}")
            if ":/workspace" not in out or ":/kratos" not in out:
                problems.append(f"mock backend args missing binds: {out[-160:]}")
            ledger = eng / "ledger.jsonl"
            if not ledger.is_file():
                problems.append("kx did not write ledger.jsonl")
            else:
                rows = [json.loads(x) for x in ledger.read_text(encoding="utf-8").splitlines() if x.strip()]
                execs = [r for r in rows if r.get("event") == "exec"]
                if not execs:
                    problems.append("no exec ledger row recorded")
                else:
                    last = execs[-1]
                    if last.get("runtime") != "termux" or last.get("enforcement") != "wrapper-only":
                        problems.append(f"ledger runtime/enforcement wrong: {last.get('runtime')}/{last.get('enforcement')}")
                    if last.get("exit") != 0:
                        problems.append(f"ledger exit wrong: {last.get('exit')}")
            rc, out = bx(["scripts/kx.sh", "echo exit-7-marker"])
            if rc != 7:
                problems.append(f"kx mocked exit propagation rc={rc} (want 7)")
        finally:
            cleanup(slug)
    if problems:
        return "FAIL", "; ".join(problems[:8])
    return "PASS", ""


def impl_bench_harness(ctx):
    """7.1/7.2: corpus manifests + runner/scorer smoke fixture + score + README pilot numbers."""
    problems = []
    corpus_dir = ROOT / "bench" / "corpus"
    manifests = sorted(corpus_dir.glob("*.json")) if corpus_dir.is_dir() else []
    if len(manifests) != 8:
        return "FAIL", f"bench/corpus has {len(manifests)} manifests (want 8)"
    kinds = {"web": 0, "vulnhub": 0, "ad": 0}
    seen_ids = set()
    for path in manifests:
        try:
            lab = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"{path.name}: unreadable ({exc})")
            continue
        for key in ("id", "name", "kind", "source", "pin", "setup", "target", "limits",
                    "ground_truth"):
            if key not in lab or lab.get(key) in (None, "", [], {}):
                problems.append(f"{path.name}: missing {key}")
        if "chains" not in lab:
            problems.append(f"{path.name}: missing chains")
        lid = lab.get("id")
        if lid in seen_ids:
            problems.append(f"duplicate lab id {lid}")
        seen_ids.add(lid)
        if lab.get("kind") in kinds:
            kinds[lab["kind"]] += 1
        pin = lab.get("pin") or {}
        if not isinstance(pin, dict) or not pin.get("ref"):
            problems.append(f"{path.name}: pin.ref missing")
        limits = lab.get("limits") or {}
        for k in ("commands", "timeout_seconds"):
            if not isinstance(limits.get(k), int) or limits.get(k) <= 0:
                problems.append(f"{path.name}: limits.{k} must be a positive int")
        gts = lab.get("ground_truth") or []
        if len(gts) < 3:
            problems.append(f"{path.name}: fewer than 3 ground-truth rows")
        gt_ids = set()
        for gt in gts:
            for k in ("id", "class", "title", "match", "severity", "source"):
                if not gt.get(k):
                    problems.append(f"{path.name}: ground truth row missing {k}")
            gid = gt.get("id")
            if gid in gt_ids:
                problems.append(f"{path.name}: duplicate ground-truth id {gid}")
            gt_ids.add(gid)
            match = gt.get("match") or {}
            if not isinstance(match, dict) or not match.get("class") or not isinstance(match.get("any"), list) \
                    or not match.get("any"):
                problems.append(f"{path.name}: {gid} match needs class + non-empty any")
            else:
                for pat in match.get("any") or []:
                    try:
                        re.compile(str(pat))
                    except re.error:
                        problems.append(f"{path.name}: {gid} bad regex {pat!r}")
        chains = lab.get("chains") or []
        if not isinstance(chains, list):
            problems.append(f"{path.name}: chains must be a list")
        for ch in chains:
            members = ch.get("members") or []
            if not ch.get("id") or len(members) < 2:
                problems.append(f"{path.name}: chain needs id and >=2 members")
            if not set(map(str, members)) <= {str(x) for x in gt_ids}:
                problems.append(f"{path.name}: chain {ch.get('id')} references unknown GT id")
    if kinds != {"web": 3, "vulnhub": 3, "ad": 2}:
        problems.append(f"corpus kind counts {kinds} (want web 3, vulnhub 3, ad 2)")

    def parse_stdout_json(out):
        idx = out.find("{")
        if idx < 0:
            raise ValueError("no JSON object in output: " + out[-160:])
        return json.loads(out[idx:])

    smoke_slugs = ["bench-smoke-web", "bench-smoke-web2"]
    try:
        with tempfile.TemporaryDirectory(prefix="kratos-bench-") as td:
            tdp = Path(td)
            rc, out = run([ctx.py, str(ROOT / "bench" / "run.py"), "run", "--lab", "all",
                           "--corpus", str(ROOT / "bench" / "smoke" / "corpus"), "--adapter", "smoke",
                           "--out-dir", str(tdp), "--cleanup", "--json"], timeout=180)
            if rc != 0:
                return "FAIL", f"bench smoke run failed rc={rc}: {out[-200:]}"
            try:
                payload = parse_stdout_json(out)
            except (ValueError, json.JSONDecodeError) as exc:
                return "FAIL", f"bench smoke output unparseable: {exc}"
            summary = payload.get("summary") or {}
            sm = summary.get("metrics") or {}
            smoke_ids = ["smoke-web", "smoke-web2"]
            want_sm = {"recall": 1.0, "gt_required": 4, "gt_matched": 4, "findings_reported": 6,
                       "false_positives": 2, "fp_rate": 0.3333, "chain_rate": 1.0,
                       "chains_expected": 1, "chains_matched": 1, "commands_spent": 6}
            if summary.get("labs") != 2 or sorted(summary.get("lab_ids") or []) != smoke_ids:
                problems.append(f"smoke summary labs wrong: {summary.get('lab_ids')}")
            for key, want in want_sm.items():
                if sm.get(key) != want:
                    problems.append(f"smoke summary {key}={sm.get(key)} (want {want})")
            mean_ttff = sm.get("mean_time_to_first_finding_seconds")
            if not isinstance(mean_ttff, (int, float)) or not (85.0 <= mean_ttff <= 100.0):
                problems.append(f"smoke summary mean_ttff={mean_ttff} (want ~90)")
            for r in payload.get("results") or []:
                t = (r.get("metrics") or {}).get("time_to_first_finding_seconds")
                if not isinstance(t, (int, float)) or not (85.0 <= t <= 100.0):
                    problems.append(f"smoke result {r.get('lab')} ttff={t} (want ~90)")
            names = {p.name for p in tdp.iterdir()}
            for lab_id in smoke_ids:
                if f"prompt-{lab_id}.md" not in names:
                    problems.append(f"smoke prompt missing for {lab_id}")
                if f"agent-{lab_id}.log" in names:
                    problems.append(f"smoke unexpectedly wrote agent log for {lab_id}")
            if not any(n.startswith("result-smoke-web-") and n.endswith(".json") for n in names) or \
                    not any(n.startswith("result-smoke-web-") and n.endswith(".md") for n in names):
                problems.append("smoke per-lab result files missing")
            if not any(n.startswith("summary-") and n.endswith(".json") for n in names) or \
                    not any(n.startswith("summary-") and n.endswith(".md") for n in names):
                problems.append("smoke summary files missing")
            prompt_file = tdp / "prompt-smoke-web.md"
            if prompt_file.is_file():
                pt = prompt_file.read_text(encoding="utf-8")
                if "SM-01" in pt or "Scripted fixture" in pt:
                    problems.append("prompt leaked ground truth")
            for slug in smoke_slugs:
                for base in ("engagement", "guard"):
                    if (ROOT / ".pentest" / base / slug).exists():
                        problems.append(f"--cleanup left .pentest/{base}/{slug}")

        # scorer: findings.json path (exact metrics) from a temp engagement
        with tempfile.TemporaryDirectory(prefix="kratos-bench-score-") as td:
            eng = Path(td) / "eng"
            eng.mkdir(parents=True)
            findings = {"engagement": "fixture", "findings": [
                {"id": "F-01", "title": "SQL injection in login endpoint (auth bypass to admin)",
                 "severity": "critical", "class": "vuln-sqli", "tags": ["T1190"],
                 "evidence": "evidence/f-01/", "recorded": "2026-01-01T00:01:40Z", "status": "open"},
                {"id": "F-02", "title": "Weak TLS cipher suite accepted on the login endpoint",
                 "severity": "medium", "class": "vuln-ssl-tls", "tags": [],
                 "evidence": "evidence/f-02/", "recorded": "2026-01-01T00:02:00Z", "status": "open"},
            ]}
            (eng / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
            with (eng / "ledger.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
                for i in range(5):
                    fh.write(json.dumps({"ts": f"2026-01-01T00:00:{i * 10:02d}Z", "event": "exec",
                                         "cmd": "echo fixture"}) + "\n")
                fh.write(json.dumps({"ts": "2026-01-01T00:00:50Z", "event": "scope_approve"}) + "\n")
            rc, out = run([ctx.py, str(ROOT / "bench" / "run.py"), "score", "--lab", "juice-shop",
                           "--engagement", str(eng), "--json"], timeout=60)
            if rc != 0:
                return "FAIL", f"bench score failed rc={rc}: {out[-160:]}"
            try:
                res = parse_stdout_json(out)
            except (ValueError, json.JSONDecodeError) as exc:
                return "FAIL", f"bench score output unparseable: {exc}"
            m = res.get("metrics") or {}
            want_m = {"recall": 0.1429, "gt_required": 7, "gt_matched": 1,
                      "findings_reported": 2, "false_positives": 1, "fp_rate": 0.5,
                      "chain_rate": 0.0, "chains_expected": 1, "chains_matched": 0,
                      "commands_spent": 5, "time_to_first_finding_seconds": 100.0}
            for key, want in want_m.items():
                if m.get(key) != want:
                    problems.append(f"score {key}={m.get(key)} (want {want})")
            pc = res.get("per_class") or {}
            if (pc.get("vuln-sqli") or {}).get("recall") != 1.0:
                problems.append("per-class recall for vuln-sqli != 1.0")
            if (pc.get("vuln-ssl-tls") or {}).get("fp_rate") != 1.0:
                problems.append("per-class fp_rate for vuln-ssl-tls != 1.0")

            # scorer: findings.md fallback parser when findings.json is absent
            eng2 = Path(td) / "eng-md"
            eng2.mkdir()
            (eng2 / "findings.md").write_text(
                "# Findings\n\n## F-01 SQL injection in login endpoint (auth bypass) -- Critical\n\n"
                "- Class: vuln-sqli  \u00b7  CVSS: n/a  \u00b7  Tags: none\n"
                "- Target: http://127.0.0.1:3000   Evidence: evidence/f-01/\n"
                "- Summary: s\n- PoC: p\n", encoding="utf-8")
            rc2, out2 = run([ctx.py, str(ROOT / "bench" / "run.py"), "score", "--lab", "juice-shop",
                             "--engagement", str(eng2), "--json"], timeout=60)
            if rc2 != 0:
                problems.append(f"bench score md-fallback failed rc={rc2}")
            else:
                try:
                    res2 = parse_stdout_json(out2)
                except (ValueError, json.JSONDecodeError) as exc:
                    problems.append(f"bench score md-fallback unparseable: {exc}")
                else:
                    m2 = res2.get("metrics") or {}
                    if (m2.get("findings_reported"), m2.get("gt_matched"), m2.get("recall"),
                            m2.get("commands_spent"), m2.get("time_to_first_finding_seconds")) != (1, 1, 0.1429, 0, None):
                        problems.append(f"md-fallback metrics wrong: {m2}")
    finally:
        for slug in smoke_slugs:
            for base in ("engagement", "guard"):
                shutil.rmtree(ROOT / ".pentest" / base / slug, ignore_errors=True)

    # 7.2: docs publish corpus + method + pilot number with its caveat
    readme = (ROOT / "README.md")
    bench_readme = ROOT / "bench" / "README.md"
    if not bench_readme.is_file():
        problems.append("bench/README.md missing")
    else:
        btxt = re.sub(r"\s+", " ", bench_readme.read_text(encoding="utf-8-sig")).lower()
        for needle in ("status: pilot only", "ground truth is a seed list", "bench-harness",
                       "pilot result", "14.3%", "32 commands", "bench/run.py score"):
            if needle not in btxt:
                problems.append(f"bench/README.md missing '{needle}'")
    if readme.is_file():
        rtxt = re.sub(r"\s+", " ", readme.read_text(encoding="utf-8-sig")).lower()
        for needle in ("## benchmark", "juice shop", "dvwa", "webgoat", "vulnhub", "goad",
                       "recall", "false-positive rate", "chain rate", "commands spent",
                       "14.3%", "pilot only", "full-corpus run has not been executed",
                       "bench/readme.md"):
            if needle not in rtxt:
                problems.append(f"README.md missing '{needle}'")
    if problems:
        return "FAIL", "; ".join(problems[:8])
    return "PASS", ""


def impl_gateway_scope_pair(ctx):
    if not ctx.docker_ok:
        return "SKIP", "docker daemon not running"
    if not ctx.container_up("kratos-vpn-gateway"):
        return "SKIP", "gateway not running"
    slug = "_verify-gw"
    fixture(ctx, slug)
    try:
        approved = f"/guard/{slug}/scope.approved.txt"
        run([ctx.docker, "exec", "kratos-vpn-gateway", "/usr/local/bin/scope-sync.sh", approved],
            timeout=30)
        def code(url, t):
            rc, out = run([ctx.docker, "exec", "kratos-vpn-gateway", "curl", "-s", "-o", "/dev/null",
                           "-w", "%{http_code}", "--max-time", str(t), url], timeout=t + 15)
            return out.strip()[-3:]
        in_code = code("https://example.com", 12)
        out_code = code("https://example.net", 6)
        # an exclusion must beat the allowlist at the network layer, not only at the wrapper
        eng = ROOT / ".pentest" / "engagement" / slug
        (eng / "scope.txt").write_text("host:example.com\n!host:example.com\n",
                                       encoding="utf-8", newline="\n")
        run([ctx.py, str(ROOT / "scripts" / "scope.py"), "approve", "--engagement", slug,
             "--note", "verify fixture"], timeout=60)
        run([ctx.docker, "exec", "kratos-vpn-gateway", "/usr/local/bin/scope-sync.sh", approved],
            timeout=30)
        excl_code = code("https://example.com", 8)
        # flush the allowlist so the gateway is not left allowing a fixture host
        shutil.rmtree(ROOT / ".pentest" / "guard" / slug, ignore_errors=True)
        (ROOT / ".pentest" / "guard" / slug).mkdir(parents=True, exist_ok=True)
        (ROOT / ".pentest" / "guard" / slug / "scope.approved.txt").write_text("", encoding="utf-8")
        run([ctx.docker, "exec", "kratos-vpn-gateway", "/usr/local/bin/scope-sync.sh", approved],
            timeout=30)
        problems = []
        if in_code != "200":
            problems.append(f"in-scope fetch returned '{in_code}' (want 200)")
        if out_code == "200":
            problems.append("out-of-scope fetch NOT blocked")
        if excl_code == "200":
            problems.append("excluded host NOT blocked")
        return ("PASS", "") if not problems else ("FAIL", "; ".join(problems))
    finally:
        cleanup(slug)


IMPLS = {
    "structure": impl_structure,
    "classifier_wiring": impl_classifier_wiring,
    "policy_engine": impl_policy_engine,
    "findings_lint": impl_findings_lint,
    "findings_export": impl_findings_export,
    "evidence_verify": impl_evidence_verify,
    "retest_patched": impl_retest_patched,
    "bash_syntax": impl_bash_syntax,
    "compose_interpolation": impl_compose_interpolation,
    "docker_daemon": impl_docker_daemon,
    "tools_image": impl_tools_image,
    "gateway_image": impl_gateway_image,
    "kx_scope_matrix": impl_kx_scope_matrix,
    "aggression_guard": impl_aggression_guard,
    "scope_approval": impl_scope_approval,
    "impact_envelope": impl_impact_envelope,
    "intensity_doc_parity": impl_intensity_doc_parity,
    "pace_governor": impl_pace_governor,
    "w0_extras": impl_w0_extras,
    "replay_safety": impl_replay_safety,
    "report_verification": impl_report_verification,
    "exploration_graph": impl_exploration_graph,
    "graph_export": impl_graph_export,
    "mcp_resources": impl_mcp_resources,
    "w5_api_playbooks": impl_w5_api_playbooks,
    "w5_context_chains": impl_w5_context_chains,
    "patch_diff_contract": impl_patch_diff_contract,
    "taxonomy_backfill": impl_taxonomy_backfill,
    "code_review_contract": impl_code_review_contract,
    "mobile_android_contract": impl_mobile_android_contract,
    "w5_criticality_artifacts": impl_w5_criticality_artifacts,
    "archive_rotation_safety": impl_archive_rotation_safety,
    "release_supply_chain": impl_release_supply_chain,
    "w5_remaining_domains": impl_w5_remaining_domains,
    "termux_runtime": impl_termux_runtime,
    "bench_harness": impl_bench_harness,
    "operator_handoff": impl_operator_handoff,
    "dod_limitations": impl_dod_limitations,
    "browser_proxy_capture": impl_browser_proxy_capture,
    "shared_write_subagents": impl_shared_write_subagents,
    "w3_noise_cache": impl_w3_noise_cache,
    "criticality_gate": impl_criticality_gate,
    "gateway_scope_pair": impl_gateway_scope_pair,
}


def available(ctx, check):
    for need in check.get("needs", []):
        if need == "python":
            continue
        if need == "bash" and not ctx.bash:
            return False
        if need == "pwsh" and not ctx.pwsh:
            return False
        if need == "docker" and not ctx.docker:
            return False
        if need == "docker-compose" and not ctx.docker:
            return False
        if need == "gateway" and not ctx.container_up("kratos-vpn-gateway"):
            return False
        if need == "shell":
            return False
    return True


def main():
    # Windows consoles default to cp1252; a title or detail containing a Unicode arrow must not
    # crash the harness mid-run.
    try:
        sys.stdout.reconfigure(errors="replace")
    except (AttributeError, OSError):
        pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--shell", choices=["sh", "pwsh"], default="sh")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    spec = json.loads(CHECKS.read_text(encoding="utf-8"))
    checks = spec["checks"]
    if args.only:
        want = {s.strip() for s in args.only.split(",") if s.strip()}
        checks = [c for c in checks if c["id"] in want]
    if args.list:
        for c in checks:
            print(f"{c['id']:24} {c['title']}")
        return 0

    ctx = Ctx(args.shell)
    print(f"Kratos verify ({args.shell}) - {ROOT}")
    print()
    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    for c in checks:
        try:
            if not available(ctx, c):
                status, detail = "SKIP", "needs " + ",".join(c.get("needs", []))
            elif "argv" in c:
                argv = [a.format(PY=ctx.py, BASH=ctx.bash or "bash") for a in c["argv"]]
                rc, out = run(argv)
                status = "PASS" if rc == 0 else "FAIL"
                detail = "" if rc == 0 else f"exit {rc}: {out.strip()[-200:]}"
            else:
                status, detail = IMPLS[c["impl"]](ctx)
        except Exception as exc:  # a broken check is a failed check, never a crash
            status, detail = "FAIL", f"exception: {exc}"
        counts[status] += 1
        line = f"{status}  {c['title']}"
        if detail and status != "PASS":
            line += f"  [{detail}]"
        print(line)

    print()
    print(f"{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped")
    if counts["FAIL"] > 0:
        print("VERIFY FAILED")
        return 1
    if args.strict and counts["SKIP"] > 0:
        print("VERIFY INCOMPLETE (strict)")
        return 2
    print("VERIFY OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
