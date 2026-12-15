#!/usr/bin/env python3
"""kratos-retest -- replay a recorded finding and record the verdict.

A finding is only closed when someone re-runs it. This reconstructs the request from the evidence
package the finding already carries (`evidence/<slug>/request.txt`), re-issues it through `kx` so
scope and egress enforcement still apply, and records the verdict against the finding.

Usage:
  python scripts/kratos-retest.py list   [--engagement <slug>]
  python scripts/kratos-retest.py replay --finding F-01 [--engagement <slug>] [--scheme https] [--dry-run] [--patched-build <label>]
  python scripts/kratos-retest.py record --finding F-01 --verdict reproduced|fixed|inconclusive
                                         [--evidence <path>] [--note "..."] [--patched-build <label>] [--engagement <slug>]

Verdicts: `reproduced` keeps the finding open, `fixed` closes it, `inconclusive` leaves the status
alone. Nothing here decides whether a finding is real -- the operator does.
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGAGEMENTS = ROOT / ".pentest" / "engagement"
VERDICTS = {"reproduced": "open", "fixed": "fixed", "inconclusive": None}
REQUEST_LINE = re.compile(r"^([A-Z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp():
    return now().replace(":", "").replace("-", "")


def engagement_slug(explicit=None):
    slug = explicit or os.environ.get("KRATOS_ENGAGEMENT")
    if slug:
        return slug
    dirs = [p for p in ENGAGEMENTS.iterdir() if p.is_dir()] if ENGAGEMENTS.is_dir() else []
    if len(dirs) == 1:
        return dirs[0].name
    raise SystemExit("pass --engagement <slug> (or set KRATOS_ENGAGEMENT)")


def load_findings(eng):
    path = eng / "findings.json"
    if not path.is_file():
        raise SystemExit(f"no findings.json in {eng} - run `kratos-state.py build` first")
    try:
        return path, json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"findings.json is not valid JSON: {exc}")


def find_entry(data, fid):
    for entry in data.get("findings", []):
        if str(entry.get("id", "")).upper() == fid.upper():
            return entry
    known = ", ".join(str(f.get("id")) for f in data.get("findings", [])) or "none"
    raise SystemExit(f"finding {fid} not recorded (known: {known})")


def parse_request(text):
    """(method, path, headers, body) from a saved request.txt, or SystemExit."""
    lines = text.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise SystemExit("request.txt is empty")
    m = REQUEST_LINE.match(lines[0].strip())
    if not m:
        raise SystemExit(f"first line is not an HTTP request line: {lines[0][:80]!r}")
    method, path = m.group(1), m.group(2)
    headers, body_lines, in_body = [], [], False
    for line in lines[1:]:
        if line.strip().startswith("---"):      # several probes concatenated in one file
            break
        if not in_body and not line.strip():
            in_body = True
            continue
        if in_body:
            body_lines.append(line)
        elif ":" in line:
            headers.append(line.strip())
    return method, path, headers, "\n".join(body_lines).strip()


def build_curl(eng, method, path, headers, body, scheme):
    """The curl line for a replayed request, or SystemExit when the evidence is incomplete."""
    host = next((h.split(":", 1)[1].strip() for h in headers if h.lower().startswith("host:")), "")
    # Proxy-style evidence carries an absolute-form target (`GET https://host/path`); using it
    # verbatim avoids producing `https://hosthttps://host/path`.
    if path.lower().startswith(("http://", "https://")):
        url = path
    else:
        if not host:
            raise SystemExit("request.txt has no Host header - cannot reconstruct the URL")
        url = f"{scheme}://{host}{path}"
    parts = ["curl", "-sS", "-i", "-X", method, "--max-time", "30"]
    for header in headers:
        if header.lower().startswith("content-length:"):
            continue                            # curl recomputes it
        parts += ["-H", shlex.quote(header)]
    if body:
        parts += ["--data-binary", shlex.quote(body)]
    parts.append(shlex.quote(url))
    return " ".join(parts)


def display_command(curl):
    """How the replay would be invoked, for --dry-run and the evidence README."""
    if os.name == "nt":
        return ("powershell -NoProfile -ExecutionPolicy Bypass -File scripts\\kx.ps1 "
                + json.dumps(curl))
    return f"scripts/kx.sh {shlex.quote(curl)}"


def kx_invocation(curl, slug=None):
    """argv that runs the curl line through the wrapper (never straight to the target)."""
    if os.name == "nt":
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(ROOT / "scripts" / "kx.ps1"), curl]
    return ["bash", str(ROOT / "scripts" / "kx.sh"), curl]


def kx_env(slug):
    """kx resolves the engagement itself; with more than one on disk it needs the slug."""
    env = dict(os.environ)
    env["KRATOS_ENGAGEMENT"] = slug
    return env


def cmd_list(eng):
    _, data = load_findings(eng)
    rows = data.get("findings", [])
    if not rows:
        print("no findings recorded")
        return 0
    print(f"{'id':6} {'status':8} {'severity':13} {'last verdict':14} title")
    for entry in rows:
        retests = entry.get("retests") or []
        last = retests[-1].get("verdict") if retests else "-"
        kind = " [chain]" if str(entry.get("kind") or "") == "chain" else ""
        broken = f" (broken at {entry.get('broken_at')})" if entry.get("broken_at") else ""
        print(f"{str(entry.get('id')):6} {str(entry.get('status') or '-'):8} "
              f"{str(entry.get('severity') or '-'):13} {str(last):14} "
              f"{entry.get('title')}{kind}{broken}")
    return 0


HTTP_STATUS = re.compile(r"^HTTP/[\d.]+\s+(\d{3})", re.M)

# 2.4 Replay safety gate: what a replay may and may not be.
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
WRITE_CLASSES = ("vuln-", "exploit-chain")


def check_replay_safety(method, path, headers, body, klass, command=None):
    """Return a list of safety violations for a replay (empty = allowed)."""
    problems = []
    m = (method or "").upper()
    if m not in SAFE_METHODS | WRITE_METHODS:
        problems.append(f"method '{method}' is not in the replay allowlist")
    elif m in WRITE_METHODS and not (str(klass or "").lower().startswith(WRITE_CLASSES[0])
                                     or str(klass or "").lower() == WRITE_CLASSES[1]):
        problems.append(f"write method {m} refused for class '{klass or 'unknown'}' "
                        f"(only vuln-* / exploit-chain findings replay writes)")

    p = path or ""
    if any(c in p for c in "\r\n\x00"):
        problems.append("request path contains control characters")
    if any(c in p for c in ";`|") or "$(" in p:
        problems.append("request path contains shell metacharacters")

    for h in headers or []:
        name, sep, val = h.partition(":")
        if not sep or not re.match(r"^[A-Za-z0-9-]+$", name.strip()):
            problems.append(f"header name is not an HTTP token: {name[:30]!r}")
        if "\r" in val or "\n" in val:
            problems.append("header value contains CR/LF")

    if command is not None:
        if any(c in command for c in "\r\n"):
            problems.append("replay command contains a newline")
        try:
            toks = shlex.split(command)
        except ValueError:
            toks = []
            problems.append("replay command is not shlex-parseable")
        if toks and toks[0] != "curl":
            problems.append("replay command must start with curl")
        for i, t in enumerate(toks):
            if t in ("-o", "--output") and i + 1 < len(toks):
                dest = toks[i + 1]
                if not (dest.startswith("/tmp/") or dest == "-"):
                    problems.append(f"write outside /tmp refused: {dest}")
            if t in ("-O", "--remote-name", "-T", "--upload-file"):
                problems.append(f"option {t} refused in a replay")
    return problems


def cmd_safety(eng, args):
    """CLI view of the gate, for tests and for checking a command before replay."""
    problems = check_replay_safety(
        method=(args.method or "GET"), path=args.path or "", headers=[],
        body="", klass=args.klass or "vuln-generic", command=args.replay_command or "")
    if problems:
        print("UNSAFE: replay safety gate refused:")
        for pr in problems:
            print("  -", pr)
        return 1
    print("SAFE: replay passes the safety gate")
    return 0


def status_in(text):
    """The first status code in an HTTP transcript, or None when there is none."""
    m = HTTP_STATUS.search(text or "")
    return m.group(1) if m else None


def recorded_status(eng, evidence):
    """The status the evidence package recorded, when a response.txt is present."""
    for name in ("response.txt", "response-body.txt"):
        path = eng / evidence / name
        if path.is_file():
            return status_in(path.read_text(encoding="utf-8", errors="replace"))
    return None


def replay_chain(eng, path, data, entry, args):
    """Replay a chain's links in order and stop at the first one that no longer reproduces.

    A chain has no request of its own: each link keeps its evidence with its member finding. A link
    is judged broken when its member is gone, its saved request is missing, `kx` refuses to issue it,
    or the replayed status differs from the one the evidence recorded. That last check is mechanical,
    not a verdict -- only `record` decides reproduction.
    """
    cid = entry.get("id")
    members = [str(m) for m in (entry.get("members") or [])]
    if not members:
        raise SystemExit(f"{cid} has no members recorded - run `kratos-state.py build` first")
    print(f"replaying {cid}: {len(members)} link(s)")

    broken_at = None
    for i, mid in enumerate(members, 1):
        member = next((e for e in data.get("findings", []) if str(e.get("id")) == mid), None)
        if member is None:
            print(f"  link {i}/{len(members)} {mid}: not in findings.json - chain is broken here")
            broken_at = mid
            break
        evidence = member.get("evidence") or ""
        req_path = (eng / evidence / "request.txt").resolve() if evidence else None
        if req_path is None or not req_path.is_file():
            print(f"  link {i}/{len(members)} {mid}: no saved request.txt - cannot replay")
            broken_at = mid
            break

        method, path_, headers, body = parse_request(
            req_path.read_text(encoding="utf-8-sig", errors="replace"))
        curl = build_curl(eng, method, path_, headers, body, args.scheme)
        problems = check_replay_safety(method, path_, headers, body, member.get("class"), curl)
        if problems:
            print(f"  link {i}/{len(members)} {mid}: REFUSED by replay safety gate")
            for pr in problems:
                print(f"    - {pr}")
            broken_at = mid
            break
        if args.dry_run:
            print(f"  link {i}/{len(members)} {mid}: {display_command(curl)}")
            continue

        print(f"  link {i}/{len(members)} {mid}: {method} {path_}")
        proc = subprocess.run(kx_invocation(curl), cwd=str(ROOT), capture_output=True, text=True,
                              env=kx_env(eng.name))
        if proc.returncode != 0:
            print(f"    kx exit={proc.returncode} (refusal, not a retest result)")
            print("   " + (proc.stdout or proc.stderr or "").strip()[:400])
            broken_at = mid
            break

        out = (proc.stdout or "") + (proc.stderr or "")
        prefix = "retest-patched-" if args.patched_build else "retest-"
        dest = req_path.parent / f"{prefix}{stamp()}-{i}.txt"
        dest.write_text(out, encoding="utf-8", newline="\n")
        before = recorded_status(eng, evidence)
        after = status_in(out)
        print(f"    status {before or '?'} -> {after or '?'}   saved {dest.relative_to(eng)}")
        if before and after and before != after:
            print(f"    behaviour changed at {mid}: the recorded status no longer reproduces")
            broken_at = mid
            break

    if args.dry_run:
        print("dry run: nothing was sent")
        return 0

    entry["broken_at"] = broken_at
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if broken_at:
        print(f"chain {cid} broken at {broken_at}; recorded in findings.json")
        print(f"re-score the entry, then record a verdict with: record --finding {cid} "
              f"--verdict fixed --broken-at {broken_at}")
        return 0
    print(f"all {len(members)} link(s) replayed with the recorded behaviour; severity is unchanged "
          f"until `record`")
    return 0


def cmd_replay(eng, args):
    path, data = load_findings(eng)
    entry = find_entry(data, args.finding)
    if str(entry.get("kind") or "") == "chain" or entry.get("members"):
        return replay_chain(eng, path, data, entry, args)

    evidence = entry.get("evidence") or ""
    if not evidence:
        raise SystemExit(f"{entry.get('id')} has no evidence package recorded - cannot replay")
    req_path = (eng / evidence / "request.txt").resolve()
    if not req_path.is_file():
        raise SystemExit(f"missing {req_path.relative_to(eng)} - replay needs a saved request")

    method, path, headers, body = parse_request(req_path.read_text(encoding="utf-8-sig", errors="replace"))
    curl = build_curl(eng, method, path, headers, body, args.scheme)
    problems = check_replay_safety(method, path, headers, body, entry.get("class"), curl)
    if problems:
        print("REFUSED: replay safety gate:")
        for pr in problems:
            print("  -", pr)
        return 1

    if args.dry_run:
        print(display_command(curl))
        return 0

    print(f"replaying {entry.get('id')}: {method} {path}")
    proc = subprocess.run(kx_invocation(curl), cwd=str(ROOT), capture_output=True, text=True,
                          env=kx_env(eng.name))
    if proc.returncode not in (0,):
        # kx refusals (scope/egress/budget) are not retest results
        print(f"kx exit={proc.returncode}")
        print((proc.stdout or "").strip()[:800])
        print((proc.stderr or "").strip()[:800])
        return proc.returncode

    out = (proc.stdout or "") + (proc.stderr or "")
    label = ("retest-patched-" if args.patched_build else "retest-") + stamp() + ".txt"
    dest = req_path.parent / label
    dest.write_text(out, encoding="utf-8", newline="\n")
    print(f"response saved: {dest.relative_to(eng)}"
          + (f" (patched build: {args.patched_build})" if args.patched_build else ""))
    suffix = " --patched-build <label>" if args.patched_build else ""
    print(f"record a verdict with: record --finding {entry.get('id')} "
          f"--verdict reproduced|fixed|inconclusive{suffix}")
    return 0


def cmd_record(eng, args):
    path, data = load_findings(eng)
    entry = find_entry(data, args.finding)
    verdict = args.verdict.lower()
    if verdict not in VERDICTS:
        raise SystemExit("verdict must be reproduced|fixed|inconclusive")
    evidence = args.evidence or entry.get("evidence") or ""
    if evidence and not (eng / evidence).exists():
        if entry.get("members"):
            # a chain's impact artifact lives under evidence/chain-<id>/ once it is assembled; a
            # retest verdict is not blocked by its absence, but the gap is stated.
            print(f"note: {evidence} does not exist yet - the chain has no narrative package")
        else:
            raise SystemExit(f"evidence path does not exist: {evidence}")

    entry.setdefault("retests", [])
    if not isinstance(entry.get("retests"), list):
        # a hand-edited findings.json may carry `"retests": null`
        entry["retests"] = []

    if args.broken_at:
        members = [str(m) for m in (entry.get("members") or [])]
        if args.broken_at not in members:
            raise SystemExit(f"{args.broken_at} is not a member of {entry.get('id')} "
                             f"(members: {', '.join(members) or 'none'})")
        entry["broken_at"] = args.broken_at
    elif verdict == "reproduced":
        # every link reproduced again: the chain is whole, and a stale break would contradict that
        entry.pop("broken_at", None)

    item = {"ts": now(), "verdict": verdict, "evidence": evidence, "note": args.note or ""}
    if args.patched_build:
        item["patched_build"] = args.patched_build
    entry["retests"].append(item)
    new_status = VERDICTS[verdict]
    if new_status:
        entry["status"] = new_status

    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    log = eng / "retests.md"
    line = (f"- {now()} `{entry.get('id')}` **{verdict}** -> status `{entry.get('status')}`"
            f"{' — broken at ' + args.broken_at if args.broken_at else ''}"
            f"{' — patched build ' + args.patched_build if args.patched_build else ''}"
            f"{' — ' + args.note if args.note else ''}"
            f"{' (' + evidence + ')' if evidence else ''}\n")
    if not log.is_file():
        log.write_text("# Retest log\n\n", encoding="utf-8")
    with log.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)
    print(f"recorded {entry.get('id')} {verdict}; status={entry.get('status')}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Replay a finding and record the verdict")
    ap.add_argument("command", choices=["list", "replay", "record", "safety"])
    ap.add_argument("--engagement", default=None)
    ap.add_argument("--finding", default=None)
    ap.add_argument("--verdict", default=None)
    ap.add_argument("--evidence", default=None)
    ap.add_argument("--note", default=None)
    ap.add_argument("--broken-at", default=None,
                    help="chain retest: the member id that no longer reproduces")
    ap.add_argument("--scheme", default="https")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--patched-build", default=None,
                    help="patched-build retest: label the fixed version; replay writes retest-patched-*.txt "
                         "and record stores the label (original evidence is never overwritten)")
    # replay safety gate (`safety` subcommand)
    ap.add_argument("--method", default=None)
    ap.add_argument("--path", default=None)
    ap.add_argument("--class", dest="klass", default=None)
    ap.add_argument("--replay-command", dest="replay_command", default=None)
    args = ap.parse_args()

    eng = ENGAGEMENTS / engagement_slug(args.engagement)
    if not eng.is_dir():
        raise SystemExit(f"engagement not found: {eng}")

    if args.command == "list":
        return cmd_list(eng)
    if args.command == "safety":
        return cmd_safety(eng, args)
    if not args.finding:
        raise SystemExit(f"{args.command} requires --finding")
    if args.command == "replay":
        return cmd_replay(eng, args)
    if not args.verdict:
        raise SystemExit("record requires --verdict")
    return cmd_record(eng, args)


if __name__ == "__main__":
    sys.exit(main())
