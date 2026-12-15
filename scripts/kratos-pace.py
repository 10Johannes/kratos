#!/usr/bin/env python3
"""kratos-pace -- the per-host governor (token bucket + in-flight caps + jitter + backoff).

The kx aggression guard clamps scanner flags on one command; this bounds what *several* commands
(or processes) can do to one host together. State lives in .pentest/guard/<slug>/noise.json (next
to the approved scope, not mounted into kratos-tools).

Profiles (rps per host / burst / in-flight per host / global in-flight / jitter / max backoff):

  stealth     1    2    1    2    0.5   60s
  balanced    5   10    2    2->8    0.3   30s
  aggressive 20   40    4   16    0.1   10s
  elevated  200  400   32  128    0.1   10s     (client-authorised impact envelope)
  maximum   400  800   64  256    0.05  10s

Commands:
  wait     --engagement S --host H --profile P [--timeout 120]
  release  --engagement S --host H
  backoff  --engagement S --host H [--retry-after <sec|HTTP-date>] [--seconds N] [--profile P]
  snapshot --engagement S
Exit: 0 ok, 1 timeout/usage
"""
import argparse
import email.utils
import json
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PROFILES = {
    "stealth":    {"rps": 1.0,   "burst": 2,   "inflight": 1,  "global": 2,   "jitter": 0.5, "max_backoff": 60.0},
    "balanced":   {"rps": 5.0,   "burst": 10,  "inflight": 2,  "global": 8,   "jitter": 0.3, "max_backoff": 30.0},
    "aggressive": {"rps": 20.0,  "burst": 40,  "inflight": 4,  "global": 16,  "jitter": 0.1, "max_backoff": 10.0},
    "elevated":   {"rps": 200.0, "burst": 400, "inflight": 32, "global": 128, "jitter": 0.1, "max_backoff": 10.0},
    "maximum":    {"rps": 400.0, "burst": 800, "inflight": 64, "global": 256, "jitter": 0.05, "max_backoff": 10.0},
}


def resolve(root, slug):
    slug = slug or os.environ.get("KRATOS_ENGAGEMENT")
    if not slug:
        base = root / ".pentest" / "engagement"
        dirs = [p.name for p in base.iterdir() if p.is_dir()] if base.is_dir() else []
        if len(dirs) != 1:
            sys.exit("pass --engagement <slug> (found %d engagements)" % len(dirs))
        slug = dirs[0]
    return slug, root / ".pentest" / "guard" / slug / "noise.json"


class Locked:
    """A directory-backed mutex (atomic mkdir on every platform) around the state file."""

    def __init__(self, path, timeout=10.0):
        self.lock = Path(str(path) + ".lock")
        self.timeout = timeout

    def __enter__(self):
        self.lock.parent.mkdir(parents=True, exist_ok=True)
        end = time.time() + self.timeout
        while True:
            try:
                os.mkdir(self.lock)
                return self
            except FileExistsError:
                if time.time() > end:
                    try:
                        os.rmdir(self.lock)  # stale lock from a crashed run
                    except OSError:
                        pass
                    end = time.time() + 2.0
                time.sleep(0.02)
            except OSError:
                return self  # best effort if the lock cannot be created

    def __exit__(self, *exc):
        try:
            os.rmdir(self.lock)
        except OSError:
            pass


def load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {"hosts": {}, "minute": 0}


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def host_state(data, host, p, now):
    h = data["hosts"].setdefault(host, {
        "tokens": float(p["burst"]), "last": now, "inflight": 0, "not_before": 0.0,
        "rpm": 0, "peak_rpm": 0, "peak_inflight": 0, "minute": int(now // 60), "backoffs": 0,
    })
    # refill
    elapsed = max(0.0, now - float(h.get("last") or now))
    h["tokens"] = min(float(p["burst"]), float(h.get("tokens", p["burst"])) + elapsed * p["rps"])
    h["last"] = now
    return h


def count_request(data, h, now):
    minute = int(now // 60)
    if h.get("minute") != minute:
        h["peak_rpm"] = max(int(h.get("peak_rpm", 0)), int(h.get("rpm", 0)))
        h["minute"] = minute
        h["rpm"] = 0
    h["rpm"] = int(h.get("rpm", 0)) + 1
    data["minute"] = minute


def cmd_wait(args):
    _, path = resolve(args.root, args.engagement)
    p = PROFILES.get(args.profile, PROFILES["balanced"])
    host = args.host.strip().lower()
    if not host:
        return 0
    deadline = time.time() + args.timeout
    while True:
        sleep_for = None
        with Locked(path):
            data = load(path)
            now = time.time()
            h = host_state(data, host, p, now)
            global_inflight = sum(int(x.get("inflight", 0)) for x in data["hosts"].values())
            wait_for = 0.0
            if float(h.get("not_before") or 0) > now:
                wait_for = max(wait_for, float(h["not_before"]) - now)
            if float(h["tokens"]) < 1.0:
                wait_for = max(wait_for, (1.0 - float(h["tokens"])) / p["rps"])
            if int(h.get("inflight", 0)) >= p["inflight"] or global_inflight >= p["global"]:
                wait_for = max(wait_for, 0.1)
            if wait_for <= 0:
                h["tokens"] = float(h["tokens"]) - 1.0
                h["inflight"] = int(h.get("inflight", 0)) + 1
                h["peak_inflight"] = max(int(h.get("peak_inflight", 0)), h["inflight"])
                count_request(data, h, now)
                save(path, data)
                print(f"pace: {host} acquired (inflight {h['inflight']}/{p['inflight']})", file=sys.stderr)
                jitter = random.uniform(0, min(p["jitter"] / p["rps"], 0.25))
                if jitter > 0:
                    time.sleep(jitter)
                return 0
            sleep_for = min(max(wait_for, 0.01), 0.5)
        if time.time() >= deadline:
            print(f"REFUSED: pacing timeout for host '{host}' (busy or backed off)", file=sys.stderr)
            return 1
        time.sleep(sleep_for)


def cmd_release(args):
    _, path = resolve(args.root, args.engagement)
    host = args.host.strip().lower()
    if not host:
        return 0
    with Locked(path):
        data = load(path)
        h = data.get("hosts", {}).get(host)
        if h:
            h["inflight"] = max(0, int(h.get("inflight", 0)) - 1)
            save(path, data)
    return 0


def parse_retry(value):
    if value is None or value == "":
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
    except Exception:
        return None


def cmd_backoff(args):
    _, path = resolve(args.root, args.engagement)
    host = args.host.strip().lower()
    p = PROFILES.get(args.profile, PROFILES["balanced"])
    delay = None
    if args.seconds is not None:
        delay = max(0.0, float(args.seconds))
    elif args.retry_after is not None:
        delay = parse_retry(args.retry_after)
        if delay is None:
            print("unparseable Retry-After", file=sys.stderr)
            return 1
    if delay is None:
        print("give --retry-after <sec|HTTP-date> or --seconds N", file=sys.stderr)
        return 1
    capped = min(delay, p["max_backoff"])
    with Locked(path):
        data = load(path)
        now = time.time()
        h = host_state(data, host, p, now)
        h["not_before"] = max(float(h.get("not_before") or 0), now + capped)
        h["backoffs"] = int(h.get("backoffs", 0)) + 1
        save(path, data)
    print(f"pace: {host} backed off {capped:.1f}s (requested {delay:.1f}s, cap {p['max_backoff']:.0f}s)",
          file=sys.stderr)
    return 0


def cmd_dupe(args):
    _, path = resolve(args.root, args.engagement)
    host = args.host.strip().lower()
    if not host:
        return 0
    p = PROFILES.get(args.profile or "balanced", PROFILES["balanced"])
    with Locked(path):
        data = load(path)
        h = host_state(data, host, p, time.time())
        h["dupes"] = int(h.get("dupes", 0)) + 1
        save(path, data)
    return 0


def cmd_snapshot(args):
    slug, path = resolve(args.root, args.engagement)
    data = load(path)
    out = {"engagement": slug, "hosts": []}
    for host, h in sorted(data.get("hosts", {}).items()):
        out["hosts"].append({
            "host": host, "rpm": h.get("rpm", 0), "peak_rpm": h.get("peak_rpm", 0),
            "inflight": h.get("inflight", 0), "peak_inflight": h.get("peak_inflight", 0),
            "backoffs": h.get("backoffs", 0), "duplicates_avoided": h.get("dupes", 0),
        })
    print(json.dumps(out, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Per-host pacing governor for Kratos.")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("wait", "release", "backoff", "snapshot", "dupe"):
        p = sub.add_parser(name)
        p.add_argument("--engagement", "-e")
        p.add_argument("--root", type=Path, default=ROOT)
        if name in ("wait", "release", "backoff", "dupe"):
            p.add_argument("--host", required=True)
        if name in ("wait", "backoff", "dupe"):
            p.add_argument("--profile", default="balanced")
        if name == "wait":
            p.add_argument("--timeout", type=float, default=120.0)
        if name == "backoff":
            p.add_argument("--retry-after")
            p.add_argument("--seconds", type=float)
    args = ap.parse_args()
    return {"wait": cmd_wait, "release": cmd_release, "backoff": cmd_backoff,
            "snapshot": cmd_snapshot, "dupe": cmd_dupe}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
