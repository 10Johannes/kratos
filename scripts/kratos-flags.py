#!/usr/bin/env python3
"""kratos-flags -- read the aggression caps from intel/scanner-flags.json.

The wrappers use this so the profile numbers live in one data file instead of being duplicated as
case arms. `shell <profile>` prints KEY=VALUE assignments for bash `eval`; `json <profile>` prints
the profile object.

Usage: python scripts/kratos-flags.py shell|json <profile>
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "json"
    profile = sys.argv[2] if len(sys.argv) > 2 else "balanced"
    try:
        data = json.loads((ROOT / "intel" / "scanner-flags.json").read_text(encoding="utf-8-sig"))
        p = (data.get("profiles") or {}).get(profile)
    except (OSError, json.JSONDecodeError):
        p = None
    if not p:
        print("", file=sys.stderr)
        return 1
    if mode == "shell":
        print(
            f"MAX_RATE={int(p['max_rate'])} MASS_MAX={int(p['mass_max'])} "
            f"THREAD_MAX={int(p['thread_max'])} HYDRA_MAX={int(p['hydra_max'])} "
            f"NUCLEI_MAX={int(p['nuclei_max'])} NMAP_T={int(p['nmap_t'])} "
            f"NMAP_MAX_RATE={int(p['nmap_max_rate'])} CACHE_TTL_S={int(p.get('cache_ttl_s', 30))}"
        )
    else:
        print(json.dumps(p))
    return 0


if __name__ == "__main__":
    sys.exit(main())
