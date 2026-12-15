#!/usr/bin/env python3
"""Tests for the argv-aware command classifier (scripts/cmdclass.py).

The first block is the bypass set that the old regex missed; the second is the regression set that
the regex over-matched or that must stay exploit-class.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cmdclass  # noqa: E402

CASES = [
    # the documented bypasses the raw regex missed
    ("rm -rf /tmp/x", "destructive"),
    ("/bin/rm -rf /tmp/x", "destructive"),
    ("rm${IFS}-rf /tmp/x", "destructive"),
    ("$(echo rm) -rf /tmp/x", "destructive"),
    ("env rm -rf /tmp/x", "destructive"),
    ("find . -delete", "destructive"),
    ("git clean -fdx", "destructive"),
    ("bash -c 'rm -rf /tmp/x'", "destructive"),
    ("sh -lc \"xargs rm -rf\"", "destructive"),
    ("find . -exec rm -f {} ;", "destructive"),
    # state-changing and irreversible
    ("curl -X DELETE https://example.com/api/x", "destructive"),
    ("curl --request PUT https://example.com/api/x", "destructive"),
    ("sqlmap -u http://x --dump", "destructive"),
    ("python -c 'pass' DROP TABLE users", "destructive"),
    ("mkfs.ext4 /dev/sda1", "irreversible"),
    ("dd if=/dev/zero of=/dev/sda", "irreversible"),
    ("shred -u secret.txt", "irreversible"),
    ("terraform destroy -auto-approve", "irreversible"),
    ("vssadmin delete shadows /all", "irreversible"),
    # must stay exploit-class (no false positives)
    ("nmap -Pn example.com", "exploit"),
    ("git status", "exploit"),
    ("curl -s https://example.com/", "exploit"),
    ("curl -X POST https://example.com/login -d 'a=1'", "exploit"),
    ("ffuf -u https://example.com -w /opt/wordlists/common.txt -rate 40", "exploit"),
    ("echo hi", "exploit"),
    ("grep -r 'rm -rf' /tmp/logs", "exploit"),
    ("cat /etc/hostname", "exploit"),
]


def main():
    failed = 0
    for cmd, want in CASES:
        got = cmdclass.classify(cmd)
        if got != want:
            failed += 1
            print(f"FAIL  {cmd!r} -> {got} (want {want})")
    if failed:
        print(f"{failed}/{len(CASES)} failed")
        return 1
    print(f"OK  {len(CASES)} cmdclass cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
