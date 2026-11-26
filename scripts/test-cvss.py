#!/usr/bin/env python3
"""Tests for kratos_cvss against published base scores.

Every anchor below is the score NVD/FIRST publish for that vector, so the formula is judged
against external truth rather than against itself.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kratos_cvss as cvss  # noqa: E402

ANCHORS = [
    # (vector, published base score, why it is a useful anchor)
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "unauthenticated RCE"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "scope change, all high"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3, "reflected XSS / clickjacking class"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "typical stored XSS"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "stored XSS, low privilege"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "information disclosure"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "authenticated RCE"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1, "no availability impact"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "no impact at all"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 3.3, "local information leak"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "local privilege escalation"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, "scope change, low privilege"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9, "high complexity disclosure"),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "v3.0 prefix is accepted"),
    ("cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h", 9.8, "case-insensitive"),
]

INVALID = [
    ("not a vector", "not a CVSS v3.x vector"),
    ("CVSS:3.1/AV:N/AC:L", "missing metric"),
    ("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "invalid value"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P", "temporal"),
]

FIELDS = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N \u2014 4.3", 4.3, None),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N \u2014 4.3 ", 4.3, None),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N 9.8", 4.3, "scores 4.3"),
    ("not applicable (no credential-bearing cross-origin read)", None, None),
    ("n/a", None, None),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", 4.3, "no score stated"),
]

results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))


for vector, expected, why in ANCHORS:
    try:
        got = cvss.base_score(vector)
    except cvss.InvalidVector as exc:
        check(f"{why}: {vector}", False, f"raised {exc}")
        continue
    check(f"{why} ({expected})", abs(got - expected) < 0.001, f"got {got}")

for vector, why in INVALID:
    try:
        cvss.base_score(vector)
        check(f"rejects {why}", False, "no exception")
    except cvss.InvalidVector:
        check(f"rejects {why}", True)

for field, expected_score, expected_problem in FIELDS:
    computed, stated, problem = cvss.check(field)
    score_ok = (expected_score is None) or (computed is not None and abs(computed - expected_score) < 0.001)
    if expected_problem is None:
        problem_ok = problem is None
    else:
        problem_ok = bool(problem) and expected_problem in problem
    check(f"field: {field[:46]}", score_ok and problem_ok,
          f"computed={computed} stated={stated} problem={problem}")

# the real finding from the live engagement must still check out
computed, stated, problem = cvss.check(
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N \u2014 4.3")
check("e-sim-cloud F-01 vector agrees with its stated 4.3", problem is None, str(problem))

failed = [r for r in results if not r[1]]
for name, ok, detail in results:
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if not ok and detail else ""))
print()
print(f"{len(results) - len(failed)} passed, {len(failed)} failed")
sys.exit(1 if failed else 0)
