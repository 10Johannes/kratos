#!/usr/bin/env python3
"""kratos_cvss -- compute and check CVSS v3.1 base scores.

The report states a vector and a number per finding. Until now nothing verified that the number
follows from the vector, so a typo or a copied-in wrong score went straight to the client. This
implements the v3.1 base formula (spec section 7.1) and nothing else: no temporal or environmental
metrics, because those depend on context the toolkit does not have.

Pure functions, stdlib only.
"""
from __future__ import annotations

import math
import re

# Weights from the CVSS v3.1 specification, section 7.4.
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}

REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
VECTOR_RE = re.compile(r"CVSS:3\.[01](?:/[A-Z]{1,2}:[A-Z])+", re.I)
SCORE_RE = re.compile(r"(?<![\d.])(\d{1,2}\.\d)(?![\d.])")


class InvalidVector(ValueError):
    pass


def _roundup(value: float) -> float:
    """Smallest number, to one decimal place, that is >= value (spec section 7.1)."""
    i = int(round(value * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (i // 10000 + 1) / 10.0


def parse(vector: str) -> dict:
    """Metric -> value dict from a base vector; raises InvalidVector."""
    text = (vector or "").strip()
    if not text.upper().startswith("CVSS:3."):
        raise InvalidVector("not a CVSS v3.x vector")
    parts = text.split("/")
    metrics = {}
    for part in parts[1:]:
        if ":" not in part:
            raise InvalidVector(f"malformed metric {part!r}")
        key, _, value = part.partition(":")
        key, value = key.upper(), value.upper()
        if key not in REQUIRED:
            raise InvalidVector(f"unknown metric {key} (temporal/environmental not supported)")
        metrics[key] = value
    missing = [m for m in REQUIRED if m not in metrics]
    if missing:
        raise InvalidVector("missing metric(s): " + ", ".join(missing))
    checks = {
        "AV": AV, "AC": AC, "PR": PR_UNCHANGED, "UI": UI, "C": CIA, "I": CIA, "A": CIA,
    }
    for key, table in checks.items():
        if metrics[key] not in table:
            raise InvalidVector(f"invalid value {metrics[key]!r} for {key}")
    if metrics["S"] not in ("U", "C"):
        raise InvalidVector(f"invalid value {metrics['S']!r} for S")
    return metrics


def base_score(vector: str) -> float:
    """CVSS v3.1 base score for a base vector."""
    m = parse(vector)
    changed = m["S"] == "C"
    iss = 1 - ((1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = (8.22 * AV[m["AV"]] * AC[m["AC"]]
                      * (PR_CHANGED if changed else PR_UNCHANGED)[m["PR"]] * UI[m["UI"]])
    if impact <= 0:
        return 0.0
    raw = min((impact + exploitability) * (1.08 if changed else 1.0), 10.0)
    return _roundup(raw)


def extract_cvss(text: str):
    """(vector, stated_score) from a findings.md `CVSS: <vector> <score>` field.

    Either may be None: informational findings legitimately carry `n/a` or a bare statement.
    """
    if not text:
        return None, None
    vec = VECTOR_RE.search(text)
    rest = text[vec.end():] if vec else text
    score = SCORE_RE.search(rest)
    return (vec.group(0) if vec else None,
            float(score.group(1)) if score else None)


def check(text: str):
    """(computed, stated, problem) for one CVSS field.

    problem is None when there is nothing to check (no vector) or the numbers agree.
    """
    vector, stated = extract_cvss(text)
    if not vector:
        return None, stated, None
    try:
        computed = base_score(vector)
    except InvalidVector as exc:
        return None, stated, f"invalid vector ({exc})"
    if stated is None:
        return computed, None, "vector present but no score stated"
    if abs(computed - stated) > 0.049:
        return computed, stated, f"stated {stated} but the vector scores {computed}"
    return computed, stated, None
