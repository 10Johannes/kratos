#!/usr/bin/env python3
"""kratos_criticality -- the criticality gate.

A severity claim must carry the artifact that earns it. `_meta/exploit-chains` Phase 5 states the
rule (the Critical gate and the downgrade triggers); this module is the mechanical check the report
and the state build share, so the rule stops being doctrine.

Design notes that matter:

- **Critical** is gated, **High** only warns. A confirmed IDOR read is legitimately High with no
  `impact.*`, and gating it would turn the check into noise an operator learns to ignore.
- **E0-negative is never gated.** A probe that established absence is a closed question, not a claim.
- **Nothing auto-demotes.** The report states the gap; the operator edits the heading, because
  `kratos-state.py` takes severity from the heading on every rebuild.
- **The self-only test reads title/class/notes only**, never the body, so a passing mention of
  "self-XSS" in a chain narrative cannot demote a real finding.

Pure functions, stdlib only, no I/O beyond the engagement directory it is handed.
"""
import re

# Gated: a claim at this severity needs an artifact on disk.
GATED = {"critical"}
# Warned: stated in the report, never a failure.
WARNED = {"high"}

# Impact that lands only on the tester is not a finding at High or above.
SELF_ONLY = (
    re.compile(r"\bself[- ]xss\b", re.I),
    re.compile(r"\bown[- ]account\b", re.I),
    re.compile(r"\bown[- ]object\b", re.I),
    re.compile(r"\bown[- ]user\b", re.I),
    re.compile(r"\bself[- ]only\b", re.I),
    re.compile(r"\btest account only\b", re.I),
    re.compile(r"\bonly the tester'?s own\b", re.I),
)

# Artifact file names an entry may carry in its evidence directory. The E3 artifact for a chain is
# `impact.*`; the non-exfiltrating stand-ins keep the same name so one check covers both.
ARTIFACT_GLOB = "impact.*"


def severity_of(entry):
    return str(entry.get("severity") or "").strip().lower()


def missing_artifact(entry, engagement):
    """Return a human-readable reason when the entry's claim is unbacked, else None."""
    sev = severity_of(entry)
    if sev not in GATED and sev not in WARNED:
        return None

    if str(entry.get("rung") or "").strip().lower() in ("e0", "e0-negative"):
        return None

    ev = entry.get("evidence")
    if not ev:
        return "no Evidence: path"

    d = engagement / str(ev)
    if not d.is_dir():
        return f"evidence directory missing: {ev}"

    artifacts = [p for p in d.glob(ARTIFACT_GLOB)
                 if p.is_file() and p.stat().st_size > 0]
    if sev in GATED and not artifacts:
        return f"Critical with no non-empty {ARTIFACT_GLOB} in {ev}"

    if not artifacts:
        rung = str(entry.get("rung") or "").strip().upper()
        if str(entry.get("kind") or "").lower() == "chain" and rung == "E2":
            return f"chain claims Rung: E2 with no {ARTIFACT_GLOB} in {ev} (ceiling High)"
        if sev in WARNED:
            return f"High with no {ARTIFACT_GLOB} in {ev}"

    return None


def self_only_capped(entry):
    """True when a High/Critical entry describes impact that only reaches the tester."""
    if severity_of(entry) not in GATED and severity_of(entry) not in WARNED:
        return False
    text = " ".join(str(entry.get(k) or "") for k in ("title", "class", "notes"))
    return any(rx.search(text) for rx in SELF_ONLY)


def annotate(entry, engagement):
    """Attach the two fields `kratos-report.py` renders. Mutates and returns the entry."""
    reason = missing_artifact(entry, engagement)
    if reason:
        entry["artifact_missing"] = reason
    else:
        entry.pop("artifact_missing", None)
    if self_only_capped(entry):
        entry["self_only"] = True
    else:
        entry.pop("self_only", None)
    return entry


def summarise(entries):
    """Return (gated_missing, warned_missing, capped) for a list of entries."""
    gated, warned, capped = [], [], []
    for e in entries:
        reason = e.get("artifact_missing")
        if reason:
            (gated if severity_of(e) in GATED else warned).append((e, reason))
        if e.get("self_only"):
            capped.append(e)
    return gated, warned, capped
