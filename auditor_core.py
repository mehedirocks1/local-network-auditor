"""Core audit engine: scoring, findings and remediation roadmap.

This package is deliberately separate from ``auditor_modules/`` — modules
only *declare* checks (one file per module); everything that *evaluates*
answers lives here, so scoring rules change in exactly one place.
"""
from auditor_modules import MODULES

SEVERITY_WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3}
# Backwards-compatible alias (pre-refactor name).
SEV = SEVERITY_WEIGHTS


def _status(value, weight):
    """Map an answer value to (status, points_earned, verified)."""
    if value in ("pass", "yes", True):
        return "PASS", weight, True
    if value in ("partial", "warning"):
        return "WARNING", weight // 2, True
    if value in ("na", "not_applicable"):
        return "NOT APPLICABLE", weight, True
    if value in ("fail", "no", False):
        return "FAIL", 0, True
    # Anything else (missing/unknown) is NOT VERIFIED and never counts safe.
    return "NOT VERIFIED", 0, False


def audit(answers=None):
    """Score ``answers`` against every module's checks.

    Answers are keyed ``"<module-id>.<check-key>"`` (a bare check key also
    works).  Returns overall score/rating, audit coverage, per-module
    scores, findings sorted by severity, and a 7/30/90-day roadmap.
    """
    answers = answers or {}
    findings, modules = [], []
    total_weight = sum(m["weight"] for m in MODULES)
    earned = verified = total_checks = 0
    for m in MODULES:
        points = max_points = 0
        for c in m["checks"]:
            total_checks += 1
            weight = SEVERITY_WEIGHTS[c["severity"]]
            max_points += weight
            value = answers.get(f"{m['id']}.{c['key']}",
                                answers.get(c["key"], "not_verified"))
            status, earned_points, is_verified = _status(value, weight)
            points += earned_points
            verified += 1 if is_verified else 0
            if status in ("FAIL", "WARNING", "NOT VERIFIED"):
                findings.append({
                    "module": m["id"], "module_name": m["name"],
                    "check": c["label"], "severity": c["severity"],
                    "status": status, "fix": c["fix"],
                })
        score = round(100 * points / max_points) if max_points else 100
        earned += m["weight"] * score / 100
        modules.append({"id": m["id"], "name": m["name"],
                        "weight": m["weight"], "score": score})
    overall = round(100 * earned / total_weight)
    rating = ("Excellent" if overall >= 95 else "Strong" if overall >= 85
              else "Moderate" if overall >= 70 else "High Risk"
              if overall >= 50 else "Critical")
    findings.sort(key=lambda x: -SEVERITY_WEIGHTS[x["severity"]])
    return {
        "overall_score": overall,
        "rating": rating,
        "audit_coverage": round(100 * verified / total_checks),
        "modules": modules,
        "findings": findings,
        "critical_findings": sum(
            1 for f in findings
            if f["severity"] == "critical" and f["status"] == "FAIL"),
        "remediation_roadmap": {
            "7_days": [f["fix"] for f in findings
                       if f["severity"] == "critical"][:10],
            "30_days": [f["fix"] for f in findings
                        if f["severity"] == "high"][:10],
            "90_days": [f["fix"] for f in findings
                        if f["severity"] in ("medium", "low")][:10],
        },
    }


# Demo answers: deterministic mix of pass/fail across every module.
DEMO = {f"{m['id']}.{c['key']}": ("pass" if i % 3 else "fail")
        for m in MODULES for i, c in enumerate(m["checks"])}
