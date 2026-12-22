"""Auto-check collectors registry (v8).

One file per input group. The wizard asks for exactly these inputs,
runs the collector, and only then builds the report. A group the
auditor skips stays NOT VERIFIED — never counted safe.
"""
from . import endpoint, identity, siem, cctv, backup_nas, wifi
from .base import strip_secrets
from .guides import GUIDES, GUIDE_ORDER, guide_for, guide_text

COLLECTORS = {
    "endpoint": endpoint.collect,
    "identity": identity.collect,
    "siem": siem.collect,
    "cctv": cctv.collect,
    "backup": backup_nas.collect,
    "wifi": wifi.collect,
}

INPUT_GROUPS = [endpoint.GROUP, identity.GROUP, siem.GROUP, cctv.GROUP,
                backup_nas.GROUP, wifi.GROUP]
# v8.1: every input group carries its step-by-step preparation guide
# (Bengali+English) so the wizard shows exactly how to complete it.
for _g in INPUT_GROUPS:
    _g["guide"] = guide_for(_g["id"])


def run_auto_checks(inputs=None, devices=None, skip=None, hooks=None):
    """Run every input group (or mark skipped) and merge evidence.

    inputs: {group_id: {field: value}} — secrets memory-only, stripped
    from the returned structure. hooks: test injection per group.
    """
    inputs = inputs or {}
    skip = set(skip or [])
    hooks = hooks or {}
    groups, answers, sentinel = [], {}, {}
    for meta in INPUT_GROUPS:
        gid = meta["id"]
        if gid in skip:
            groups.append({"id": gid, "title": meta["title"],
                           "status": "skipped", "findings": [],
                           "checked": [],
                           "needs_enabling": ["Skipped by auditor — "
                                              "items stay NOT VERIFIED."],
                           "answers": {}, "sentinel_answers": {},
                           "detail": {}, "unlocks": meta["unlocks"]})
            continue
        try:
            res = COLLECTORS[gid](inputs.get(gid) or {}, devices,
                                  **hooks.get(gid, {}))
        except Exception as e:  # a collector must never kill the audit
            res = {"id": gid, "title": meta["title"], "status": "not_verified",
                   "findings": [f"auto-check failed: {type(e).__name__}"],
                   "checked": [], "needs_enabling": [],
                   "answers": {}, "sentinel_answers": {}, "detail": {}}
        res["unlocks"] = meta["unlocks"]
        groups.append(res)
        answers.update(res.get("answers") or {})
        sentinel.update(res.get("sentinel_answers") or {})
    done = [g["id"] for g in groups
            if g["status"] in ("checked", "partial", "skipped")]
    return strip_secrets({
        "groups": groups,
        "answers": answers,
        "sentinel_answers": sentinel,
        "groups_done": done,
        "groups_total": len(INPUT_GROUPS),
        "gate_complete": len(done) == len(INPUT_GROUPS),
        "auto_verified_controls": sorted(answers),
        "auto_verified_sentinel": sorted(sentinel),
        "note": "Auto-check evidence from inputs the auditor gave. "
                "Credentials were memory-only and are not in this report. "
                "Skipped/unverified items are NOT counted safe.",
    })
