"""Shared types for every Sentinel module.

Each module lives in its own file under ``auditor_modules/`` and exposes a
single ``MODULE`` constant built from these types.  To add or edit a module,
edit only that module's file; the registry in ``auditor_modules/__init__.py``
picks it up.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Check:
    """One auditable control inside a module."""

    key: str        # stable id, used in answers as "<module-id>.<key>"
    label: str      # human-readable control name
    severity: str   # critical | high | medium | low
    fix: str        # remediation shown in findings / roadmap

    def to_dict(self):
        return {"key": self.key, "label": self.label,
                "severity": self.severity, "fix": self.fix}


@dataclass(frozen=True)
class ModuleDef:
    """Definition of one Sentinel module (one file per module)."""

    id: str         # stable slug, e.g. "mikrotik-auditor"
    name: str       # display name
    weight: int     # share of the 100-point overall score
    checks: tuple   # tuple[Check, ...]

    def to_dict(self):
        return {"id": self.id, "name": self.name, "weight": self.weight,
                "checks": [c.to_dict() for c in self.checks]}
