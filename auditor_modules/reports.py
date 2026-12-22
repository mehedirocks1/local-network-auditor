"""Final Security Audit Report (module reports).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='reports',
    name='Final Security Audit Report',
    weight=3,
    checks=(
        Check(key='exec-report', label='Executive report', severity='medium', fix='PDF/HTML'),
        Check(key='tech-report', label='Technical report', severity='medium', fix='Evidence'),
        Check(key='remediation', label='Remediation plan', severity='high', fix='7/30/90 plan'),
    ),
)
