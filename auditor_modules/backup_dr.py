"""Backup & Disaster Recovery Auditor (module backup-dr).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='backup-dr',
    name='Backup & Disaster Recovery Auditor',
    weight=5,
    checks=(
        Check(key='restore-test', label='Restore tested', severity='critical', fix='Test restore'),
        Check(key='immutable', label='Immutable/offline backup', severity='critical', fix='3-2-1-1-0'),
        Check(key='rto-rpo', label='RTO/RPO defined', severity='medium', fix='Define objectives'),
    ),
)
