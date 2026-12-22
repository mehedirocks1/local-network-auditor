"""Automated Incident Response (module incident-response).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='incident-response',
    name='Automated Incident Response',
    weight=3,
    checks=(
        Check(key='ir-plan', label='IR plan tested', severity='high', fix='Tabletop'),
        Check(key='modes', label='Response modes defined', severity='medium', fix='Monitor to Emergency'),
        Check(key='quarantine', label='Quarantine procedure', severity='high', fix='Approval workflow'),
    ),
)
