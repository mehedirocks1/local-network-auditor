"""Advanced Network Asset Intelligence (module asset-intelligence).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='asset-intelligence',
    name='Advanced Network Asset Intelligence',
    weight=6,
    checks=(
        Check(key='inventory', label='Asset inventory complete', severity='critical', fix='Discover all devices'),
        Check(key='unknown', label='Unknown devices identified', severity='high', fix='Identify/quarantine unknown'),
    ),
)
