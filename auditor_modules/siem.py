"""SIEM (module siem).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='siem',
    name='SIEM',
    weight=4,
    checks=(
        Check(key='log-sources', label='Log sources central', severity='high', fix='Syslog all'),
        Check(key='correlation', label='Correlation rules', severity='medium', fix='Use cases'),
        Check(key='retention', label='Log retention', severity='medium', fix='90d+ retention'),
    ),
)
