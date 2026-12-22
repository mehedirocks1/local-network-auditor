"""International Security Compliance (module compliance).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='compliance',
    name='International Security Compliance',
    weight=3,
    checks=(
        Check(key='nist', label='NIST CSF mapping', severity='medium', fix='Map controls'),
        Check(key='iso', label='ISO 27001 gap', severity='medium', fix='Gap assessment'),
        Check(key='cis', label='CIS Controls', severity='medium', fix='CIS IG1'),
    ),
)
