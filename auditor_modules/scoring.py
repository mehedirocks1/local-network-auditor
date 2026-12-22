"""Security Scoring System (module scoring).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='scoring',
    name='Security Scoring System',
    weight=2,
    checks=(
        Check(key='weighted', label='Weighted score', severity='low', fix='100-point model'),
        Check(key='coverage', label='Audit coverage shown', severity='medium', fix='Never assume unverified safe'),
    ),
)
