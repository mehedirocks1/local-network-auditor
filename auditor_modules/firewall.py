"""Advanced Firewall Intelligence (module firewall).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='firewall',
    name='Advanced Firewall Intelligence',
    weight=5,
    checks=(
        Check(key='rules', label='Rules least-privilege', severity='high', fix='Remove excess'),
        Check(key='ids', label='IDS/IPS active', severity='high', fix='Enable IDS/IPS'),
        Check(key='logging', label='Firewall logging', severity='medium', fix='Central syslog'),
    ),
)
