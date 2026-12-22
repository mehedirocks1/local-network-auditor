"""MikroTik Advanced Security Auditor (module mikrotik-auditor).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='mikrotik-auditor',
    name='MikroTik Advanced Security Auditor',
    weight=6,
    checks=(
        Check(key='routeros', label='RouterOS updated', severity='critical', fix='Update RouterOS'),
        Check(key='services', label='Management services restricted', severity='critical', fix='www-ssl/SSH admin IP only'),
        Check(key='firewall', label='Firewall rules reviewed', severity='high', fix='Review filter/NAT'),
        Check(key='backup', label='Config backup', severity='high', fix='Scheduled backup'),
    ),
)
