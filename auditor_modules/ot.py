"""Industrial & OT Security (module ot).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='ot',
    name='Industrial & OT Security',
    weight=3,
    checks=(
        Check(key='ot-separation', label='IT/OT separation', severity='critical', fix='OT VLAN/firewall'),
        Check(key='passive', label='Passive OT monitoring', severity='high', fix='Passive only'),
        Check(key='vendor', label='Vendor remote access controlled', severity='high', fix='Jump host+MFA'),
    ),
)
