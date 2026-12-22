"""Worm Virus Ransomware Defence (module worm-ransomware).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='worm-ransomware',
    name='Worm Virus Ransomware Defence',
    weight=6,
    checks=(
        Check(key='edr', label='EDR coverage', severity='critical', fix='Deploy EDR'),
        Check(key='segmentation', label='Segmentation stops worm', severity='critical', fix='VLAN + host firewall'),
        Check(key='backup-isolation', label='Isolated backup', severity='critical', fix='Offline/immutable backup'),
    ),
)
