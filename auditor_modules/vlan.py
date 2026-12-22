"""VLAN & Network Segmentation (module vlan).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='vlan',
    name='VLAN & Network Segmentation',
    weight=5,
    checks=(
        Check(key='vlans', label='Department VLANs', severity='high', fix='VLAN 10-100 plan'),
        Check(key='guest', label='Guest isolation', severity='high', fix='Internet-only guest'),
        Check(key='inter-vlan', label='Inter-VLAN ACL', severity='high', fix='Least privilege ACL'),
    ),
)
