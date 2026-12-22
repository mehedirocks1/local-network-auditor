"""CCTV DVR NVR Security Auditor (module cctv).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='cctv',
    name='CCTV DVR NVR Security Auditor',
    weight=5,
    checks=(
        Check(key='cctv-vlan', label='CCTV isolated VLAN', severity='critical', fix='Dedicated CCTV VLAN'),
        Check(key='firmware', label='Camera firmware updated', severity='high', fix='Update firmware'),
        Check(key='cloud', label='Cloud access approved', severity='high', fix='Approve/disable cloud'),
    ),
)
