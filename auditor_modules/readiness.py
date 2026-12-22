"""Cyber Attack Readiness Assessment (module readiness).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='readiness',
    name='Cyber Attack Readiness Assessment',
    weight=3,
    checks=(
        Check(key='ransomware-ready', label='Ransomware readiness', severity='critical', fix='Segment+EDR+backup'),
        Check(key='phishing-ready', label='Phishing readiness', severity='high', fix='Training+MFA'),
        Check(key='ddos-ready', label='DDoS readiness', severity='medium', fix='Upstream protection'),
    ),
)
