"""Security Protocol Compliance (module protocol-compliance).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='protocol-compliance',
    name='Security Protocol Compliance',
    weight=4,
    checks=(
        Check(key='tls', label='TLS 1.2/1.3 only', severity='high', fix='Disable legacy TLS'),
        Check(key='snmpv3', label='SNMPv3', severity='medium', fix='Migrate SNMP'),
        Check(key='spf-dkim-dmarc', label='SPF DKIM DMARC', severity='high', fix='Email auth'),
        Check(key='8021x', label='802.1X/NAC', severity='medium', fix='NAC rollout'),
    ),
)
