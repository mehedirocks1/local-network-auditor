"""Application & Internet Activity Intelligence (module app-activity).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='app-activity',
    name='Application & Internet Activity Intelligence',
    weight=5,
    checks=(
        Check(key='whatsapp', label='WhatsApp activity metadata', severity='medium', fix='Flow metadata only, no content'),
        Check(key='remote-access', label='AnyDesk/TeamViewer approved', severity='high', fix='Approve or block remote tools'),
        Check(key='vpn', label='Unauthorized VPN detected', severity='high', fix='Policy + detection'),
    ),
)
