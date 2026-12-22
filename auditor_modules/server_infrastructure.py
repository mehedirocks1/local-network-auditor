"""Server & Infrastructure Security (module server).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='server',
    name='Server & Infrastructure Security',
    weight=4,
    checks=(
        Check(key='server-patch', label='Server patching', severity='critical', fix='Patch servers'),
        Check(key='tls-cert', label='TLS cert expiry monitored', severity='medium', fix='Cert monitoring'),
        Check(key='db', label='Database hardening', severity='high', fix='DB least privilege'),
    ),
)
