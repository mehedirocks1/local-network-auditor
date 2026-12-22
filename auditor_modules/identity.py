"""Identity & Access Security (module identity).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='identity',
    name='Identity & Access Security',
    weight=5,
    checks=(
        Check(key='mfa', label='MFA enforced', severity='critical', fix='Enforce MFA'),
        Check(key='inactive', label='Inactive accounts disabled', severity='high', fix='Disable stale'),
        Check(key='privileged', label='Privileged accounts reviewed', severity='high', fix='PAM/review'),
    ),
)
