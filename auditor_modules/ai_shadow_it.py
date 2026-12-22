"""AI & Shadow IT Security 2027 (module ai-shadow-it).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='ai-shadow-it',
    name='AI & Shadow IT Security 2027',
    weight=4,
    checks=(
        Check(key='ai-tools', label='Approved AI tools list', severity='high', fix='AI policy'),
        Check(key='shadow', label='Shadow IT detected', severity='medium', fix='SaaS discovery'),
        Check(key='extensions', label='Browser extensions controlled', severity='medium', fix='Allowlist'),
    ),
)
