"""Development Roadmap (module roadmap).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='roadmap',
    name='Development Roadmap',
    weight=1,
    checks=(
        Check(key='phases', label='5-phase roadmap', severity='low', fix='Phase plan'),
    ),
)
