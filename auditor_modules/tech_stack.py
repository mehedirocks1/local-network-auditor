"""Recommended Technology Stack (module tech-stack).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='tech-stack',
    name='Recommended Technology Stack',
    weight=1,
    checks=(
        Check(key='stack', label='Stack documented', severity='low', fix='FastAPI/React/Postgres roadmap'),
    ),
)
