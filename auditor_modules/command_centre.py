"""Central Security Command Centre (module command-centre).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='command-centre',
    name='Central Security Command Centre',
    weight=5,
    checks=(
        Check(key='dashboard', label='Live dashboard', severity='medium', fix='Enable live dashboard'),
        Check(key='alerts', label='Active alerts reviewed', severity='high', fix='Review alerts daily'),
    ),
)
