"""Military & Critical Infrastructure Features (module defence-edition).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='defence-edition',
    name='Military & Critical Infrastructure Features',
    weight=2,
    checks=(
        Check(key='offline', label='Offline/air-gapped mode', severity='medium', fix='Offline operation'),
        Check(key='tamper-log', label='Tamper-evident logs', severity='high', fix='Hash-chained logs'),
        Check(key='sbom', label='SBOM', severity='low', fix='Generate SBOM'),
    ),
)
