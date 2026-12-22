"""Software Architecture (module architecture).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='architecture',
    name='Software Architecture',
    weight=2,
    checks=(
        Check(key='collectors', label='Collectors deployed', severity='medium', fix='Router+sensor+agent+API'),
        Check(key='rbac', label='RBAC', severity='high', fix='Role-based access'),
    ),
)
