"""Endpoint Security Management (module endpoint).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='endpoint',
    name='Endpoint Security Management',
    weight=6,
    checks=(
        Check(key='av', label='Antivirus active+updated', severity='critical', fix='Fix AV'),
        Check(key='patch', label='OS patches current', severity='high', fix='Patch SLA'),
        Check(key='disk-encryption', label='Disk encryption', severity='high', fix='BitLocker/LUKS'),
        Check(key='usb', label='USB policy', severity='medium', fix='USB control'),
    ),
)
