"""Data Loss Prevention (module dlp).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='dlp',
    name='Data Loss Prevention',
    weight=4,
    checks=(
        Check(key='upload', label='Unusual upload monitoring', severity='high', fix='DLP metadata'),
        Check(key='usb-dlp', label='USB transfer control', severity='high', fix='Block/log USB'),
        Check(key='cloud-dlp', label='Personal cloud policy', severity='medium', fix='Approved cloud only'),
    ),
)
