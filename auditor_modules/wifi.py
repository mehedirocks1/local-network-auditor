"""Wi-Fi Security Intelligence (module wifi).

Edit this file to change this module's checks; no other module
file needs to change.
"""
from .base import Check, ModuleDef

MODULE = ModuleDef(
    id='wifi',
    name='Wi-Fi Security Intelligence',
    weight=4,
    checks=(
        Check(key='wpa3', label='WPA3/WPA2-Enterprise', severity='high', fix='Upgrade WPA'),
        Check(key='rogue-ap', label='Rogue AP detection', severity='high', fix='Wireless monitoring'),
        Check(key='wps', label='WPS disabled', severity='medium', fix='Disable WPS'),
    ),
)
