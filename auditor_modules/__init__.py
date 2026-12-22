"""Module registry: one file per module under ``auditor_modules/``.

To add a module: create ``auditor_modules/<name>.py`` exposing ``MODULE``
(see ``base.py``), then add one import + one registry line below.
"""
from . import command_centre as _command_centre
from . import asset_intelligence as _asset_intelligence
from . import app_activity as _app_activity
from . import mikrotik_auditor as _mikrotik_auditor
from . import cctv as _cctv
from . import worm_ransomware as _worm_ransomware
from . import endpoint as _endpoint
from . import vlan as _vlan
from . import firewall as _firewall
from . import wifi as _wifi
from . import identity as _identity
from . import dlp as _dlp
from . import ai_shadow_it as _ai_shadow_it
from . import server_infrastructure as _server_infrastructure
from . import ot as _ot
from . import siem as _siem
from . import ai_analyst as _ai_analyst
from . import readiness as _readiness
from . import incident_response as _incident_response
from . import backup_dr as _backup_dr
from . import protocol_compliance as _protocol_compliance
from . import compliance as _compliance
from . import defence_edition as _defence_edition
from . import architecture as _architecture
from . import tech_stack as _tech_stack
from . import scoring as _scoring
from . import reports as _reports
from . import roadmap as _roadmap

MODULE_DEFS = (
    _command_centre.MODULE,
    _asset_intelligence.MODULE,
    _app_activity.MODULE,
    _mikrotik_auditor.MODULE,
    _cctv.MODULE,
    _worm_ransomware.MODULE,
    _endpoint.MODULE,
    _vlan.MODULE,
    _firewall.MODULE,
    _wifi.MODULE,
    _identity.MODULE,
    _dlp.MODULE,
    _ai_shadow_it.MODULE,
    _server_infrastructure.MODULE,
    _ot.MODULE,
    _siem.MODULE,
    _ai_analyst.MODULE,
    _readiness.MODULE,
    _incident_response.MODULE,
    _backup_dr.MODULE,
    _protocol_compliance.MODULE,
    _compliance.MODULE,
    _defence_edition.MODULE,
    _architecture.MODULE,
    _tech_stack.MODULE,
    _scoring.MODULE,
    _reports.MODULE,
    _roadmap.MODULE,
)

assert len(MODULE_DEFS) == 28, len(MODULE_DEFS)
assert len({m.id for m in MODULE_DEFS}) == 28, "duplicate module id"

# Backwards-compatible plain-dict view used by core/server/tests.
MODULES = [m.to_dict() for m in MODULE_DEFS]


def get_module(module_id):
    """Return the ModuleDef for ``module_id`` or raise KeyError."""
    for m in MODULE_DEFS:
        if m.id == module_id:
            return m
    raise KeyError(module_id)
