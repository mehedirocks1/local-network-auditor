"""Backup / NAS auto-check: Synology DSM API, SSH, SMB surface.

Asks for: NAS/backup host IP + admin login (memory only), optional
backup path. Checks: NAS reachable + model/DSM version, snapshot /
immutable presence, newest backup age (SSH path listing), SMB exposure.
Read-only.
"""
import json, re, urllib.parse
from .base import (http_request, is_private, result, ssh_run, tcp_open)

GROUP = {
    "id": "backup", "title": "Backup / NAS — admin login",
    "asks": "NAS or backup server IP + admin login (memory only). "
            "Synology DSM API and/or SSH read-only checks: snapshots, "
            "newest backup age, immutability hints.",
    "fields": [
        {"key": "host", "label": "NAS / backup server IP"},
        {"key": "username", "label": "NAS admin username"},
        {"key": "password", "label": "NAS admin password", "secret": True},
        {"key": "backup_path",
         "label": "Backup folder path on NAS (optional, SSH age check)"},
    ],
    "unlocks": ["backup", "backup-dr.restore-test", "backup-dr.immutable",
                "backup-dr.rto-rpo", "worm-ransomware.backup-isolation"],
}

SSH_CMDS = [
    "hostname; cat /etc.defaults/VERSION 2>/dev/null | head -5; uname -a",
    "df -h | head -8",
    "ls /volume1 2>/dev/null; btrfs subvolume list /volume1 2>/dev/null | head -5; ls -d /volume1/*snapshot* /volume1/.snapshots 2>/dev/null",
]


def _synology(host, user, password, http_fn=None):
    fn = http_fn or http_request
    for scheme, port in (("https", 5001), ("http", 5000)):
        if http_fn is None and not tcp_open(host, port, 2):
            continue
        base = f"{scheme}://{host}:{port}/webapi/"
        q = urllib.parse.urlencode({
            "api": "SYNO.API.Auth", "version": "6", "method": "login",
            "account": user, "passwd": password, "format": "sid"})
        status, _h, text = fn(base + "auth.cgi?" + q, insecure=True)
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if not data.get("data", {}).get("sid"):
            if status == 200:
                return {"method": "Synology DSM", "error": "DSM login rejected"}
            continue
        sid = data["data"]["sid"]
        info = {"method": "Synology DSM"}
        q2 = urllib.parse.urlencode({
            "api": "SYNO.Core.System", "version": "1", "method": "info",
            "_sid": sid})
        _s, _h, text = fn(base + "entry.cgi?" + q2, insecure=True)
        try:
            d = json.loads(text).get("data", {})
            info["model"] = d.get("model", "")
            info["firmware"] = d.get("firmware_ver", "")
        except ValueError:
            pass
        q3 = urllib.parse.urlencode({
            "api": "SYNO.Core.Share", "version": "1", "method": "list",
            "_sid": sid})
        _s, _h, text = fn(base + "entry.cgi?" + q3, insecure=True)
        try:
            shares = json.loads(text).get("data", {}).get("shares", [])
            info["shares"] = [s.get("name", "") for s in shares][:20]
        except ValueError:
            info["shares"] = []
        # logout (read-only session hygiene)
        fn(base + "auth.cgi?" + urllib.parse.urlencode({
            "api": "SYNO.API.Auth", "version": "1", "method": "logout",
            "_sid": sid}), insecure=True)
        return info
    return None


def collect(inputs, devices=None, http_fn=None, ssh_fn=None):
    host = (inputs.get("host") or "").strip()
    user = (inputs.get("username") or "").strip()
    password = inputs.get("password") or ""
    findings, checked, needs, answers, sentinel, detail = [], [], [], {}, {}, {}
    if not host:
        # auto-suggest NAS from scan
        nas = [d["ip"] for d in (devices or [])
               if d.get("category") == "NAS" or
               set(d.get("open_ports", [])) & {5000, 5001, 2049}]
        return result("backup", GROUP["title"], "not_verified",
                      findings=([f"NAS-like device(s) seen in scan: {', '.join(nas)}"]
                                if nas else []),
                      needs=["Give NAS/backup host IP + admin login, or skip this group."])
    if not is_private(host):
        return result("backup", GROUP["title"], "not_verified",
                      needs=["NAS host must be a private LAN IP."])
    smb = tcp_open(host, 445, 2) if http_fn is None else None
    if smb:
        findings.append(f"{host}: SMB (445) reachable — backup share must not be "
                        "writable/deletable by normal user accounts (ransomware).")
    info = _synology(host, user, password, http_fn) if user and password else None
    if info and not info.get("error"):
        checked.append("Synology DSM API")
        detail["nas"] = info
        findings.append(f"NAS via {info['method']}: {info.get('model') or 'model?'} · "
                        f"DSM {info.get('firmware') or '?'} · shares: "
                        f"{', '.join(info.get('shares') or []) or 'none listed'}")
    elif info and info.get("error"):
        findings.append(f"{host}: {info['error']}")
    # SSH deep check (snapshots + backup age)
    if user and password and (tcp_open(host, 22, 2) or ssh_fn):
        cmds = list(SSH_CMDS)
        path = (inputs.get("backup_path") or "").strip()
        if path and re.fullmatch(r"[/\w.\- ]+", path):
            cmds.append(f"ls -lt '{path}' 2>/dev/null | head -5; "
                        f"find '{path}' -maxdepth 2 -mtime -2 2>/dev/null | head -3")
        out = (ssh_fn or ssh_run)(host, user, password, cmds)
        if "_error" in out:
            findings.append(f"SSH: {out['_error']}")
            needs.append("Enable SSH on the NAS (admin only, this PC) for snapshot/backup-age check.")
        else:
            checked.append("NAS SSH")
            joined = "\n".join(out.values())
            detail["ssh_evidence"] = joined[:1500]
            snap = bool(re.search(r"snapshot|subvolume", joined, re.I))
            findings.append("Snapshots/immutable copies: " +
                            ("present (evidence in detail)" if snap
                             else "NOT seen — enable immutable snapshots / offline copy"))
            sentinel["backup-dr.immutable"] = "pass" if snap else "fail"
            sentinel["worm-ransomware.backup-isolation"] = \
                "partial" if snap else "fail"
            if path:
                recent = bool(re.search(r"20\d\d-\d\d-\d\d|"
                                        r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d+",
                                        joined))
                findings.append(f"Backup path {path}: " +
                                ("recent files present" if recent
                                 else "no recent backup files seen — check schedule"))
                answers["backup"] = "partial" if recent else "no"
    if not user or not password:
        needs.append("Give NAS admin login for snapshot/backup auto-check, or skip this group.")
    if checked and "backup" not in answers:
        answers["backup"] = "partial"  # NAS verified; restore test still manual
    sentinel.setdefault("backup-dr.restore-test", "not_verified")
    sentinel.setdefault("backup-dr.rto-rpo", "not_verified")
    if checked:
        needs.append("Restore test + RTO/RPO cannot be auto-proven — do a timed "
                     "restore of one folder and record it (questionnaire).")
    status = "checked" if checked and not needs else \
        "partial" if checked or findings else "not_verified"
    return result("backup", GROUP["title"], status, findings, checked,
                  needs, answers, sentinel, detail)
