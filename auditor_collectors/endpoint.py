"""Endpoint auto-check: agentless WinRM (Windows) / SSH (Windows+Linux).

Asks for: endpoint admin username/password (memory only), optional
target list (auto-filled from scan: hosts with 22/5985/5986/445/3389).
Checks per endpoint: AV/EDR present+enabled, OS/patch hint, host
firewall, disk encryption. Read-only queries only.
"""
import base64, re
from .base import (parse_targets, result, ratio_answer, sentinel_of,
                   ssh_run, tcp_open, http_request)

GROUP = {
    "id": "endpoint", "title": "Endpoints — admin login (WinRM / SSH)",
    "asks": "Endpoint admin username + password (memory only). Targets "
            "auto-fill from the scan; edit if needed. Windows: enable "
            "WinRM (Enable-PSRemoting) or OpenSSH Server. Linux: SSH.",
    "fields": [
        {"key": "targets", "label": "Endpoint IPs (blank = auto from scan)"},
        {"key": "username", "label": "Admin username (DOMAIN\\user ok)"},
        {"key": "password", "label": "Admin password", "secret": True},
    ],
    "unlocks": ["edr", "endpoint_coverage", "host_firewall", "patching",
                "encryption", "endpoint.av", "endpoint.patch",
                "endpoint.disk-encryption", "worm-ransomware.edr"],
}

LINUX_CMDS = [
    "cat /etc/os-release | head -3; uname -r",
    "ps aux | grep -iE 'clamd|osqueryd|wazuh|crowdstrike|falcon|sentinel|sophos|eset' | grep -v grep",
    "ufw status 2>/dev/null | head -2; firewall-cmd --state 2>/dev/null; iptables -L INPUT -n 2>/dev/null | head -3",
    "lsblk -o NAME,TYPE 2>/dev/null | grep -i crypt; test -d /sys/class/tpm && echo TPM-PRESENT",
]
WIN_SSH_CMDS = [
    "powershell -NoProfile -Command \"Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled | Format-List\"",
    "powershell -NoProfile -Command \"Get-CimInstance Win32_OperatingSystem | Select-Object Caption,BuildNumber | Format-List\"",
    "powershell -NoProfile -Command \"Get-NetFirewallProfile | Select-Object Name,Enabled | Format-List\"",
    "powershell -NoProfile -Command \"Get-BitLockerVolume | Select-Object MountPoint,ProtectionStatus | Format-List\"",
]


def _wsman(ip, user, password, resource, query, https=False, http_fn=None):
    """WS-Man enumerate with Basic auth; returns response text."""
    port = 5986 if https else 5985
    url = f"{'https' if https else 'http'}://{ip}:{port}/wsman"
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    body = f"""<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"
 xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"
 xmlns:wsmn="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
 xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
 <s:Header><wsmn:ResourceURI s:mustUnderstand="true">{resource}</wsmn:ResourceURI>
 <wsmn:MaxEnvelopeSize s:mustUnderstand="true">512000</wsmn:MaxEnvelopeSize>
 <wsmn:OperationTimeout>PT30S</wsmn:OperationTimeout></s:Header>
 <s:Body><wsen:Enumerate><wsman:Filter Dialect="http://schemas.microsoft.com/wbem/wsman/1/WQL">{query}</wsman:Filter>
 <wsman:OptimizeEnumeration/><wsman:MaxElements>50</wsman:MaxElements>
 </wsen:Enumerate></s:Body></s:Envelope>""".encode()
    fn = http_fn or http_request
    status, _h, text = fn(url, method="POST", data=body, insecure=https,
                          headers={"Authorization": "Basic " + auth,
                                   "Content-Type": "application/soap+xml;charset=UTF-8"})
    return status, text


def _winrm_check(ip, user, password, http_fn=None):
    """Returns dict of booleans/evidence, or None if WinRM unusable."""
    https = tcp_open(ip, 5986, 2)
    if not https and not tcp_open(ip, 5985, 2):
        return None
    out = {"method": "WinRM-HTTPS" if https else "WinRM-HTTP"}
    status, text = _wsman(
        ip, user, password,
        "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/SecurityCenter2/*",
        "SELECT displayName,productState FROM AntiVirusProduct",
        https, http_fn)
    if status == 401:
        out["error"] = "WinRM login rejected (401) — check admin credentials / TrustedHosts"
        return out
    if status != 200:
        out["error"] = f"WinRM HTTP {status}"
        return out
    names = re.findall(r"<[^>]*displayName[^>]*>([^<]+)<", text)
    out["av"] = names
    out["av_ok"] = bool(names)
    _s, text = _wsman(
        ip, user, password,
        "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*",
        "SELECT Caption,BuildNumber FROM Win32_OperatingSystem", https, http_fn)
    m = re.search(r"<[^>]*Caption[^>]*>([^<]+)<", text)
    out["os"] = m.group(1) if m else ""
    _s, text = _wsman(
        ip, user, password,
        "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/StandardCimv2/*",
        "SELECT Name,Enabled FROM MSFT_NetFirewallProfile", https, http_fn)
    enabled = re.findall(r"<[^>]*Enabled[^>]*>(true|1)<", text, re.I)
    out["host_firewall_ok"] = len(enabled) >= 2
    _s, text = _wsman(
        ip, user, password,
        "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/CIMV2/Security/MicrosoftVolumeEncryption/*",
        "SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter='C:'",
        https, http_fn)
    out["disk_encryption_ok"] = bool(
        re.search(r"<[^>]*ProtectionStatus[^>]*>1<", text))
    return out


def _ssh_check(ip, user, password, ssh_fn=None):
    run = ssh_fn or ssh_run
    out = run(ip, user, password, LINUX_CMDS)
    if "_error" in out:
        return {"method": "SSH", "error": out["_error"]}
    joined = "\n".join(out.values())
    if "PRETTY_NAME" not in joined and "Linux" not in joined:
        win = run(ip, user, password, WIN_SSH_CMDS)
        if "_error" not in win:
            wj = "\n".join(win.values())
            return {"method": "SSH (Windows)",
                    "av_ok": "AntivirusEnabled" in wj and "True" in wj,
                    "av": ["Microsoft Defender"] if "AntivirusEnabled" in wj else [],
                    "os": (re.search(r"Caption\s*:\s*(.+)", wj) or [None, ""])[1].strip(),
                    "host_firewall_ok": wj.count("Enabled") >= 2 and "True" in wj,
                    "disk_encryption_ok": "ProtectionStatus" in wj and "On" in wj}
    return {"method": "SSH (Linux)",
            "av_ok": bool(re.search(r"clamd|osqueryd|wazuh|crowdstrike|falcon|sentinel|sophos|eset", joined, re.I)),
            "av": re.findall(r"clamd|osqueryd|wazuh-agentd|crowdstrike|falcon|sentinel|sophos|eset", joined, re.I),
            "os": (re.search(r'PRETTY_NAME="?([^"\n]+)', joined) or [None, ""])[1],
            "host_firewall_ok": bool(re.search(r"Status: active|running|Chain INPUT \(policy DROP\)", joined)),
            "disk_encryption_ok": "crypt" in joined.lower()}


def collect(inputs, devices=None, http_fn=None, ssh_fn=None):
    user = (inputs.get("username") or "").strip()
    password = inputs.get("password") or ""
    targets = parse_targets(inputs.get("targets"), devices,
                            ports=(22, 5985, 5986, 445, 3389))
    findings, checked, needs, per = [], [], [], []
    if not targets:
        return result("endpoint", GROUP["title"], "not_verified",
                      needs=["No endpoint targets: scan first or type endpoint IPs."])
    if not user or not password:
        return result("endpoint", GROUP["title"], "not_verified",
                      findings=[f"{len(targets)} endpoint(s) found but no admin login given — EDR coverage cannot be verified."],
                      needs=["Give endpoint admin username/password (memory only), or skip this group."],
                      detail={"targets": targets})
    for ip in targets:
        info = _winrm_check(ip, user, password, http_fn)
        if not info or info.get("error"):
            ssh_info = _ssh_check(ip, user, password, ssh_fn) \
                if tcp_open(ip, 22, 2) or ssh_fn else None
            if ssh_info and not ssh_info.get("error"):
                info = ssh_info
            elif info and info.get("error"):
                info = info
            elif ssh_info:
                info = ssh_info
            else:
                info = {"method": "none",
                        "error": "WinRM (5985/5986) and SSH (22) both unreachable"}
        info = {"ip": ip, **(info or {})}
        per.append(info)
        if info.get("error"):
            findings.append(f"{ip}: {info['error']}")
        else:
            checked.append(ip)
            findings.append(
                f"{ip} via {info['method']}: OS {info.get('os') or '?'} · "
                f"AV/EDR {'OK (' + ', '.join(info.get('av') or []) + ')' if info.get('av_ok') else 'MISSING'} · "
                f"host firewall {'on' if info.get('host_firewall_ok') else 'off/unknown'} · "
                f"disk encryption {'on' if info.get('disk_encryption_ok') else 'off/unknown'}")
    good = [p for p in per if not p.get("error")]
    answers, sentinel = {}, {}
    if good:
        for key, field in (("edr", "av_ok"), ("endpoint_coverage", "av_ok"),
                           ("host_firewall", "host_firewall_ok"),
                           ("encryption", "disk_encryption_ok")):
            ans = ratio_answer(sum(1 for p in good if p.get(field)), len(per))
            if ans:
                answers[key] = ans
        answers["patching"] = "partial"  # OS seen; patch age needs WSUS/MDM
        for skey, akey in (("endpoint.av", "edr"),
                           ("worm-ransomware.edr", "edr"),
                           ("endpoint.disk-encryption", "encryption")):
            if answers.get(akey):
                sentinel[skey] = sentinel_of(answers[akey])
        sentinel["endpoint.patch"] = "partial"
    if any(p.get("error") for p in per):
        needs.append("Unreachable endpoints: enable WinRM (Enable-PSRemoting -Force, admin PowerShell) "
                     "or OpenSSH Server on Windows / SSH on Linux, allow this PC in host firewall, then re-run.")
    status = "checked" if good and len(good) == len(per) else \
        "partial" if good else "not_verified"
    return result("endpoint", GROUP["title"], status, findings,
                  [f"endpoint {ip}" for ip in checked], needs,
                  answers, sentinel,
                  {"targets": targets, "per_endpoint": per,
                   "coverage": f"{len(good)}/{len(per)} endpoints verified"})
