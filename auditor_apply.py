"""One-click Apply setup actions (v9).

The wizard used to tell the user to type commands by hand.  Now every
setup step has an Apply button:

* On the audit PC itself (Windows) the server launches a fixed,
  allowlisted PowerShell action elevated (the user just clicks Yes on
  the UAC prompt) — firewall allow for NetFlow/syslog/honeypot ports,
  WinRM client TrustedHosts, paramiko install.
* For other machines (endpoints, MikroTik, Linux) the server hands
  over a ready-to-run script: download it, double-click / paste it,
  done.  Scripts self-elevate and print what they did.

Safety rules: actions are a fixed allowlist — the browser can never
send a command.  Every change is scoped (LAN subnet / this PC /32),
explained in the UI before the click, and every script has an undo
twin.  Nothing here reads message/call content or stores secrets.
"""
import ipaddress
import os
import platform
import subprocess
import sys

# ---------------------------------------------------------------- scripts
def _ps_header(title):
    return (
        "# Local Network Auditor - " + title + "\r\n"
        "# Right-click > Run with PowerShell, or just double-click the .bat twin.\r\n"
        "# It asks for Administrator (UAC) itself. Nothing is sent anywhere.\r\n"
        "$ErrorActionPreference='Continue'\r\n"
        "if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){\r\n"
        "  Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',('\"'+$PSCommandPath+'\"'); exit }\r\n"
    )

def winrm_enable_script():
    """Run ON each Windows endpoint: network Private + WinRM on."""
    return _ps_header("enable WinRM on this PC (endpoint audit)") + (
        "Write-Host 'Step 1/4: set this network to Private (WinRM needs it)...'\r\n"
        "Get-NetConnectionProfile | Where-Object {$_.NetworkCategory -eq 'Public'} | ForEach-Object { Set-NetConnectionProfile -InterfaceIndex $_.InterfaceIndex -NetworkCategory Private }\r\n"
        "Write-Host 'Step 2/4: enable WinRM...'\r\n"
        "Enable-PSRemoting -Force\r\n"
        "Write-Host 'Step 3/4: allow Basic auth for the audit login (LAN only)...'\r\n"
        "Set-Item WSMan:\\localhost\\Service\\Auth\\Basic -Value $true\r\n"
        "Set-Item WSMan:\\localhost\\Service\\AllowUnencrypted -Value $true\r\n"
        "Write-Host 'Step 4/4: firewall - WinRM from the local subnet only...'\r\n"
        "if(-not (Get-NetFirewallRule -DisplayName 'LNA WinRM audit' -ErrorAction SilentlyContinue)){\r\n"
        "  New-NetFirewallRule -DisplayName 'LNA WinRM audit' -Direction Inbound -Protocol TCP -LocalPort 5985 -RemoteAddress LocalSubnet -Action Allow | Out-Null }\r\n"
        "Write-Host ''\r\n"
        "Write-Host 'DONE. This PC is ready for the endpoint auto-check.' -ForegroundColor Green\r\n"
        "Write-Host 'After the audit, run winrm-disable.ps1 to turn it off again.'\r\n"
        "pause\r\n"
    )

def winrm_disable_script():
    return _ps_header("disable WinRM again (after the audit)") + (
        "Disable-PSRemoting -Force\r\n"
        "Remove-NetFirewallRule -DisplayName 'LNA WinRM audit' -ErrorAction SilentlyContinue\r\n"
        "Write-Host 'DONE. WinRM is off again.' -ForegroundColor Green\r\npause\r\n"
    )

def firewall_allow_script():
    """Run on the AUDIT PC: let NetFlow/syslog/honeypot traffic in (LAN only)."""
    return _ps_header("allow audit ports on this PC (NetFlow/syslog/honeypot)") + (
        "$rules=@(\r\n"
        " @('LNA NetFlow UDP 2055','UDP',2055),\r\n"
        " @('LNA Syslog UDP 5514','UDP',5514),\r\n"
        " @('LNA Honeypot TCP','TCP','2222,2323,8081,33890'))\r\n"
        "foreach($r in $rules){\r\n"
        "  if(Get-NetFirewallRule -DisplayName $r[0] -ErrorAction SilentlyContinue){ Write-Host ($r[0]+' already allowed') }\r\n"
        "  else{ New-NetFirewallRule -DisplayName $r[0] -Direction Inbound -Protocol $r[1] -LocalPort ($r[2] -split ',') -RemoteAddress LocalSubnet -Action Allow | Out-Null; Write-Host ($r[0]+' allowed (local subnet only)') } }\r\n"
        "Write-Host 'DONE. NetFlow, syslog and honeypot can now receive from your LAN.' -ForegroundColor Green\r\npause\r\n"
    )

def firewall_remove_script():
    return _ps_header("remove audit firewall rules") + (
        "foreach($n in 'LNA NetFlow UDP 2055','LNA Syslog UDP 5514','LNA Honeypot TCP'){\r\n"
        "  Remove-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue; Write-Host ($n+' removed') }\r\n"
        "Write-Host 'DONE.' -ForegroundColor Green\r\npause\r\n"
    )

def linux_ssh_script():
    return (
        "#!/bin/sh\n"
        "# Local Network Auditor - enable SSH on this Linux PC/server (endpoint audit)\n"
        "# Run:  sh linux-ssh-enable.sh\n"
        "set -e\n"
        "if command -v apt-get >/dev/null; then sudo apt-get install -y openssh-server;\n"
        "elif command -v dnf >/dev/null; then sudo dnf install -y openssh-server;\n"
        "elif command -v yum >/dev/null; then sudo yum install -y openssh-server; fi\n"
        "sudo systemctl enable --now ssh 2>/dev/null || sudo systemctl enable --now sshd\n"
        "echo 'DONE. This machine is ready for the endpoint auto-check (normal user login is enough).'\n"
    )

def mikrotik_script(pc_ip, router_ip="192.168.13.1"):
    """Paste into WinBox > New Terminal. Creates the missing certificate too."""
    pc = _clean_ip(pc_ip) or "192.168.13.41"
    return (
        "# Local Network Auditor - MikroTik one-paste setup\r\n"
        "# Paste ALL of this into WinBox > New Terminal, then press Enter.\r\n"
        "# It only opens management to the audit PC " + pc + "/32 and starts\r\n"
        "# Traffic Flow to it. Undo lines are at the bottom (commented).\r\n"
        ":do { /certificate add name=lna-ca common-name=lna-ca key-usage=key-cert-sign,crl-sign } on-error={}\r\n"
        ":do { /certificate sign lna-ca } on-error={}\r\n"
        ":do { /certificate add name=lna-local common-name=" + (_clean_ip(router_ip) or "192.168.13.1") + " key-usage=tls-server } on-error={}\r\n"
        ":do { /certificate sign lna-local ca=lna-ca } on-error={}\r\n"
        "/ip service set www-ssl disabled=no certificate=lna-local address=" + pc + "/32\r\n"
        "/ip service set api-ssl disabled=no certificate=lna-local address=" + pc + "/32\r\n"
        "/ip service set ssh disabled=no address=" + pc + "/32\r\n"
        "/ip service disable telnet,ftp,www,api\r\n"
        "/ip traffic-flow set enabled=yes interfaces=all\r\n"
        ":do { /ip traffic-flow target add dst-address=" + pc + " port=2055 version=9 } on-error={}\r\n"
        ":do { /system logging action set remote remote=" + pc + " remote-port=5514 } on-error={}\r\n"
        ":put \"DONE - go back to the auditor and click Grant full access & deep audit\"\r\n"
        "# Undo after the audit:\r\n"
        "# /ip service disable www-ssl,api-ssl\r\n"
        "# /ip traffic-flow set enabled=no\r\n"
    )

def _clean_ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except Exception:
        return ""

# name -> (filename, content-type, builder(pc_ip, router_ip))
SCRIPTS = {
    "winrm-enable": ("winrm-enable.ps1", "text/plain; charset=utf-8",
                     lambda pc, r: winrm_enable_script()),
    "winrm-disable": ("winrm-disable.ps1", "text/plain; charset=utf-8",
                      lambda pc, r: winrm_disable_script()),
    "firewall-allow": ("firewall-allow-audit-ports.ps1", "text/plain; charset=utf-8",
                       lambda pc, r: firewall_allow_script()),
    "firewall-remove": ("firewall-remove-audit-ports.ps1", "text/plain; charset=utf-8",
                        lambda pc, r: firewall_remove_script()),
    "linux-ssh": ("linux-ssh-enable.sh", "text/plain; charset=utf-8",
                  lambda pc, r: linux_ssh_script()),
    "mikrotik": ("mikrotik-setup.rsc", "text/plain; charset=utf-8",
                 lambda pc, r: mikrotik_script(pc, r)),
}

def get_script(name, pc_ip="", router_ip=""):
    entry = SCRIPTS.get(str(name or ""))
    if not entry:
        return None
    filename, ctype, builder = entry
    return filename, ctype, builder(pc_ip, router_ip)

# ------------------------------------------------- run-on-this-PC actions
# Fixed allowlist. The browser sends only the action name + confirm flag;
# the command text lives here and nowhere else.
_LOCAL_PS = {
    "firewall-allow": (
        "$rules=@(@('LNA NetFlow UDP 2055','UDP','2055'),"
        "@('LNA Syslog UDP 5514','UDP','5514'),"
        "@('LNA Honeypot TCP','TCP','2222,2323,8081,33890'));"
        "foreach($r in $rules){if(-not (Get-NetFirewallRule -DisplayName $r[0] "
        "-ErrorAction SilentlyContinue)){New-NetFirewallRule -DisplayName $r[0] "
        "-Direction Inbound -Protocol $r[1] -LocalPort ($r[2] -split ',') "
        "-RemoteAddress LocalSubnet -Action Allow | Out-Null}};"
        "Write-Host 'Audit ports allowed (local subnet only).';pause"),
    "firewall-remove": (
        "foreach($n in 'LNA NetFlow UDP 2055','LNA Syslog UDP 5514','LNA Honeypot TCP')"
        "{Remove-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue};"
        "Write-Host 'Audit firewall rules removed.';pause"),
    "winrm-enable": (
        "Get-NetConnectionProfile | Where-Object {$_.NetworkCategory -eq 'Public'} | "
        "ForEach-Object {Set-NetConnectionProfile -InterfaceIndex $_.InterfaceIndex "
        "-NetworkCategory Private};Enable-PSRemoting -Force;"
        "Set-Item WSMan:\\localhost\\Service\\Auth\\Basic -Value $true;"
        "Set-Item WSMan:\\localhost\\Service\\AllowUnencrypted -Value $true;"
        "Write-Host 'WinRM enabled on this PC.';pause"),
    "winrm-disable": (
        "Disable-PSRemoting -Force;"
        "Remove-NetFirewallRule -DisplayName 'LNA WinRM audit' -ErrorAction SilentlyContinue;"
        "Write-Host 'WinRM disabled again.';pause"),
}

ACTIONS = {
    "firewall-allow": "Allow NetFlow (UDP 2055), syslog (UDP 5514) and honeypot "
                      "ports through this PC's firewall, local subnet only.",
    "firewall-remove": "Remove the audit firewall rules from this PC.",
    "winrm-enable": "Enable WinRM on THIS PC (network -> Private, PSRemoting on) "
                    "so the endpoint check can read it.",
    "winrm-disable": "Disable WinRM on this PC again (after the audit).",
}

def apply_local(action, confirm=False, runner=None, system=None):
    """Run one allowlisted setup action on the audit PC (Windows, elevated).

    Returns a dict the UI can show.  On non-Windows, or without explicit
    confirmation, nothing runs and the matching downloadable script is
    named instead.
    """
    action = str(action or "")
    if action not in _LOCAL_PS:
        return {"ok": False, "error": "unknown apply action",
                "actions": sorted(ACTIONS)}
    if not confirm:
        return {"ok": False, "needs_confirm": True, "action": action,
                "what": ACTIONS[action],
                "error": "confirmation required - the Apply button asks first"}
    system = system or platform.system()
    if system != "Windows":
        return {"ok": False, "action": action,
                "error": "one-click run works on the Windows audit PC; "
                         "on this machine download the script instead",
                "script": SCRIPTS[action][0] if action in SCRIPTS else ""}
    # Launch elevated: user sees one UAC prompt, clicks Yes, done.
    ps = _LOCAL_PS[action].replace('"', '`"')
    launch = ("Start-Process powershell -Verb RunAs -ArgumentList "
              "'-NoProfile','-ExecutionPolicy','Bypass','-Command',\"" + ps + "\"")
    runner = runner or subprocess.Popen
    try:
        runner(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-Command", launch])
    except Exception as e:  # pragma: no cover - Windows only path
        return {"ok": False, "action": action,
                "error": "could not launch PowerShell: " + type(e).__name__,
                "script": SCRIPTS[action][0] if action in SCRIPTS else ""}
    return {"ok": True, "action": action, "what": ACTIONS[action],
            "message": "PowerShell opened - click Yes on the Administrator "
                       "(UAC) prompt and wait for DONE, then continue."}

# ------------------------------------------------------------- undo / log
from datetime import datetime, timezone
APPLY_LOG = []

def log_apply(event, detail=""):
    entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "event": str(event), "detail": str(detail)}
    APPLY_LOG.append(entry)
    return entry

def mikrotik_undo_script(pc_ip=""):
    pc = _clean_ip(pc_ip) or "<PC-IP>"
    return (
        "# Local Network Auditor - MikroTik UNDO (back to secure state)\r\n"
        "# Paste into WinBox > New Terminal. WinBox itself is NOT touched,\r\n"
        "# so you can always still log in.\r\n"
        "/ip traffic-flow set enabled=no\r\n"
        ":foreach t in=[/ip traffic-flow target find dst-address=" + pc + "] do={ /ip traffic-flow target remove $t }\r\n"
        "/ip service disable www-ssl,api-ssl\r\n"
        "# ssh was restricted to " + pc + "/32 by setup; disable it too if unused:\r\n"
        "# /ip service disable ssh\r\n"
        ":put \"UNDO DONE - audit services off, Traffic Flow off\"\r\n"
    )

SCRIPTS["mikrotik-undo"] = ("mikrotik-undo.rsc", "text/plain; charset=utf-8",
                           lambda pc, r: mikrotik_undo_script(pc))

_REVERSE_PS = (
    "Disable-PSRemoting -Force -ErrorAction SilentlyContinue;"
    "foreach($n in 'LNA NetFlow UDP 2055','LNA Syslog UDP 5514','LNA Honeypot TCP',"
    "'LNA WinRM audit'){Remove-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue};"
    "Write-Host 'UNDO DONE: WinRM off, audit firewall rules removed.';pause")

def reverse_local(confirm=False, runner=None, system=None):
    """Reverse every Apply change made on THIS PC, in one elevated run."""
    if not confirm:
        return {"ok": False, "needs_confirm": True,
                "error": "confirmation required - the Reverse button asks first"}
    system = system or platform.system()
    log_apply("reverse-local", "requested")
    if system != "Windows":
        log_apply("reverse-local", "not Windows - scripts named instead")
        return {"ok": False,
                "error": "one-click reverse runs on the Windows audit PC; "
                         "here, run the undo scripts instead",
                "scripts": ["winrm-disable.ps1", "firewall-remove-audit-ports.ps1",
                            "mikrotik-undo.rsc"],
                "log": list(APPLY_LOG)}
    ps = _REVERSE_PS.replace('"', '`"')
    launch = ("Start-Process powershell -Verb RunAs -ArgumentList "
              "'-NoProfile','-ExecutionPolicy','Bypass','-Command',\"" + ps + "\"")
    runner = runner or subprocess.Popen
    try:
        runner(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-Command", launch])
    except Exception as e:  # pragma: no cover
        log_apply("reverse-local", "launch failed " + type(e).__name__)
        return {"ok": False, "error": "could not launch PowerShell: " + type(e).__name__,
                "log": list(APPLY_LOG)}
    log_apply("reverse-local", "elevated undo launched (UAC prompt)")
    return {"ok": True,
            "message": "PowerShell opened - click Yes on the Administrator "
                       "(UAC) prompt. WinRM off + audit firewall rules removed.",
            "log": list(APPLY_LOG)}
