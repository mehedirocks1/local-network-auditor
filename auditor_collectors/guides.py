"""Step-by-step preparation guides for every wizard input group (v9).

Simple English only. Every guide answers, in order: why this input is
needed, who must do it, the exact clicks/commands (or the one-click
Apply button), which value goes into which wizard field, how to verify
it worked, what to do when it fails, and how to remove the access
again after the audit (see also the Reverse / Undo button at the end
of the wizard). No guide ever asks for an OTP.
"""

GUIDES = {'endpoint': {'title': 'Prepare endpoints — enable WinRM or SSH',
              'title_en': 'Prepare endpoints — enable WinRM or SSH',
              'why': 'The router cannot see AV/EDR, host firewall or disk encryption '
                     'on each PC, so the tool logs in read-only and checks itself. No '
                     'OTP is involved.',
              'who': 'Local admin on each PC, or a domain admin (Group Policy can '
                     'enable it on all PCs at once).',
              'time': '~2 minutes per PC',
              'sections': [{'heading': 'Enable WinRM',
                            'steps': ['Open PowerShell as administrator.',
                                      'Paste the commands below one by one.',
                                      'Press Y if asked.',
                                      'Test port 5985 from the audit PC.'],
                            'code': ['Enable-PSRemoting -Force',
                                     'Set-Item WSMan:\\localhost\\Service\\Auth\\Basic '
                                     '-Value $true',
                                     'Set-Item '
                                     'WSMan:\\localhost\\Service\\AllowUnencrypted '
                                     '-Value $true',
                                     'remove after the audit:',
                                     '# Disable-PSRemoting -Force']},
                           {'heading': 'OpenSSH alternative',
                            'steps': ['Install OpenSSH Server.',
                                      'Start the service.',
                                      'Allow TCP 22, ideally only from the audit PC.'],
                            'code': ['Add-WindowsCapability -Online -Name '
                                     'OpenSSH.Server~~~~0.0.1.0',
                                     'Start-Service sshd; Set-Service sshd '
                                     '-StartupType Automatic']},
                           {'heading': 'C. Linux PC/server — SSH / Linux endpoints',
                            'steps': ['Install openssh-server if missing.',
                                      'Enable SSH.',
                                      'A normal user is enough; root login is not '
                                      'required.'],
                            'code': ['sudo apt install -y openssh-server',
                                     'sudo systemctl enable --now ssh']},
                           {'heading': 'All domain PCs at once',
                            'steps': ["Create a GPO named 'Audit WinRM'.",
                                      'Enable WinRM, filtered to the audit PC IP only.',
                                      'Allow inbound 5985 from the audit PC only.',
                                      'Run gpupdate /force on the PCs.'],
                            'code': ['gpupdate /force']}],
              'fill': ['Endpoint IPs <- auto-filled from the scan; or type PC IPs '
                       'separated by commas',
                       'Admin username ← PC- admin user (domain DOMAIN\\user)',
                       'Admin password <- that user password (memory only, never '
                       'saved)'],
              'verify': ['The scan shows 5985/5986 or 22 open on the PC.',
                         'Auto-check lists AV/EDR, firewall and encryption per PC.'],
              'trouble': ['Wrong credentials or Basic auth off.',
                          'Service off or firewall blocking.',
                          'Workgroup PCs may need TrustedHosts on the audit PC; clear '
                          'it afterwards.'],
              'safety': ['Turn WinRM off again after the audit.',
                         'The password is used once in memory, never stored.']},
 'identity': {'title': 'Prepare AD, Microsoft 365 app registration and email domain',
              'title_en': 'Prepare AD, Microsoft 365 app registration and email domain',
              'why': 'MFA coverage, stale accounts and email authentication are '
                     'invisible to the router. M365 passwords trigger OTP, so instead '
                     'the admin creates one read-only app registration (API key) and '
                     'the tool checks without any OTP.',
              'who': 'M365 Global/Privileged Role Admin; Domain Admin for the AD bind '
                     'user; nobody for the email domain check.',
              'time': '~5 minutes for M365, ~3 for AD',
              'sections': [{'heading': 'A. Microsoft 365 — create an app registration '
                                       '/ API key (check without OTP)',
                            'steps': ['Sign in to entra.microsoft.com as admin (the '
                                      'admin enters their own OTP here; the tool never '
                                      'sees it).',
                                      'Identity > Applications > App registrations > '
                                      'New registration.',
                                      'Name it, single tenant, no redirect URI, '
                                      'Register.',
                                      'Copy the Application (client) ID and Directory '
                                      '(tenant) ID from Overview.',
                                      'Certificates & secrets > New client secret, 90-day expiry, Add.',
                                      'Copy the secret Value now (not the Secret ID); '
                                      'it is shown only once.',
                                      'API permissions > Add a permission > Microsoft Graph > '
                                      'Application permissions: User.Read.All, '
                                      'Policy.Read.All, AuditLog.Read.All.',
                                      'Click Grant admin consent; all three must show '
                                      'Granted.',
                                      'Paste the three values into the fields below '
                                      'and run auto-checks.',
                                      'Delete the app registration after the audit.'],
                            'code': []},
                           {'heading': 'B. Active Directory — create a read-only bind '
                                       'user',
                            'steps': ['Open AD Users and Computers on the DC.',
                                      'Create a normal user, e.g. audit-bind, with a '
                                      'strong password.',
                                      'Do NOT add it to any admin group; a plain '
                                      'domain user can read the user list.',
                                      'Install ldap3 on the audit PC.',
                                      'Fill DC IP, bind user UPN and password below.',
                                      'Disable or delete the bind account after the '
                                      'audit.'],
                            'code': ['pip install ldap3']},
                           {'heading': 'C. Email domain — SPF/DKIM/DMARC (no login '
                                       'needed)',
                            'steps': ['Just type the email domain, e.g. company.com.',
                                      'Leave the selector blank if unsure (M365: '
                                      'selector1, Google: google).',
                                      'The tool reads public DNS only; no login '
                                      'needed.'],
                            'code': []}],
              'fill': ['AD server IP <- Domain Controller LAN IP (leave empty if none)',
                       'AD bind user <- like audit-bind@company.local',
                       'M365 tenant ID <- Directory (tenant) ID from Overview',
                       'M365 client ID <- Application (client) ID from Overview',
                       'M365 client secret <- the Value from Certificates & secrets '
                       '(not the Secret ID!)',
                       'Email domain <- company.com (domain only, no @)'],
              'verify': ['All three permissions show Granted.',
                         'Results show user, MFA and Conditional Access counts.'],
              'trouble': ['Wrong/expired secret — create a new one.',
                          'Grant admin consent; add UserAuthenticationMethod.Read.All '
                          'if the MFA report still returns 403.',
                          'Wrong DC IP/password, or ldap3 missing.',
                          'Check the real DKIM selector in the mail admin center.'],
              'safety': ['The app can only read; it cannot change anything or send '
                         'mail.',
                         'Never share the secret; delete the app after the audit.']},
 'siem': {'title': 'Point syslog at this PC (SIEM listener)',
          'title_en': 'Point syslog at this PC (SIEM listener)',
          'why': 'The tool opens a syslog listener on this PC and proves which devices '
                 'actually send logs. Only source/time/severity metadata is kept, '
                 'never message bodies.',
          'who': 'Admin of each log source.',
          'time': '~2 min per device + 1 min wait',
          'sections': [{'heading': 'Start the listener',
                        'steps': ['Owner/company name must be filled in STEP 1.',
                                  'Press Start syslog listener (UDP 5514).',
                                  'Allow inbound UDP 5514 in the PC firewall.',
                                  "Note this PC's LAN IP (ipconfig)."],
                        'code': ['ipconfig']},
                       {'heading': 'MikroTik syslog',
                        'steps': ['WinBox > System > Logging > Actions > remote.',
                                  'Set remote address/port, OK.',
                                  'Add a rule sending info/warning/error/critical to '
                                  'remote.',
                                  'Or paste the terminal commands.'],
                        'code': ['/system logging action set remote remote=<PC-IP> '
                                 'remote-port=5514',
                                 '/system logging add '
                                 'topics=info,warning,error,critical action=remote']},
                       {'heading': 'Other sources',
                        'steps': ['FortiGate syslog settings to this PC:5514.',
                                  'pfSense: Status > System Logs > Settings > Enable '
                                  'Remote Logging, server = <PC-IP>:5514। / pfSense '
                                  'remote logging.',
                                  'Linux rsyslog forwarding.',
                                  'Windows needs NXLog/Winlogbeat; otherwise skip it.'],
                        'code': ['*.* @<PC-IP>:5514']},
                       {'heading': 'Verify, then check',
                        'steps': ['Wait a minute, check status.',
                                  'List expected sources, run auto-checks.',
                                  'Generate a log event and re-check.'],
                        'code': []}],
          'fill': ['Syslog UDP port <- 5514 (must match the listener port)',
                   'Expected log sources <- MikroTik/firewall/server IPs, comma '
                   'separated'],
          'verify': ['Events above zero from the expected sources.'],
          'trouble': ['Firewall, wrong IP, or the logging rule action is not remote.',
                      'Configure the remaining devices.'],
          'safety': ['Remove the temporary rule or point it at the real SIEM '
                     'afterwards.',
                     'Message bodies are never stored.']},
 'cctv': {'title': 'Prepare CCTV / DVR / NVR access',
          'title_en': 'Prepare CCTV / DVR / NVR access',
          'why': 'Firmware age, default passwords and VLAN isolation need a login; the '
                 'tool reads device info only and never pulls video.',
          'who': 'CCTV/NVR admin। / CCTV/NVR administrator.',
          'time': '~2 minutes',
          'sections': [{'heading': 'Which IPs and login',
                        'steps': ['Scan first, then auto-fill targets.',
                                  'The NVR alone gives a lot; per-camera IPs verify '
                                  'each firmware.',
                                  'The same admin login used in the browser/iVMS.',
                                  'Enter the office subnet for the isolation check.'],
                        'code': []},
                       {'heading': 'If login fails',
                        'steps': ['Enable ISAPI/ONVIF in Integration Protocol '
                                  'settings.',
                                  'Enable ONVIF, create an ONVIF user if asked.',
                                  'Without ONVIF/ISAPI the result stays partial — that '
                                  'itself is a finding.',
                                  'Change default passwords; the tool never tries them '
                                  'itself.'],
                        'code': []}],
          'fill': ['Camera/NVR IPs <- auto-filled, or type the IP list',
                   'CCTV admin username/password ← NVR/camera admin login (memory '
                   'only)',
                   'Office user subnet <- e.g. 192.168.13.0/24'],
          'verify': ['Model and firmware per device in the results.'],
          'trouble': ['Wrong password, ISAPI/ONVIF off, or account lockout.',
                      'Scan first; scan the camera VLAN too.'],
          'safety': ['A viewer/operator account is enough where supported.',
                     'Video is never pulled.']},
 'backup': {'title': 'Prepare backup / NAS access',
            'title_en': 'Prepare backup / NAS access',
            'why': 'A backup claim is not proof: the tool verifies the newest backup '
                   'age and snapshot/immutability with a read-only NAS login.',
            'who': 'NAS/backup server admin। / NAS or backup-server admin.',
            'time': '~2 minutes',
            'sections': [{'heading': 'A. Synology NAS / Synology DSM',
                          'steps': ['Enter the NAS IP (DSM on port 5001).',
                                    'If DSM asks for OTP, use a temporary audit admin '
                                    'without OTP and delete it afterwards.',
                                    'Read-only DSM API checks only.'],
                          'code': []},
                         {'heading': 'Linux backup server — SSH / Other NAS via SSH',
                          'steps': ['Enable SSH on the NAS.',
                                    'Give the backup folder path for the age check.',
                                    'Snapshot presence is inferred; confirm in the '
                                    'questionnaire too.'],
                          'code': []},
                         {'heading': 'C. Cloud backup (Google Drive / M365 / Veeam '
                                     'cloud)',
                          'steps': ['Cloud backup cannot be auto-verified here; answer '
                                    'in the questionnaire with the last success date.',
                                    'Note the last restore test date too.'],
                          'code': []}],
            'fill': ['NAS / backup server IP ← LAN IP',
                     'NAS admin username/password ← DSM/SSH login (memory only)',
                     'Backup folder path <- optional, e.g. /volume1/backup'],
            'verify': ['Model, DSM version, shares and backup age in the results.'],
            'trouble': ['Wrong password or OTP blocking the API login.',
                        'Check DSM opens in a browser first.'],
            'safety': ['Delete the temporary user; disable SSH if unused.']},
 'wifi': {'title': 'Prepare Wi-Fi controller / AP access',
          'title_en': 'Prepare Wi-Fi controller / AP access',
          'why': 'WPA mode, guest isolation and AP firmware need a controller login to '
                 'verify.',
          'who': 'Wi-Fi controller/AP admin। / Wi-Fi controller or AP admin.',
          'time': '~2 minutes',
          'sections': [{'heading': 'A. UniFi controller / UniFi',
                        'steps': ['Enter the controller IP; both UniFi OS and classic '
                                  'ports are tried.',
                                  'Use a local controller admin, not the Ubiquiti '
                                  'cloud login.',
                                  'Set type to unifi.'],
                        'code': []},
                       {'heading': 'B. Other controller/AP (TP-Link Omada, MikroTik, '
                                   'standalone AP)',
                        'steps': ['Omada: generic surface check only.',
                                  'MikroTik Wi-Fi is covered by the STEP 1 audit.',
                                  'Standalone AP: its IP and admin login.',
                                  'Answer the rest in the questionnaire.'],
                        'code': []}],
          'fill': ['Wi-Fi controller / AP IP <- controller or AP LAN IP',
                   'Controller admin username/password ← local admin (memory only)',
                   'Type <- unifi or generic'],
          'verify': ['Per-SSID security mode and AP firmware for UniFi.'],
          'trouble': ['Use a local admin, not the cloud login.',
                      'Allow the audit PC through the inter-VLAN firewall '
                      'temporarily.'],
          'safety': ['Prefer a read-only admin; remove it afterwards.']},
 'mikrotik': {'title': 'Enable MikroTik services for STEP 1 deep audit',
              'title_en': 'Enable MikroTik services for STEP 1 deep audit',
              'why': 'WinBox is for humans; no tool can script it. The deep audit '
                     'needs www-ssl (REST), api-ssl or SSH — any one, restricted to '
                     'the audit PC IP.',
              'who': 'MikroTik admin.',
              'time': '~2 minutes',
              'sections': [{'heading': 'In WinBox',
                            'steps': ['Log in via WinBox.',
                                      'Enable www-ssl, api-ssl, ssh, Available From = '
                                      'audit PC IP/32 only.',
                                      'Disable telnet/ftp/www/api.',
                                      'Enable Traffic Flow to the audit PC on UDP '
                                      '2055.',
                                      'Ensure the input chain accepts the audit PC '
                                      'before any drop.',
                                      'Back in STEP 1, run the deep audit.'],
                            'code': []},
                           {'heading': 'Terminal commands',
                            'steps': ['Paste in WinBox Terminal with your audit PC '
                                      'IP.'],
                            'code': ['/ip service set www-ssl disabled=no '
                                     'address=<PC-IP>/32',
                                     '/ip service set api-ssl disabled=no '
                                     'address=<PC-IP>/32',
                                     '/ip service set ssh disabled=no '
                                     'address=<PC-IP>/32',
                                     '/ip service disable telnet,ftp,www,api',
                                     '/ip traffic-flow set enabled=yes interfaces=all',
                                     '/ip traffic-flow target add dst-address=<PC-IP> '
                                     'port=2055 version=9']}],
              'fill': ['Device <- mikrotik, IP <- 192.168.13.1 (your router IP)',
                       'Username/password ← MikroTik admin login (memory only)',
                       'NetFlow listen tick + port 2055 <- when Traffic Flow is on'],
              'verify': ['RouterOS version and all-device traffic in the deep-audit '
                         'result.'],
              'trouble': ['Services still off or Available From has the wrong IP.',
                          'Wrong password or missing api/rest policy in the user '
                          'group.',
                          'Wrong Traffic Flow target or listen off.'],
              'safety': ['Always restrict to the audit PC /32.',
                         'Disable unused services afterwards.']}}

# Order the wizard shows guides in (STEP 1 first, then STEP 4 groups).
GUIDE_ORDER = ["mikrotik", "endpoint", "identity", "siem", "cctv",
               "backup", "wifi"]


def guide_for(group_id):
    """Return the preparation guide for a group id, or None."""
    return GUIDES.get(group_id)


def guide_text(group_id):
    """Plain-text rendering (CLI `guides` command, README, tests)."""
    g = GUIDES.get(group_id)
    if not g:
        return ""
    out = [f"## {g['title']}", "",
           f"Why: {g['why']}", f"Who: {g['who']}",
           f"Time: {g['time']}", ""]
    for sec in g["sections"]:
        out.append(f"### {sec['heading']}")
        out += [f"{i}. {s}" for i, s in enumerate(sec["steps"], 1)]
        out += [f"    {c}" for c in sec.get("code", [])]
        out.append("")
    out.append("What goes in each field:")
    out += [f"- {x}" for x in g["fill"]]
    out.append("Verify:")
    out += [f"- {x}" for x in g["verify"]]
    out.append("Troubleshooting:")
    out += [f"- {x}" for x in g["trouble"]]
    out.append("Safety:")
    out += [f"- {x}" for x in g["safety"]]
    return "\n".join(out)
