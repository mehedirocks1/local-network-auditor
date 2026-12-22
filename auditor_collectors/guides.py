"""Step-by-step preparation guides for every wizard input group (v8.1).

Bengali first, English right after — simple language, because the person
completing each step is usually the client's IT admin, not the auditor.
Every guide answers, in order: why this input is needed, who must do it,
the exact clicks/commands, which value goes into which wizard field, how
to verify it worked, what to do when it fails, and how to remove the
access again after the audit.  No guide ever asks for an OTP, and no
guide asks anyone to weaken security beyond a scoped, removable,
read-only audit access.
"""

GUIDES = {
    "endpoint": {
        "title": "PC/Endpoint প্রস্তুতি — WinRM বা SSH চালু করা",
        "title_en": "Prepare endpoints — enable WinRM or SSH",
        "why": "Router থেকে কোন PC-তে antivirus/EDR আছে, firewall চালু আছে কিনা, "
               "disk encryption আছে কিনা দেখা যায় না। তাই tool প্রতিটা PC-তে "
               "read-only login করে নিজে যাচাই করে। OTP লাগে না — PC login-এ "
               "OTP থাকে না। / The router cannot see AV/EDR, host firewall or "
               "disk encryption on each PC, so the tool logs in read-only and "
               "checks itself. No OTP is involved.",
        "who": "প্রতিটা PC-তে local admin, অথবা domain admin (একবার Group Policy "
               "দিয়ে সব PC-তে চালু করা যায়)। / Local admin on each PC, or a "
               "domain admin (Group Policy can enable it on all PCs at once).",
        "time": "প্রতি PC ২ মিনিট / ~2 minutes per PC",
        "sections": [
            {"heading": "A. Windows PC — WinRM চালু (সবচেয়ে সহজ) / Enable WinRM",
             "steps": [
                 "PC-তে Start মেনুতে PowerShell লিখুন, ডান-ক্লিক করে "
                 "'Run as administrator' চালান। / Open PowerShell as administrator.",
                 "নিচের command গুলো একে একে paste করে Enter দিন। / Paste the "
                 "commands below one by one.",
                 "জিজ্ঞেস করলে Y চাপুন। শেষে 'WinRM service started' ধরনের লেখা "
                 "আসবে। / Press Y if asked.",
                 "এই audit PC থেকে test করুন: PowerShell-এ Test-NetConnection "
                 "<PC-IP> -Port 5985 — TcpTestSucceeded : True আসতে হবে। / "
                 "Test port 5985 from the audit PC.",
             ],
             "code": [
                 "Enable-PSRemoting -Force",
                 "Set-Item WSMan:\\localhost\\Service\\Auth\\Basic -Value $true",
                 "Set-Item WSMan:\\localhost\\Service\\AllowUnencrypted -Value $true",
                 "# audit শেষে বন্ধ করতে / remove after the audit:",
                 "# Disable-PSRemoting -Force",
             ]},
            {"heading": "B. Windows PC — OpenSSH বিকল্প / OpenSSH alternative",
             "steps": [
                 "Settings > System > Optional features > Add a feature > "
                 "'OpenSSH Server' install করুন। / Install OpenSSH Server.",
                 "Services-এ 'OpenSSH SSH Server' Automatic করে Start করুন, "
                 "অথবা admin PowerShell-এ নিচের command দিন। / Start the service.",
                 "Firewall-এ port 22 allow করুন (শুধু audit PC-র IP থেকে হলে ভালো)। "
                 "/ Allow TCP 22, ideally only from the audit PC.",
             ],
             "code": [
                 "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0",
                 "Start-Service sshd; Set-Service sshd -StartupType Automatic",
             ]},
            {"heading": "C. Linux PC/server — SSH / Linux endpoints",
             "steps": [
                 "SSH server না থাকলে install করুন (Ubuntu/Debian: sudo apt "
                 "install openssh-server)। / Install openssh-server if missing.",
                 "sudo systemctl enable --now ssh দিয়ে চালু করুন। / Enable SSH.",
                 "একটা সাধারণ user-ই যথেষ্ট — root login লাগবে না। / A normal "
                 "user is enough; root login is not required.",
             ],
             "code": ["sudo apt install -y openssh-server",
                      "sudo systemctl enable --now ssh"]},
            {"heading": "D. Domain-এর সব PC একসাথে / All domain PCs at once",
             "steps": [
                 "Domain Controller-এ Group Policy Management খুলুন, নতুন GPO "
                 "বানান 'Audit WinRM' নামে। / Create a GPO named 'Audit WinRM'.",
                 "Computer Configuration > Policies > Administrative Templates > "
                 "Windows Components > Windows Remote Management > WinRM Service > "
                 "'Allow remote server management through WinRM' = Enabled, "
                 "IPv4 filter-এ শুধু audit PC-র IP দিন। / Enable WinRM, "
                 "filtered to the audit PC IP only.",
                 "Windows Defender Firewall-এ inbound TCP 5985 শুধু audit PC-র "
                 "IP থেকে allow করুন। / Allow inbound 5985 from the audit PC only.",
                 "PC গুলোতে gpupdate /force চালান বা restart দিন। / Run "
                 "gpupdate /force on the PCs.",
             ],
             "code": ["gpupdate /force"]},
        ],
        "fill": [
            "Endpoint IPs ← scan থেকে auto-fill হয়; না হলে PC গুলোর IP comma দিয়ে লিখুন",
            "Admin username ← PC-র admin user (domain হলে DOMAIN\\user)",
            "Admin password ← ওই user-এর password (memory only, save হয় না)",
        ],
        "verify": [
            "Scan-এ PC-র পাশে port 5985/5986 বা 22 দেখা যাচ্ছে কিনা দেখুন। / "
            "The scan shows 5985/5986 or 22 open on the PC.",
            "Auto-check চালালে প্রতি PC-র AV/EDR, firewall, encryption ফলাফল "
            "আসবে। / Auto-check lists AV/EDR, firewall and encryption per PC.",
        ],
        "trouble": [
            "401 / login rejected → username/password ভুল, অথবা Basic auth চালু "
            "হয়নি (section A-র ২য় command)। / Wrong credentials or Basic auth off.",
            "Unreachable → WinRM/SSH চালু নেই বা firewall আটকাচ্ছে; PC-তে "
            "Get-Service WinRM দেখুন। / Service off or firewall blocking.",
            "Workgroup PC-তে (domain ছাড়া) audit PC-তে একবার TrustedHosts "
            "লাগতে পারে: Set-Item WSMan:\\localhost\\Client\\TrustedHosts "
            "-Value '<PC-IP>' — audit শেষে খালি করে দিন। / Workgroup PCs may "
            "need TrustedHosts on the audit PC; clear it afterwards.",
        ],
        "safety": [
            "শুধু audit-এর সময় চালু রাখুন, শেষে Disable-PSRemoting -Force দিয়ে "
            "বন্ধ করুন। / Turn WinRM off again after the audit.",
            "Password কখনো save/log/report হয় না — শুধু memory-তে একবার ব্যবহার "
            "হয়। / The password is used once in memory, never stored.",
        ],
    },
    "identity": {
        "title": "AD / Microsoft 365 / Email domain প্রস্তুতি",
        "title_en": "Prepare AD, Microsoft 365 app registration and email domain",
        "why": "কে MFA ব্যবহার করছে, কোন account বহুদিন বন্ধ পড়ে আছে, SPF/DKIM/"
               "DMARC ঠিক আছে কিনা — এগুলো router থেকে দেখা যায় না। M365-এ "
               "password দিলে OTP আসে, তাই tool password চায় না: admin একবার "
               "একটা read-only 'app registration' (API key) বানিয়ে দিলে OTP "
               "ছাড়াই check হয়। / MFA coverage, stale accounts and email "
               "authentication are invisible to the router. M365 passwords "
               "trigger OTP, so instead the admin creates one read-only app "
               "registration (API key) and the tool checks without any OTP.",
        "who": "M365: Global Admin বা Privileged Role Admin। AD: Domain Admin "
               "(শুধু bind user বানাতে)। Email domain: কেউ না — শুধু domain নাম। "
               "/ M365 Global/Privileged Role Admin; Domain Admin for the AD "
               "bind user; nobody for the email domain check.",
        "time": "M365 app registration ৫ মিনিট, AD bind user ৩ মিনিট / "
                "~5 minutes for M365, ~3 for AD",
        "sections": [
            {"heading": "A. Microsoft 365 — app registration / API key বানানো "
                        "(OTP ছাড়া check-এর উপায়)",
             "steps": [
                 "Browser-এ entra.microsoft.com খুলুন, admin account দিয়ে login "
                 "করুন (এখানে OTP আসতে পারে — সেটা admin নিজে দেবেন, tool-কে "
                 "OTP দিতে হবে না)। / Sign in to entra.microsoft.com as admin "
                 "(the admin enters their own OTP here; the tool never sees it).",
                 "বাম মেনু: Identity > Applications > App registrations > "
                 "+ New registration। / Identity > Applications > App "
                 "registrations > New registration.",
                 "Name দিন: Local Network Auditor (read-only)। Supported account "
                 "types: 'Accounts in this organizational directory only'। "
                 "Redirect URI খালি রাখুন। Register চাপুন। / Name it, single "
                 "tenant, no redirect URI, Register.",
                 "Overview পেজ থেকে দুটো মান copy করুন: 'Application (client) "
                 "ID' আর 'Directory (tenant) ID'। / Copy the Application "
                 "(client) ID and Directory (tenant) ID from Overview.",
                 "বাম মেনু: Certificates & secrets > + New client secret। "
                 "Description: audit, Expires: 90 days (audit শেষে delete করে "
                 "দেবেন)। Add চাপুন। / Add a client secret, 90-day expiry.",
                 "Secret-এর 'Value' কলামটা এখনই copy করুন — পেজ ছাড়লেই আর "
                 "দেখা যাবে না। 'Secret ID' নয়, 'Value' লাগবে। / Copy the "
                 "secret Value now (not the Secret ID); it is shown only once.",
                 "বাম মেনু: API permissions > + Add a permission > Microsoft "
                 "Graph > Application permissions। খুঁজে tick দিন: "
                 "User.Read.All, Policy.Read.All, AuditLog.Read.All। Add "
                 "permissions চাপুন। / Add those three read-only Graph "
                 "application permissions.",
                 "একই পেজে 'Grant admin consent for <company>' বাটন চাপুন, Yes "
                 "দিন। তিনটাতেই সবুজ tick 'Granted' দেখাতে হবে — এটা ছাড়া "
                 "tool 403 পাবে। / Click Grant admin consent; all three must "
                 "show Granted.",
                 "নিচের field গুলোতে tenant ID, client ID, secret Value বসিয়ে "
                 "Run auto-checks চাপুন। / Paste the three values into the "
                 "fields below and run auto-checks.",
                 "Audit শেষে: App registrations > এই app > Delete — API key "
                 "চিরতরে বন্ধ। / Delete the app registration after the audit.",
             ],
             "code": []},
            {"heading": "B. Active Directory — read-only bind user বানানো",
             "steps": [
                 "Domain Controller-এ Active Directory Users and Computers "
                 "খুলুন। / Open AD Users and Computers on the DC.",
                 "Users-এ ডান-ক্লিক > New > User। নাম দিন audit-bind (উদাহরণ)। "
                 "শক্ত password দিন, 'Password never expires' দেবেন না। / "
                 "Create a normal user, e.g. audit-bind, with a strong password.",
                 "এই user-কে কোনো admin group-এ দেবেন না — সাধারণ Domain User "
                 "হিসেবেই AD-র user তালিকা পড়া যায়। / Do NOT add it to any "
                 "admin group; a plain domain user can read the user list.",
                 "Audit PC-তে একবার: pip install ldap3 (না থাকলে tool শুধু "
                 "port reachable কিনা বলবে)। / Install ldap3 on the audit PC.",
                 "নিচে DC-র IP, bind user (audit-bind@company.local আকারে), "
                 "password বসান। / Fill DC IP, bind user UPN and password below.",
                 "Audit শেষে audit-bind account Disable/Delete করে দিন। / "
                 "Disable or delete the bind account after the audit.",
             ],
             "code": ["pip install ldap3"]},
            {"heading": "C. Email domain — SPF/DKIM/DMARC (login লাগে না)",
             "steps": [
                 "শুধু company-র email domain লিখুন, যেমন company.com। / Just "
                 "type the email domain, e.g. company.com.",
                 "DKIM selector না জানলে খালি রাখুন — Microsoft 365-এ সাধারণত "
                 "selector1, Google Workspace-এ google। / Leave the selector "
                 "blank if unsure (M365: selector1, Google: google).",
                 "Tool public DNS পড়ে যাচাই করে — কোনো password/OTP লাগে না। / "
                 "The tool reads public DNS only; no login needed.",
             ],
             "code": []},
        ],
        "fill": [
            "AD server IP ← Domain Controller-এর LAN IP (না থাকলে খালি)",
            "AD bind user ← audit-bind@company.local আকারে",
            "M365 tenant ID ← Overview-এর Directory (tenant) ID",
            "M365 client ID ← Overview-এর Application (client) ID",
            "M365 client secret ← Certificates & secrets-এর Value (Secret ID নয়!)",
            "Email domain ← company.com (শুধু domain, @ ছাড়া)",
        ],
        "verify": [
            "API permissions পেজে তিনটাতেই 'Granted for ...' সবুজ tick। / All "
            "three permissions show Granted.",
            "Auto-check ফলাফলে M365 user সংখ্যা, MFA registered সংখ্যা, "
            "Conditional Access policy সংখ্যা আসবে। / Results show user, MFA "
            "and Conditional Access counts.",
        ],
        "trouble": [
            "Graph token HTTP 401 → secret ভুল বা মেয়াদ শেষ; নতুন secret বানিয়ে "
            "Value আবার copy করুন। / Wrong/expired secret — create a new one.",
            "HTTP 403 → admin consent দেওয়া হয়নি, বা permission কম। Section A-র "
            "৭–৮ নম্বর ধাপ আবার করুন; MFA report-এ 403 এলে "
            "UserAuthenticationMethod.Read.All-ও যোগ করে consent দিন। / Grant "
            "admin consent; add UserAuthenticationMethod.Read.All if the MFA "
            "report still returns 403.",
            "AD LDAP failed → DC IP ভুল, bind password ভুল, বা ldap3 install "
            "নেই। / Wrong DC IP/password, or ldap3 missing.",
            "DKIM MISSING দেখালে selector ভুল হতে পারে — M365 admin center > "
            "Settings > Domains-এ আসল selector দেখুন। / Check the real DKIM "
            "selector in the mail admin center.",
        ],
        "safety": [
            "App registration শুধু পড়তে পারে (Read.All) — কিছু বদলাতে, মুছতে "
            "বা mail পাঠাতে পারে না। / The app can only read; it cannot change "
            "anything or send mail.",
            "Secret Value কারো সঙ্গে share করবেন না; audit শেষে app delete করে "
            "দিন। / Never share the secret; delete the app after the audit.",
        ],
    },
    "siem": {
        "title": "Central logging / SIEM — syslog পাঠানো চালু করা",
        "title_en": "Point syslog at this PC (SIEM listener)",
        "why": "Log আসলেই কোথাও জমা হচ্ছে কিনা মুখের কথায় বোঝা যায় না। Tool "
               "এই PC-তে একটা syslog listener খোলে; MikroTik/firewall/server "
               "থেকে log পাঠালে tool নিজে দেখে প্রমাণ দেয় কোন কোন device log "
               "পাঠাচ্ছে। Message-এর ভেতরের লেখা save হয় না — শুধু source, "
               "সময়, severity। / The tool opens a syslog listener on this PC "
               "and proves which devices actually send logs. Only source/time/"
               "severity metadata is kept, never message bodies.",
        "who": "MikroTik/firewall/server-এর admin। / Admin of each log source.",
        "time": "প্রতি device ২ মিনিট + ১ মিনিট অপেক্ষা / ~2 min per device + 1 min wait",
        "sections": [
            {"heading": "A. প্রথমে এই PC-তে listener চালু করুন / Start the listener",
             "steps": [
                 "STEP 1-এ owner/company নাম দেওয়া থাকতে হবে (consent)। / "
                 "Owner/company name must be filled in STEP 1.",
                 "নিচে 'Start syslog listener' চাপুন। LISTENING দেখাবে, port "
                 "সাধারণত 5514। / Press Start syslog listener (UDP 5514).",
                 "Windows Firewall জিজ্ঞেস করলে Allow করুন; না এলে Firewall-এ "
                 "inbound UDP 5514 allow করুন। / Allow inbound UDP 5514 in the "
                 "PC firewall.",
                 "এই PC-র LAN IP নোট করুন (STEP 1-এর guide-এ দেখানো আছে, "
                 "অথবা cmd-তে ipconfig)। / Note this PC's LAN IP (ipconfig).",
             ],
             "code": ["ipconfig"]},
            {"heading": "B. MikroTik থেকে log পাঠানো / MikroTik syslog",
             "steps": [
                 "WinBox > System > Logging > Actions ট্যাব > remote-এ "
                 "ডাবল-ক্লিক। / WinBox > System > Logging > Actions > remote.",
                 "Remote Address = এই PC-র IP, Remote Port = 5514, Syslog "
                 "format = default। OK। / Set remote address/port, OK.",
                 "Rules ট্যাবে + দিয়ে Topics: info,warning,error,critical আর "
                 "Action: remote যোগ করুন (আগে থেকে থাকলে শুধু action বদলান)। "
                 "/ Add a rule sending info/warning/error/critical to remote.",
                 "অথবা WinBox Terminal-এ নিচের command paste করুন "
                 "(<PC-IP> বদলে আসল IP দিন)। / Or paste the terminal commands.",
             ],
             "code": [
                 "/system logging action set remote remote=<PC-IP> remote-port=5514",
                 "/system logging add topics=info,warning,error,critical action=remote",
             ]},
            {"heading": "C. Firewall / Linux server থেকে log / Other sources",
             "steps": [
                 "FortiGate: Log & Report > Log Settings > Send logs to syslog "
                 "> IP = এই PC, port 5514, facility local7। / FortiGate syslog "
                 "settings to this PC:5514.",
                 "pfSense: Status > System Logs > Settings > Enable Remote "
                 "Logging, server = <PC-IP>:5514। / pfSense remote logging.",
                 "Linux: /etc/rsyslog.d/90-audit.conf-এ নিচের line দিয়ে "
                 "systemctl restart rsyslog। / Linux rsyslog forwarding.",
                 "Windows Server: নিজে syslog পাঠায় না — NXLog/Winlogbeat "
                 "লাগে; না থাকলে এই source skip করে questionnaire-এ উত্তর "
                 "দিন। / Windows needs NXLog/Winlogbeat; otherwise skip it.",
             ],
             "code": ["*.* @<PC-IP>:5514"]},
            {"heading": "D. যাচাই ও report / Verify, then check",
             "steps": [
                 "১ মিনিট অপেক্ষা করুন, তারপর 'Listener status' চাপুন — events "
                 "সংখ্যা আর source IP দেখা উচিত। / Wait a minute, check status.",
                 "Expected sources-এ যেসব IP থেকে log আসার কথা লিখুন, তারপর "
                 "Run auto-checks চাপুন। / List expected sources, run auto-checks.",
                 "কিছু না এলে MikroTik-এ একটা log তৈরি করুন (যেমন ভুল login "
                 "চেষ্টা) আর আবার status দেখুন। / Generate a log event and "
                 "re-check.",
             ],
             "code": []},
        ],
        "fill": [
            "Syslog UDP port ← 5514 (listener-এর port-এর সঙ্গে মিলিয়ে)",
            "Expected log sources ← MikroTik/firewall/server-এর IP গুলো comma দিয়ে",
        ],
        "verify": [
            "Listener status-এ events > 0 এবং source তালিকায় প্রত্যাশিত IP। / "
            "Events above zero from the expected sources.",
        ],
        "trouble": [
            "Events 0 → PC firewall UDP 5514 আটকাচ্ছে, ভুল PC IP দেওয়া হয়েছে, "
            "বা device-এ rule-এর action remote নয়। / Firewall, wrong IP, or "
            "the logging rule action is not remote.",
            "শুধু একটা source আসছে → বাকি device গুলোতে section B/C করা হয়নি। "
            "/ Configure the remaining devices.",
        ],
        "safety": [
            "Audit শেষে MikroTik-এর logging rule সরিয়ে দিন বা আসল SIEM-এর "
            "দিকে ঘুরিয়ে দিন। / Remove the temporary rule or point it at the "
            "real SIEM afterwards.",
            "Log-এর ভেতরের লেখা tool save করে না। / Message bodies are never stored.",
        ],
    },
    "cctv": {
        "title": "CCTV / DVR / NVR প্রস্তুতি",
        "title_en": "Prepare CCTV / DVR / NVR access",
        "why": "Camera-র firmware পুরনো কিনা, default password রয়ে গেছে কিনা, "
               "camera office network থেকে আলাদা (VLAN) কিনা — scan দিয়ে শুধু "
               "IP দেখা যায়, ভেতরের তথ্য login ছাড়া পাওয়া যায় না। Tool শুধু "
               "device info পড়ে, video দেখে না/নে না। / Firmware age, default "
               "passwords and VLAN isolation need a login; the tool reads "
               "device info only and never pulls video.",
        "who": "CCTV/NVR admin। / CCTV/NVR administrator.",
        "time": "২ মিনিট / ~2 minutes",
        "sections": [
            {"heading": "A. কোন IP, কোন login / Which IPs and login",
             "steps": [
                 "আগে STEP 2 scan চালান, তারপর এখানে 'Auto-fill targets from "
                 "scan' চাপুন — RTSP (554) port-ওয়ালা device গুলো বসে যাবে। / "
                 "Scan first, then auto-fill targets.",
                 "NVR থাকলে শুধু NVR-এর IP দিলেই অনেক তথ্য পাওয়া যায়; প্রতিটা "
                 "camera আলাদা দিলে firmware আলাদা করে যাচাই হয়। / The NVR "
                 "alone gives a lot; per-camera IPs verify each firmware.",
                 "Admin username/password দিন — যেটা দিয়ে browser/iVMS-এ login "
                 "করেন। / The same admin login used in the browser/iVMS.",
                 "Office user subnet লিখুন (যেমন 192.168.13.0/24) — camera ওই "
                 "subnet-এ থাকলে isolation FAIL দেখাবে। / Enter the office "
                 "subnet for the isolation check.",
             ],
             "code": []},
            {"heading": "B. Login কাজ না করলে camera-তে যা চালু করবেন / If login fails",
             "steps": [
                 "Hikvision: browser-এ camera IP খুলে login > Configuration > "
                 "Network > Advanced > Integration Protocol > 'Enable ISAPI' "
                 "tick দিন (নতুন firmware-এ ONVIF-ও ওখানেই)। / Enable ISAPI/"
                 "ONVIF in Integration Protocol settings.",
                 "Dahua: Settings > Network > ONVIF চালু করুন; প্রয়োজনে আলাদা "
                 "ONVIF user বানান। / Enable ONVIF, create an ONVIF user if asked.",
                 "অন্য brand: ONVIF চালু আছে কিনা দেখুন; না থাকলে tool শুধু "
                 "RTSP/port তথ্য দিয়ে partial report দেবে। / Without ONVIF/ISAPI "
                 "the result stays partial — that itself is a finding.",
                 "Default password (admin/admin, 12345 ইত্যাদি) থাকলে tool flag "
                 "করবে — সঙ্গে সঙ্গে বদলে ফেলুন। Tool নিজে default password "
                 "চেষ্টা করে না। / Change default passwords; the tool never "
                 "tries them itself.",
             ],
             "code": []},
        ],
        "fill": [
            "Camera/NVR IPs ← auto-fill অথবা হাতে লেখা IP তালিকা",
            "CCTV admin username/password ← NVR/camera admin login (memory only)",
            "Office user subnet ← যেমন 192.168.13.0/24",
        ],
        "verify": [
            "Auto-check ফলাফলে প্রতি device-এর model + firmware version আসবে। / "
            "Model and firmware per device in the results.",
        ],
        "trouble": [
            "Login rejected (401) → password ভুল, ISAPI/ONVIF বন্ধ, বা account "
            "lock (কয়েকবার ভুল চেষ্টায় lock হয় — ১০ মিনিট অপেক্ষা করুন)। / "
            "Wrong password, ISAPI/ONVIF off, or account lockout.",
            "কোনো target নেই → আগে scan চালান, camera অন্য VLAN-এ থাকলে তার "
            "subnet আলাদা scan করুন। / Scan first; scan the camera VLAN too.",
        ],
        "safety": [
            "সম্ভব হলে শুধু-দেখার (viewer/operator) account দিন, admin না হলেও "
            "চলে। / A viewer/operator account is enough where supported.",
            "Video কখনো নেওয়া হয় না। / Video is never pulled.",
        ],
    },
    "backup": {
        "title": "Backup / NAS প্রস্তুতি",
        "title_en": "Prepare backup / NAS access",
        "why": "'Backup আছে' বললেই হয় না — শেষ backup কবে হয়েছে, snapshot/"
               "immutable কপি আছে কিনা, ransomware এলে ফেরত পাওয়া যাবে কিনা "
               "যাচাই করতে NAS-এ read-only login লাগে। / A backup claim is not "
               "proof: the tool verifies the newest backup age and snapshot/"
               "immutability with a read-only NAS login.",
        "who": "NAS/backup server admin। / NAS or backup-server admin.",
        "time": "২ মিনিট / ~2 minutes",
        "sections": [
            {"heading": "A. Synology NAS / Synology DSM",
             "steps": [
                 "NAS-এর IP দিন (DSM সাধারণত https://<IP>:5001)। / Enter the "
                 "NAS IP (DSM on port 5001).",
                 "Admin username/password দিন। OTP চালু থাকলে DSM API login-এ "
                 "OTP চাইতে পারে — তখন আলাদা একটা audit admin user বানিয়ে "
                 "তাতে OTP বন্ধ রাখুন, audit শেষে delete করুন। / If DSM asks "
                 "for OTP, use a temporary audit admin without OTP and delete "
                 "it afterwards.",
                 "Tool DSM API দিয়ে model, DSM version, share তালিকা পড়ে — "
                 "কিছু বদলায় না। / Read-only DSM API checks only.",
             ],
             "code": []},
            {"heading": "B. অন্য NAS / Linux backup server — SSH / Other NAS via SSH",
             "steps": [
                 "NAS/server-এ SSH চালু করুন (Synology: Control Panel > "
                 "Terminal & SNMP > Enable SSH; QNAP: Control Panel > Telnet/"
                 "SSH)। / Enable SSH on the NAS.",
                 "Backup folder-এর path জানা থাকলে লিখুন (যেমন "
                 "/volume1/backup) — tool সবচেয়ে নতুন file-এর বয়স দেখবে। / "
                 "Give the backup folder path for the age check.",
                 "Snapshot আছে কিনা tool folder/subvolume দেখে আন্দাজ করে; "
                 "নিশ্চিত হতে questionnaire-এও উত্তর দিন। / Snapshot presence "
                 "is inferred; confirm in the questionnaire too.",
             ],
             "code": []},
            {"heading": "C. Cloud backup (Google Drive / M365 / Veeam cloud)",
             "steps": [
                 "এই tool cloud backup সরাসরি যাচাই করতে পারে না — ওই item "
                 "questionnaire-এ উত্তর দিন, শেষ সফল backup-এর তারিখ report-এ "
                 "লিখে রাখুন। / Cloud backup cannot be auto-verified here; "
                 "answer in the questionnaire with the last success date.",
                 "Restore test কবে করেছেন সেটাও questionnaire-এ দিন — backup "
                 "থাকা আর restore হওয়া এক জিনিস নয়। / Note the last restore "
                 "test date too.",
             ],
             "code": []},
        ],
        "fill": [
            "NAS / backup server IP ← LAN IP",
            "NAS admin username/password ← DSM/SSH login (memory only)",
            "Backup folder path ← ঐচ্ছিক, যেমন /volume1/backup",
        ],
        "verify": [
            "ফলাফলে NAS model, DSM version, share তালিকা ও backup বয়স আসবে। / "
            "Model, DSM version, shares and backup age in the results.",
        ],
        "trouble": [
            "DSM login rejected → password ভুল বা OTP বাধা (section A দেখুন)। / "
            "Wrong password or OTP blocking the API login.",
            "কিছুই আসছে না → NAS অন্য subnet-এ, বা DSM port বদলানো; browser-এ "
            "https://<IP>:5001 খোলে কিনা আগে দেখুন। / Check DSM opens in a "
            "browser first.",
        ],
        "safety": [
            "Audit শেষে temporary audit user delete করুন, SSH দরকার না হলে বন্ধ "
            "করুন। / Delete the temporary user; disable SSH if unused.",
        ],
    },
    "wifi": {
        "title": "Wi-Fi controller / AP প্রস্তুতি",
        "title_en": "Prepare Wi-Fi controller / AP access",
        "why": "SSID-তে WPA3 আছে নাকি পুরনো WPA2/WEP, guest Wi-Fi office network "
               "থেকে আলাদা কিনা, AP firmware পুরনো কিনা — এগুলো controller-এ "
               "login ছাড়া নিশ্চিত হওয়া যায় না। / WPA mode, guest isolation "
               "and AP firmware need a controller login to verify.",
        "who": "Wi-Fi controller/AP admin। / Wi-Fi controller or AP admin.",
        "time": "২ মিনিট / ~2 minutes",
        "sections": [
            {"heading": "A. UniFi controller / UniFi",
             "steps": [
                 "Controller-এর IP দিন (UniFi OS হলে https://<IP>, classic "
                 "controller হলে https://<IP>:8443 — tool দুটোই চেষ্টা করে)। / "
                 "Enter the controller IP; both UniFi OS and classic ports are tried.",
                 "Local admin username/password দিন। Ubiquiti cloud account-এর "
                 "password নয় — controller-এর local admin লাগবে (Settings > "
                 "Admins-এ বানানো যায়)। OTP থাকলে local admin-এ OTP থাকে না। / "
                 "Use a local controller admin, not the Ubiquiti cloud login.",
                 "Type field-এ unifi লিখুন। / Set type to unifi.",
             ],
             "code": []},
            {"heading": "B. অন্য controller/AP (TP-Link Omada, MikroTik, standalone AP)",
             "steps": [
                 "Omada controller হলে IP + admin login দিন, type generic লিখুন "
                 "— tool পৌঁছানো যায় কিনা আর surface check করবে, বিস্তারিত "
                 "WLAN তথ্য UniFi-র মতো পাওয়া নাও যেতে পারে। / Omada: generic "
                 "surface check only.",
                 "MikroTik Wi-Fi হলে STEP 1-এর MikroTik audit-ই মূল তথ্য দেবে; "
                 "এখানে AP IP দিয়ে generic রাখুন। / MikroTik Wi-Fi is covered "
                 "by the STEP 1 audit.",
                 "Standalone AP (controller নেই) হলে AP-র IP + admin login দিন। "
                 "/ Standalone AP: its IP and admin login.",
                 "যা auto-check-এ ধরা পড়বে না, questionnaire-এ উত্তর দিন "
                 "(WPA3, guest isolation, WPS বন্ধ কিনা)। / Answer the rest in "
                 "the questionnaire.",
             ],
             "code": []},
        ],
        "fill": [
            "Wi-Fi controller / AP IP ← controller বা AP-র LAN IP",
            "Controller admin username/password ← local admin (memory only)",
            "Type ← unifi অথবা generic",
        ],
        "verify": [
            "UniFi হলে ফলাফলে প্রতি SSID-র security mode (WPA2/WPA3/open) আর "
            "AP firmware আসবে। / Per-SSID security mode and AP firmware for UniFi.",
        ],
        "trouble": [
            "Login failed → cloud password দিয়েছেন কিনা দেখুন; local admin "
            "বানিয়ে আবার চেষ্টা করুন। / Use a local admin, not the cloud login.",
            "Controller অন্য VLAN-এ থাকলে audit PC থেকে পৌঁছানো যাবে না — "
            "সাময়িকভাবে firewall-এ audit PC-কে allow করুন। / Allow the audit "
            "PC through the inter-VLAN firewall temporarily.",
        ],
        "safety": [
            "সম্ভব হলে read-only admin বানান (UniFi: Settings > Admins > "
            "role Read Only), audit শেষে সরিয়ে দিন। / Prefer a read-only "
            "admin; remove it afterwards.",
        ],
    },
    "mikrotik": {
        "title": "MikroTik service চালু করা (STEP 1)",
        "title_en": "Enable MikroTik services for STEP 1 deep audit",
        "why": "WinBox (8291) দিয়ে মানুষ login করতে পারে, কিন্তু কোনো script/tool "
               "WinBox protocol দিয়ে ঢুকতে পারে না। সব device-এর traffic, "
               "firewall, DHCP দেখতে tool-এর দরকার www-ssl (REST), api-ssl বা "
               "SSH — যেকোনো একটা চালু থাকলেই হবে, শুধু audit PC-র IP থেকে। / "
               "WinBox is for humans; no tool can script it. The deep audit "
               "needs www-ssl (REST), api-ssl or SSH — any one, restricted to "
               "the audit PC IP.",
        "who": "MikroTik admin (WinBox login যার কাছে আছে)। / MikroTik admin.",
        "time": "২ মিনিট / ~2 minutes",
        "sections": [
            {"heading": "A. WinBox দিয়ে (click করে) / In WinBox",
             "steps": [
                 "WinBox খুলে MikroTik IP/MAC দিয়ে login করুন। / Log in via WinBox.",
                 "IP > Services: www-ssl, api-ssl, ssh — তিনটাই enable করুন। "
                 "প্রতিটাতে ডাবল-ক্লিক করে Available From-এ শুধু audit PC-র "
                 "IP/32 দিন। / Enable www-ssl, api-ssl, ssh, Available From = "
                 "audit PC IP/32 only.",
                 "একই স্ক্রিনে telnet, ftp, www, api (plain) disable করুন — "
                 "এগুলো clear-text, নিরাপদ নয়। / Disable telnet/ftp/www/api.",
                 "সব device traffic-এর জন্য IP > Traffic Flow: Enabled tick, "
                 "Interfaces = all; Targets ট্যাবে + দিয়ে Dst. Address = audit "
                 "PC IP, Port 2055, Version 9। / Enable Traffic Flow to the "
                 "audit PC on UDP 2055.",
                 "IP > Firewall > Filter: input chain-এ audit PC-র IP accept "
                 "rule drop rule-এর আগে আছে কিনা দেখুন। / Ensure the input "
                 "chain accepts the audit PC before any drop.",
                 "এই wizard-এর STEP 1-এ ফিরে MikroTik IP, admin user/password "
                 "দিয়ে Deep audit চালান। / Back in STEP 1, run the deep audit.",
             ],
             "code": []},
            {"heading": "B. Terminal command দিয়ে (copy-paste) / Terminal commands",
             "steps": [
                 "WinBox > New Terminal খুলুন, <PC-IP> বদলে audit PC-র আসল IP "
                 "বসিয়ে নিচের line গুলো paste করুন। STEP 1-এর guide-এ আপনার "
                 "PC IP বসানো ready command-ও আছে। / Paste in WinBox Terminal "
                 "with your audit PC IP.",
             ],
             "code": [
                 "/ip service set www-ssl disabled=no address=<PC-IP>/32",
                 "/ip service set api-ssl disabled=no address=<PC-IP>/32",
                 "/ip service set ssh disabled=no address=<PC-IP>/32",
                 "/ip service disable telnet,ftp,www,api",
                 "/ip traffic-flow set enabled=yes interfaces=all",
                 "/ip traffic-flow target add dst-address=<PC-IP> port=2055 version=9",
             ]},
        ],
        "fill": [
            "Device ← mikrotik, IP ← 192.168.13.1 (আপনার router IP)",
            "Username/password ← MikroTik admin login (memory only)",
            "NetFlow listen tick + port 2055 ← Traffic Flow চালু করলে",
        ],
        "verify": [
            "Deep audit ফলাফলে RouterOS version, সব device-এর traffic table, "
            "DHCP/ARP/firewall তথ্য আসবে। / RouterOS version and all-device "
            "traffic in the deep-audit result.",
        ],
        "trouble": [
            "REST/API/SSH সব ConnectionRefused → service গুলো এখনো বন্ধ, অথবা "
            "Available From-এ অন্য IP দেওয়া। Section A আবার দেখুন। / Services "
            "still off or Available From has the wrong IP.",
            "Login rejected → admin password ভুল, বা user-এর group-এ api/rest "
            "policy নেই (System > Users > Groups)। / Wrong password or missing "
            "api/rest policy in the user group.",
            "Traffic table খালি → Traffic Flow target ভুল IP/port, বা NetFlow "
            "listen tick দেওয়া হয়নি। / Wrong Traffic Flow target or listen off.",
        ],
        "safety": [
            "Available From সবসময় শুধু audit PC-র /32 রাখুন — পুরো network-এর "
            "জন্য খুলবেন না। / Always restrict to the audit PC /32.",
            "Audit শেষে দরকার না হলে www-ssl/api-ssl বন্ধ করে দিন; SSH রাখলে "
            "শক্ত password + সীমিত IP রাখুন। / Disable unused services afterwards.",
        ],
    },
}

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
    out = [f"## {g['title']} / {g['title_en']}", "",
           f"কেন / Why: {g['why']}", f"কে করবেন / Who: {g['who']}",
           f"সময় / Time: {g['time']}", ""]
    for sec in g["sections"]:
        out.append(f"### {sec['heading']}")
        out += [f"{i}. {s}" for i, s in enumerate(sec["steps"], 1)]
        out += [f"    {c}" for c in sec.get("code", [])]
        out.append("")
    out.append("কোন field-এ কী বসাবেন / What goes in each field:")
    out += [f"- {x}" for x in g["fill"]]
    out.append("যাচাই / Verify:")
    out += [f"- {x}" for x in g["verify"]]
    out.append("সমস্যা হলে / Troubleshooting:")
    out += [f"- {x}" for x in g["trouble"]]
    out.append("নিরাপত্তা / Safety:")
    out += [f"- {x}" for x in g["safety"]]
    return "\n".join(out)
