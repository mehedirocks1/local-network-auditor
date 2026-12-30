<div align="center">

# 🛡️ Local Network Auditor

### Can an attacker hop from one PC to every PC in your office?

**One free tool that audits your whole office LAN — MikroTik, firewall, every PC, email security — and hands you a board-ready report in minutes.**

[![Version](https://img.shields.io/badge/version-11.0.0-2dd4bf)](https://github.com/mehedirocks1/local-network-auditor/releases)
[![Python](https://img.shields.io/badge/python-3.x%20stdlib%20only-3776ab)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-64748b)](#quick-start)
[![Tests](https://img.shields.io/badge/tests-80%2F80%20passing-22c55e)](#)
[![License](https://img.shields.io/badge/license-MIT-f59e0b)](LICENSE)

![Local Network Auditor report](docs/hero.png)

**[⬇ Download](https://github.com/mehedirocks1/local-network-auditor) · [🌐 Landing page](https://mehedirocks1.github.io/local-network-auditor.html) · [💼 Monthly retainer](https://infrizo.com/sme-cyber-ai-retainer) · [✉️ Free premium code](mailto:info@infrizo.com)**

</div>

---

## Why this exists

Most small offices run one flat network: every PC can see every PC, the
router password is from 2019, and nobody knows which ex-employee still has
access. One infected laptop then becomes every laptop. Local Network
Auditor shows you that picture — from inside your own LAN, defensively,
aligned with **CISA** Cybersecurity Performance Goals — and tells you
exactly what is missing.

## What it checks

| Area | What you get |
|---|---|
| 🪱 Worm / hop risk | Can malware spread PC-to-PC? Flat-LAN and segmentation verdict |
| 🔥 MikroTik / router / firewall | Deep REST/API/SSH audit, Torch, conntrack, NetFlow all-device traffic |
| 🖥️ Every device on the LAN | Subnet scan, live view, NetWatch, Wireshark-style packet table |
| 🛡️ Endpoint protection | Honest label: managed protection **NOT VERIFIED** until proven — never "safe" |
| ✉️ Email security | SPF / DKIM / DMARC and spoofing risk |
| 🍯 Honeypot + OSINT | Catch intruders probing your network, outside-in view |
| ⚡ One-click Apply / Undo | Fixes applied for you, fully reversible, allowlist only |
| 📄 Board-ready report | Branded PDF with missing controls and what to add |

## Quick start (3 steps)

```bash
git clone https://github.com/mehedirocks1/local-network-auditor.git
cd local-network-auditor
python local_network_auditor.py serve --authorized
```

Open the Web UI it prints, pick **Demo**, and run the audit from a PC
inside the network you own. Python standard library only — nothing to
install (optional `paramiko` for SSH checks).

## Demo vs Premium

| | Demo (no code) | Premium (free code) |
|---|---|---|
| Complete local-network audit incl. MikroTik | ✅ | ✅ |
| Live view, NetWatch, honeypot, OSINT | ✅ | ✅ |
| One-click Apply / Undo + full report | ✅ | ✅ |
| AD / M365 / CCTV / NAS / Wi-Fi collectors | — | ✅ |
| SIEM syslog + 28 enterprise modules | — | ✅ |

**The premium code is free — email [info@infrizo.com](mailto:info@infrizo.com).**
Infrizo sells the audit *service*, not the code. Want this done for you
every month, with fixes applied? See the
[SME Cyber + AI Automation Retainer](https://infrizo.com/sme-cyber-ai-retainer)
from ৳9,900/month.

## Honest limits

- **Authorized use only:** run it on networks you own or are hired to audit.
- **NOT VERIFIED never means safe:** anything the tool cannot prove is
  labelled NOT VERIFIED, and personal antivirus is not counted as managed
  endpoint protection.
- Metadata only — no traffic interception, no brute force, no exploitation.
  Credentials stay in memory, never written to disk or reports.

---

## v11.0 — honest endpoint label, table report, print branding, live progress

- A PC/host found by scan is an endpoint to protect, **not** proof of
  managed EDR/AV: report now says *Managed endpoint protection:
  NOT verified* and lists the PCs; personal antivirus is not counted
  as managed endpoint protection.
- Report sections (missing controls, infrastructure, recommendations)
  are tables; **Print / Save PDF** button with Infrizo header/footer
  and page numbers on every printed page.
- Live view + NetWatch show a progress bar / checking indicator while
  loading instead of jumping in silently.

## v10.1 — Demo = complete local network, secret code = premium extra

The page starts by asking **"Do you have a secret code?"**

- **No code → Demo mode: the complete local-network audit.** MikroTik /
  router / firewall deep access (REST/API/SSH, Torch, conntrack,
  NetFlow all-device traffic), subnet scan, live view + NetWatch,
  Wireshark-style packet table, OSINT, honeypot, app usage test,
  hop/worm risk, protocol findings, one-click Apply/Reverse,
  local-network questions — and the full report with
  **recommendations for what your network is missing** (no
  firewall/VLAN/endpoint protection/backup … and what to add).
  Everything a local network needs is in Demo.
- **Secret code → Premium Enterprise extra** on top of all that:
  endpoint-fleet / AD / M365 / CCTV / NAS / Wi-Fi auto-check
  collectors, SIEM syslog listener and the 28 enterprise modules
  with enterprise scoring. The code simply shows there is more.

**The secret code is free on request — email info@infrizo.com.**
Infrizo sells the audit *service*, not the code. Only a salted PBKDF2
hash of the code is in the source — the code itself is not in GitHub,
the zip or any report. The premium gate is enforced server-side
(demo API calls to premium endpoints get HTTP 403; wrong codes are
rate-limited), and on the CLI: `serve/audit --secret-code CODE` (or
env `LNA_SECRET_CODE`); premium subcommands (`inputs`, `syslog`,
`modules`, `ask`, enterprise guides) refuse without it, while every
local-network subcommand (`mikrotik-check`, `deep-audit`,
`flow-collect`, `netflow-collect`, `osint`, `honeypot`, …) runs in
Demo with no code. Honest limit: this is a demo/premium sales gate,
not signed licensing — anyone who can edit the source can remove it,
so rotate the code if it leaks.

## v9.0 — one-click Apply, English-only UI, Reverse/Undo

Nobody should have to type setup commands. Every setup step now has an
**⚡ Apply** button: on the Windows audit PC it runs itself (one
Administrator/UAC Yes — firewall allow for NetFlow/syslog/honeypot,
WinRM enable); for other machines it hands over a ready script
(MikroTik one-paste terminal script incl. certificate creation,
endpoint `winrm-enable.ps1` self-elevating, Linux SSH script) or opens
Microsoft Entra for the M365 app registration. Actions are a fixed
allowlist — the browser can never send a command — and scoped to the
LAN / audit PC /32. UI and guides are **simple English only**.
STEP 5 ends with **↩ Reverse / Undo**: one click reverses everything
(WinRM off, audit firewall rules removed, honeypot/syslog stopped,
MikroTik Traffic Flow + www-ssl/api-ssl off via API, WinBox untouched)
with a full Apply/Reverse log; endpoint/MikroTik undo scripts included.

## v8.2 — private-IP paste fix
- MikroTik full-access audit no longer refuses `192.168.13.1` when pasted
  with a trailing space, as a URL (`https://192.168.13.1:443/`), with a
  port/CIDR suffix, or with Bengali digits — target IP is normalized first.
  Public IPs are still refused.

## v8.1 — step-by-step guide inside every input group

"Give me an M365 API key" is useless if nobody knows how to make one — so
every STEP 4 input group (and the STEP 1 MikroTik access) now carries a
**📘 Step-by-step guide**: why the input is needed, who
must do it, the exact clicks/commands (M365 app registration + client
secret + Graph read-only permissions + admin consent — no OTP for the
tool; AD read-only bind user; WinRM/OpenSSH enable per PC or via GPO;
syslog pointing for MikroTik/FortiGate/pfSense/Linux; CCTV ISAPI/ONVIF;
Synology/NAS SSH; UniFi local admin; MikroTik www-ssl/api-ssl/SSH +
Traffic Flow), which value goes in which field, how to verify, what to
do when it fails (401/403/lockout/firewall), and how to remove the
access after the audit. Commands have copy buttons. Same guides on CLI:
`python local_network_auditor.py guides` (all) or `guides identity`
(one group). Guide text lives in `auditor_collectors/guides.py`.

## v8.0 — wizard asks for every input, auto-checks, then reports

The router alone cannot see EDR on every PC, AD/M365 MFA, SIEM logs,
CCTV firmware, NAS snapshots or Wi-Fi security — so STEP 4 now asks for
**every input needed** to verify those items, auto-checks with read-only
logins (memory only, never stored/logged/reported), and the **report
stays locked** until each input group is checked or explicitly skipped
(skipped = NOT VERIFIED, never counted safe). One collector file per
group in `auditor_collectors/`:

| Input group | You give | Auto-checked |
|---|---|---|
| Endpoints | admin user/pass, targets auto from scan | WinRM/SSH agentless: AV/EDR, OS, host firewall, disk encryption per PC |
| Identity | AD bind account and/or M365 app registration + domain | inactive/privileged AD accounts, Graph MFA/Conditional Access, SPF/DKIM/DMARC |
| SIEM | start syslog listener (UDP 5514) | which MikroTik/firewall/servers actually send logs (metadata only) |
| CCTV | camera/NVR admin login | ISAPI/ONVIF model+firmware, default-credential flag, CCTV VLAN isolation |
| Backup/NAS | NAS admin login | Synology DSM model/shares, SSH snapshots/immutability, backup age |
| Wi-Fi | controller admin login | UniFi WPA3/WPA2/open SSIDs, guest isolation, AP firmware |

Auto-verified items disappear from the questionnaire — STEP 4b asks only
what could not be auto-verified. CLI: `python local_network_auditor.py
inputs` lists every input; `syslog --authorized --consent-owner NAME`
runs the listener standalone. Optional: `pip install paramiko ldap3`
for SSH endpoint/NAS and full AD checks.

## v7.0 — step-by-step wizard UI

One page, five animated steps — access first, report last:

1. **Access + consent** — owner consent, MikroTik/firewall/switch/endpoint
   read-only login (memory-only), NetFlow listen, WinBox enable guide.
   Skip-access option for scan-only audits.
2. **Scan** — subnet scan with radar + live progress bar; when done it
   auto-opens the live view.
3. **Live + packets** — live network view, NetWatch, Wireshark-style
   packet table (header metadata only), OSINT, honeypot, app usage test.
4. **Inputs + auto-check, then remaining questions** — v8 input groups
   above, then one-by-one questions for whatever auto-check could not
   verify (tap an answer, next slides in; skip = NOT VERIFIED).
5. **Final report** — score, hop/worm risk, missing security and the
   7/30/90-day fix plan, built from everything collected in steps 1–4.

Run: `python local_network_auditor.py serve --authorized` →
http://127.0.0.1:8765/

## What it checks

- **Lateral movement / hop risk (0–100):** SMB/RDP/WinRM/SSH/MS-RPC
  exposure per host, PC-to-PC hop-pair upper bound, flat-network,
  host-firewall and LAPS/pass-the-hash factors, segmentation test.
- **Worm propagation risk (0–100):** SMB hosts, SMBv1 + signing,
  AutoRun/USB, patching, EDR coverage, flat network — the
  WannaCry/NotPetya pattern, scored before it happens.
- **Security protocols:** Telnet/FTP/TFTP/HTTP/LDAP clear-text,
  **TLS version handshake check** (legacy TLS 1.0/1.1 flagged),
  **SNMP v1/v2c probe** (move to SNMPv3), DNSSEC/DoH policy,
  WPA3/WPA2-Enterprise, **802.1X/NAC** questionnaire.
- **Endpoint protection:** local AV/EDR detection on the audit machine
  (Windows Defender/SecurityCenter2, Linux EDR processes) plus
  100%-coverage questionnaire — one unprotected PC is the entry point.
- **Discovery + fingerprinting:** private /24 scan with live progress,
  MikroTik/Fortinet/Palo Alto/Ubiquiti/CCTV/printer detection,
  read-only MikroTik REST / SSH login check (credentials memory-only).
- **MikroTik REST fallback (v2.1):** if REST/www-ssl is not reachable the
  audit does **not** fail. It falls back to www/www-ssl port checks,
  API 8728 / API-SSL 8729 and WinBox 8291 detection, SSH banner
  (+ read-only SSH when possible), Telnet banner only (never a Telnet
  login), and web login-page (WebFig) detection — then produces a
  **partial audit report** stating clearly what was checked and what
  needs enabling (e.g. www-ssl/SSH in IP > Services, admin IPs only)
  for the deeper version/services/users/firewall detail.
- **31 CISA-aligned controls:** firewall, VLAN, MFA, patching/KEV,
  3-2-1 backup, logging/SIEM, UPS, physical, IR plan and more.
- **Branded HTML + PDF report** (Infrizo IT Solutions): executive
  summary, risk scores, findings, 7/30/90-day remediation roadmap.

## Quick start

```bash
# Download ZIP, extract, terminal in the folder (Python from python.org)
python local_network_auditor.py serve --authorized
# open http://127.0.0.1:8765/  -> subnet e.g. 192.168.13.0/24 -> Scan

# CLI with deep protocol checks + PDF
python local_network_auditor.py audit --authorized --cidr 192.168.13.0/24 \
  --answers examples/sample-answers.json --deep-protocols \
  --html report.html --pdf report.pdf --json report.json

# MikroTik partial audit even without REST (password prompt, memory only)
python local_network_auditor.py mikrotik-check --authorized \
  --ip 192.168.13.1 --username admin

# Demo report, no scanning
python local_network_auditor.py demo --pdf demo.pdf --html demo.html
```

## Editions & licensing

|  | Demo (no code) | Premium Enterprise (secret code) |
| --- | --- | --- |
| MikroTik/router/firewall deep access | ✅ | ✅ |
| Scan, live view, NetWatch, packet table | ✅ | ✅ |
| OSINT, honeypot, app test, hop/worm/protocol | ✅ | ✅ |
| One-click Apply/Reverse | ✅ | ✅ |
| Full local-network report + recommendations | ✅ | ✅ |
| Endpoint-fleet / AD / M365 / CCTV / NAS / Wi-Fi auto-checks | — | ✅ |
| SIEM syslog, 28 enterprise modules + scoring | — | ✅ |
| Price | Free | Secret code free on request |

**Secret code: free on request — email info@infrizo.com.** Infrizo
sells the audit *service* (managed audit + remediation: firewall,
VLAN, EDR, backup), not the code. See `LICENSE-COMMERCIAL.md`.

## Safety / authorization

- `--authorized` required: only networks you own or may assess.
- Private/loopback targets only — public IPs are refused (tested).
- No exploitation, no credential guessing, no configuration changes.
  Login checks are read-only allowlisted commands; credentials are
  used once in memory, never stored or logged.
- Web UI binds `127.0.0.1` by default.

## Tests

```bash
python -m unittest -v   # 77 tests
```

## Author

Mehedi Hasan — Network & Cybersecurity Professional, Dhaka.
Infrizo IT Solutions · https://github.com/mehedirocks1

MIT License (Community edition).

## v3.0.0 — Professional dashboard
- **Live network view**: device table/graph data auto-refresh (10s), online/latency/activity hints from TCP response + ARP table. This is **not packet capture / not Wireshark** — no traffic contents are read.
- **App usage test**: WhatsApp, YouTube, Facebook, Google, Microsoft 365 DNS + TCP 443 latency to official endpoints (`python local_network_auditor.py app-test`). Tests reachability/quality only; no usage volume or message content.
- **Login check for every detected type**: firewall/MikroTik, router, managed switch, NAS, CCTV/NVR, endpoint/host — read-only, credentials memory-only, never stored/logged. Partial report if REST/SSH unavailable.
- **Missing infrastructure report**: firewall, router, switch, endpoint protection, NAS/backup, CCTV — detected vs **NOT detected** in dashboard report HTML/PDF.
- Dashboard category charts in web UI.

## v3.5.0 — App test auto-run + roadmap fix
- App usage test now **auto-runs during every audit/report** (web, CLI, PDF/HTML/JSON) — no manual dashboard step needed (`--no-app-test` to skip).
- WhatsApp checks `web.whatsapp.com`, `mmg.whatsapp.net`, `www.whatsapp.com`; reachable if any endpoint works.
- Per endpoint: DNS → TCP 443 → **HTTPS HEAD fallback** if TCP is filtered.
- Remediation roadmap (7/30/90 days) is always generated, including partial/empty audits, in HTML, PDF and JSON.


## Phase 1 flow metadata (v3.5)

Header-only packet/flow metadata on your own authorized network: IP, port,
protocol, timing and byte counts. Payload, message and call content are never
stored. WhatsApp is classified only as messaging pattern vs voice/video call
pattern with time and volume (no contact, no content).

- Web UI: tick owner consent, name the owner, Collect flow metadata.
- CLI: `python local_network_auditor.py flow-collect --authorized --consent-owner "Your Name" --duration 60`
- Analyze exported metadata: `python local_network_auditor.py flow-analyze examples/sample-flows.json`
- Collection order: tshark header-fields (snaplen 128) if installed, else
  scapy header-only if installed, else Windows/Linux `netstat`/`ss`
  connection snapshots (presence/duration; byte counts need tshark).
- Live per-device/per-app bandwidth estimate, top talkers, anomaly hints:
  beaconing regularity, DNS tunneling indicators, exfiltration shape,
  internal port-scan pattern.

## v4.0.0 — Full-access deep audit (god-level, authorized)
First screen asks for full network access up front: consent + owner, then
MikroTik / FortiGate / pfSense / Ubiquiti / switch / endpoint read-only
credentials (memory only, never stored/logged/reported).

- **MikroTik deep:** REST allowlist — resource/identity, interfaces, IP
  addresses, DHCP leases, ARP, firewall filter/NAT, connection tracking,
  queues, routes, DNS + DNS cache, services, users, update channel —
  plus Torch traffic snapshot attempt. Connection tracking becomes
  all-device flows, so WhatsApp call/message pattern is per device, not
  only the audit PC.
- **NetFlow/IPFIX collector:** UDP listener (default 2055), NetFlow v5,
  v9 and IPFIX template parsing, metadata only. MikroTik: IP > Traffic
  Flow > Targets = audit PC IP:2055.
- **FortiGate / pfSense / UniFi:** read-only REST monitor/CMDB, pfSense
  REST API, UniFi controller device/client stats (client tx/rx bytes).
- **Endpoint agentless:** WinRM/SMB/RDP surface, SSH read-only allowlist.
- CLI: `python local_network_auditor.py deep-audit --authorized
  --consent-owner "Owner" --kind mikrotik --ip 192.168.13.1 --username admin
  --netflow-port 2055 --netflow-seconds 30`
- Still ethical by design: authorized only, read-only, metadata never
  content, no exploitation/brute force/TLS interception/covert surveillance.

## v4.1.0
REST off? MikroTik audit now falls back to RouterOS API-SSL 8729 / API 8728 login (read-only allowlist, conntrack all-device traffic), then SSH, WinBox 8291 + WebFig detection. Optional UI checkbox enables www-ssl via API (single confirmed change) so REST works next run.

## v5.0.0 — Enterprise modules (Sentinel 2027) merged in

All 28 Sentinel 2027 modules now live **inside this repo** — no separate
Sentinel repo needed. Same flow as before: **STEP 0 full access →
scan with live progress → report** (HTML/PDF/JSON), now with the
28-module enterprise score, findings and Bangla/English AI analyst
in the same report.

- `auditor_modules/` — one file per module (command centre, asset
  intelligence, app activity, MikroTik auditor, CCTV, worm/ransomware,
  endpoint, VLAN, firewall, Wi-Fi, identity, DLP, AI/shadow IT, server,
  OT, SIEM, AI analyst, readiness, incident response, backup/DR,
  protocol compliance, compliance, defence edition, architecture,
  tech stack, scoring, reports, roadmap). Edit a module in its own file.
- `auditor_core.py` — weighted scoring (PASS/FAIL/WARNING/NOT VERIFIED;
  unverified never counts safe), audit coverage, 7/30/90 roadmap.
- Scan/deep-audit/app/flow evidence auto-fills matching module checks;
  the web UI questionnaire (step 2b) covers the rest.

Run on your PC:

```
python local_network_auditor.py serve --authorized
```

then open http://127.0.0.1:8765/ — STEP 0 access, scan, report.
CLI extras: `python local_network_auditor.py modules`,
`python local_network_auditor.py ask "CCTV নিরাপদ করতে কী করব?"`

## v5.1.1 — SyntaxWarning removed (web page is now a raw string; JS regex unchanged)

## v5.1.0 — Scan fix, professional panel, MikroTik services-off guidance
- **Scan button fixed**: immediate feedback, button disables while scanning,
  plain IP auto-converts to /24, invalid subnet shows a clear error in the
  panel (no silent failure), progress polling survives hiccups, server
  validates CIDR and reports scan errors. Fewer scan threads (16×16) so
  Windows does not choke.
- **Professional panel design**: Infrizo navy header, cards, styled tables/
  buttons/inputs. **AI analyst panel removed** from the UI.
- **MikroTik all services off**: STEP 0 now has one-click WinBox steps
  (IP > Services enable www-ssl/api-ssl/ssh restricted to this PC /32,
  disable telnet/ftp/www/api, IP > Traffic Flow target this PC:2055 v9)
  with copy-paste terminal commands; deep-audit report includes the same
  steps when REST/API/SSH are unreachable.
- **SSH without paramiko**: falls back to PuTTY `plink` (password via
  temporary pwfile, deleted) or system OpenSSH (key/batch), plus an
  **Install paramiko** button in the panel (`pip install --user paramiko`).

## v6.0.0 — Live view, packet table, NetWatch, OSINT, honeypot
- **Live network view fixed**: auto-shows immediately after scan, auto-refresh
  every 10s (UP/DOWN pills, latency, category bars, gateway, last refresh).
- **Packet table (Wireshark-style)**: No. / time / source / destination /
  protocol / ports / length / app / info for every packet/flow header, with
  live filter. Sources: tshark header-fields (byte-accurate), scapy
  header-only, MikroTik conntrack/NetFlow (STEP 0), netstat fallback.
  Payload, message and call content are never read or stored.
- **NetWatch**: up/down monitor over scanned devices — status since,
  uptime %, transition count and an event log, polled every 10s.
  CLI: `python local_network_auditor.py netwatch --authorized --cidr 192.168.13.0/24`
- **OSINT enrichment**: reverse DNS for any target; ASN / organisation /
  country via ipapi.co only when you tick online lookup (public IPs only,
  private LAN IPs are never sent). One click enriches packet destinations.
  CLI: `python local_network_auditor.py osint 8.8.8.8 --online`
- **Honeypot**: decoy SSH/Telnet/HTTP/RDP-like ports (2222/2323/8081/33890)
  on the audit PC itself, consent required. Any connection = alert with
  source IP/time/service; visitor input is never read or stored. Allow the
  ports in the PC firewall so LAN devices can reach them.
  CLI: `python local_network_auditor.py honeypot --authorized --consent-owner "Owner" --duration 300`
- New code lives in `auditor_live.py`; packet table, NetWatch events, OSINT
  and honeypot alerts are included in the HTML/PDF/JSON report.
