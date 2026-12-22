# Local Network Auditor

Authorized, defensive audit of **your own** local network — what is
missing: no real firewall? No VLANs? No MFA, backups, logging, EDR?
Get a scored report (HTML/JSON) aligned with **CISA** guidance
(Cybersecurity Performance Goals, Shields Up, #StopRansomware).

**Web-based + CLI, Python standard library only.** It runs on a machine
inside the LAN (a desktop app would need installers per OS; a local web
UI works from any browser on the network, and the CLI suits scripts).

## Quick start

```bash
# Web UI (localhost only by default)
python3 local_network_auditor.py serve --authorized
# open http://127.0.0.1:8765/

# Share on trusted LAN only
python3 local_network_auditor.py serve --authorized --bind 0.0.0.0 --port 8765

# CLI audit with questionnaire answers
python3 local_network_auditor.py audit --authorized \
  --answers examples/sample-answers.json \
  --html report.html --json report.json

# Demo (no scanning)
python3 local_network_auditor.py demo --html demo-report.html
```

## What it checks

**Technical (this host + default gateway only, TCP connect, no exploitation):**
- Own IP, subnet hint, default gateway, DNS servers, DHCP pattern hint
  (gateway-as-DNS = ISP-router pattern)
- Open common services with risk notes: Telnet/FTP/SMB/RDP/VNC/SNMP,
  database ports (MySQL/PostgreSQL/Redis/MongoDB), CCTV RTSP, web admin
- Extra hosts: private/loopback IPs only — public IPs are refused

**CISA-aligned controls questionnaire (weighted scoring, grade A–F):**
asset inventory · dedicated firewall · **VLAN segmentation** · guest
Wi-Fi isolation · MFA · default-password removal · least privilege ·
patching (14 days / KEV first) · vulnerability scanning · EDR ·
**3-2-1 backups with tested restore** · central logging/SIEM ·
encryption · SPF/DKIM/DMARC · protective DNS · Wi-Fi WPA3 ·
VPN+MFA remote access (no exposed RDP) · physical security ·
incident response plan · user training.

Output: score %, grade, findings sorted critical→low with fixes and
CISA references, and an explicit **missing-controls list**.

## Safety / authorization

- `--authorized` is required: only audit networks you own or have
  written permission to assess.
- No exploitation, no credential testing, no banner grabbing, no
  scanning of third-party/public addresses.
- Web UI binds `127.0.0.1` by default; `--bind 0.0.0.0` only on a
  trusted LAN, and stop it when done.

## Tests

```bash
python3 -m unittest -v
```

## Author

Mehedi Hasan — Network & Cybersecurity Professional, Dhaka.
More tools: https://github.com/mehedirocks1

MIT License.
