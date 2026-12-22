# Local Network Auditor

Authorized, defensive audit of **your own** local network — what is
missing: no real firewall? No VLANs? No MFA, backups, logging, UPS?
Scored report (HTML/JSON) aligned with **CISA** guidance.

**Web-based + CLI, Python standard library only** (optional `paramiko`
for SSH checks). Runs on a machine inside the LAN; scan happens locally,
the browser is only the interface.

## Quick start (Windows / Linux / macOS)

```bash
# 1. Download ZIP from GitHub, extract, open a terminal in the folder
# 2. Install Python from python.org if needed (tick "Add to PATH")
python local_network_auditor.py serve --authorized
# 3. Open http://127.0.0.1:8765/
```

CLI:

```bash
python local_network_auditor.py discover --authorized --cidr 192.168.13.0/24
python local_network_auditor.py audit --authorized --cidr 192.168.13.0/24 \
  --answers examples/sample-answers.json --html report.html --json report.json
```

## v1.2 — what's new

- **Subnet discovery**: scans your private /24, lists every device with
  IP, MAC (from the OS ARP table), open ports and risk notes, with a
  **live progress bar** in the web UI.
- **Device fingerprinting**: MikroTik (WinBox 8291 / API 8728-8729),
  Fortinet/Palo Alto firewalls, Ubiquiti, CCTV (RTSP/Hikvision/Dahua),
  printers, Windows/Linux hosts — by ports, MAC vendor and safe banner.
- **Login check (read-only)**: for a router/firewall/MikroTik, type the
  username/password in the web UI. Credentials are used **once, in
  memory only — never stored, never logged**. MikroTik checks use
  allowlisted REST `GET`s (version, risky services, user count, firewall
  rule count, update channel). SSH checks run only allowlisted
  `print`/`show` commands and need optional `pip install paramiko`.
- **Questionnaire for the unscannable**: UPS/power, physical security,
  backup policy, training, incident plan — plus the full CISA control
  set (asset inventory, firewall, VLAN, MFA, patching/KEV, EDR,
  3-2-1 backup, logging/SIEM, protective DNS, WPA3, VPN+MFA...).

## Safety / authorization

- `--authorized` required: only networks you own or may assess.
- Private/loopback targets only — public IPs are refused.
- No exploitation, no credential guessing, no configuration changes.
- Web UI binds `127.0.0.1` by default. `--bind 0.0.0.0` exposes the
  login form to your LAN — trusted networks only, stop it when done.

## Tests

```bash
python -m unittest -v
```

## Author

Mehedi Hasan — Network & Cybersecurity Professional, Dhaka.
More tools: https://github.com/mehedirocks1

MIT License.
