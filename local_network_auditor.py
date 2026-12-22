#!/usr/bin/env python3
"""Local Network Auditor — authorized, defensive audit of your own LAN.

Web-based (runs on a machine inside the network, browser UI) plus CLI.
Python standard library only. No exploitation, no credential testing,
no scanning of other people's networks: technical checks touch only
this host and its default gateway, and only with --authorized.

Controls are aligned with CISA guidance (CISA Cybersecurity Performance
Goals / Known Exploited Vulnerabilities era basics / "More than a
Password" MFA guidance / Shields Up): asset inventory, MFA, patching,
3-2-1 backups, logging, segmentation/VLANs, firewall, least privilege,
encryption, EDR, vulnerability management and incident response.
"""
import argparse
import html
import ipaddress
import json
import os
import platform
import socket
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

VERSION = "1.0.0"

# ---------------------------------------------------------------- controls
# (id, category, title, weight, question, recommendation, cisa_ref)
CONTROLS = [
    ("asset-inventory", "Asset Management", "Asset inventory maintained", 3,
     "Do you keep an up-to-date inventory of every device on the network (PCs, phones, printers, cameras, IoT)?",
     "Maintain a live asset inventory; unknown devices cannot be protected.",
     "CISA CPG 1.A Asset Inventory"),
    ("firewall", "Network Defense", "Dedicated firewall at the edge", 5,
     "Is there a dedicated firewall (e.g. FortiGate, pfSense, MikroTik with rules) between the LAN and the internet — not just the ISP router?",
     "Deploy a stateful firewall with default-deny inbound rules; an ISP router alone is not a firewall strategy.",
     "CISA CPG 2 / Shields Up network segmentation"),
    ("vlan-segmentation", "Network Defense", "VLAN segmentation", 5,
     "Are users, servers, guests, CCTV/IoT and management separated into different VLANs/subnets?",
     "Segment with VLANs: users / servers / guest Wi-Fi / CCTV-IoT / management. One flat network lets ransomware reach everything.",
     "CISA CPG 2.F Network Segmentation"),
    ("guest-wifi", "Network Defense", "Guest Wi-Fi isolated", 3,
     "Is guest Wi-Fi isolated from the internal LAN (client isolation, separate VLAN)?",
     "Put guests on an isolated SSID/VLAN with no route to internal systems.",
     "CISA CPG 2.F"),
    ("mfa", "Identity", "MFA everywhere important", 5,
     "Is multi-factor authentication enforced for email, VPN, firewall/router admin, Microsoft 365/Google Workspace and banking?",
     "Enforce phishing-resistant MFA on all remote access and admin accounts first.",
     "CISA More Than a Password / CPG 2.H MFA"),
    ("unique-admin", "Identity", "Unique admin accounts, no defaults", 4,
     "Have all default passwords (router, firewall, cameras, printers) been changed, with unique named admin accounts?",
     "Change every default credential; use named admin accounts so actions are attributable.",
     "CISA CPG 2.A Changing Default Passwords"),
    ("least-privilege", "Identity", "Least privilege / no daily admin", 3,
     "Do daily users run without local administrator rights, with admin access granted only when needed?",
     "Remove standing local-admin rights; use separate admin accounts for elevation.",
     "CISA CPG 2.E Least Privilege"),
    ("patching", "Vulnerability Management", "Patching within 14 days", 5,
     "Are OS, browser, firewall/router firmware and applications patched within 14 days (critical within 48 hours)?",
     "Automate patching; internet-facing and CISA KEV items first.",
     "CISA CPG 1.E / KEV catalog"),
    ("vuln-scanning", "Vulnerability Management", "Regular vulnerability scanning", 3,
     "Do you run vulnerability scans / audits of the network at least monthly and track fixes?",
     "Scan monthly, track remediation to closure — findings without fixes do not reduce risk.",
     "CISA CPG 1.F Vulnerability Management"),
    ("edr", "Endpoint Defense", "EDR / modern antivirus on all endpoints", 4,
     "Does every PC/server run EDR or modern antivirus with tamper protection and central visibility?",
     "Deploy EDR on 100% of endpoints including servers; alert on disabled agents.",
     "CISA CPG 3 / Shields Up"),
    ("backups-321", "Resilience", "3-2-1 backups, tested restore", 5,
     "Do you keep 3 copies of critical data, on 2 media, 1 offsite/offline — and test restoring at least quarterly?",
     "Implement 3-2-1 backups with an offline/immutable copy; an untested backup is a hope, not a backup.",
     "CISA CPG 2.R Backups / #StopRansomware Guide"),
    ("logging", "Detection", "Central logging / SIEM", 4,
     "Are firewall, server and login logs collected centrally (SIEM/syslog) and reviewed for failed logins and anomalies?",
     "Forward logs to a central store, retain 90+ days, alert on brute force and impossible travel.",
     "CISA CPG 3.A Log Collection"),
    ("encryption", "Data Protection", "Encryption in transit and at rest", 3,
     "Is sensitive data encrypted in transit (HTTPS/VPN) and at rest (BitLocker/LUKS/full-disk)?",
     "Enable full-disk encryption on laptops/servers; never send credentials over plain HTTP/Telnet/FTP.",
     "CISA CPG 2.K / 2.L Encryption"),
    ("email-security", "Email & Web", "Email authentication SPF/DKIM/DMARC", 3,
     "Are SPF, DKIM and DMARC (p=quarantine/reject) configured for your domain, with anti-phishing filtering?",
     "Publish SPF+DKIM+DMARC and train staff: OTP codes are never shared, even with 'the bank'.",
     "CISA CPG 2.M Email Security"),
    ("dns-filtering", "Email & Web", "Protective DNS filtering", 2,
     "Does DNS filter known malicious/phishing domains for all devices?",
     "Use protective DNS (firewall DNS filter or a filtering resolver) for the whole LAN.",
     "CISA Protective DNS guidance"),
    ("wifi-security", "Network Defense", "Wi-Fi WPA3/WPA2-Enterprise", 3,
     "Is Wi-Fi WPA3 or WPA2-Enterprise (or strong WPA2-PSK passphrase), WPS disabled, SSID not leaking the company name?",
     "Disable WPS, use a long passphrase or 802.1X, separate SSIDs per VLAN.",
     "CISA Wi-Fi security guidance"),
    ("remote-access", "Identity", "Secure remote access (VPN + MFA)", 4,
     "Is remote access only via VPN with MFA — no exposed RDP/SSH/Telnet port-forwards to the internet?",
     "Close direct RDP/SSH forwards; require VPN + MFA for all remote administration.",
     "CISA CPG 2.H / Shields Up"),
    ("physical", "Physical", "Network gear physically secured", 2,
     "Are firewall/switches/servers in a locked room/rack with UPS power?",
     "Lock the rack, add UPS, label cables — physical access bypasses most controls.",
     "CISA CPG 1 / physical security basics"),
    ("incident-response", "Resilience", "Incident response plan", 3,
     "Is there a written incident response plan (who to call, how to isolate, how to restore) that has been exercised?",
     "Write a one-page IR plan and tabletop it twice a year; decide before the incident, not during.",
     "CISA CPG 4.A Incident Response Plan"),
    ("user-training", "People", "Security awareness training", 2,
     "Do staff get phishing/social-engineering training at least yearly (fake bank calls, OTP scams)?",
     "Train quarterly with local examples; reward reporting, never punish it.",
     "CISA CPG 2.I Security Awareness"),
]

ANSWER_VALUES = {"yes": 1.0, "partial": 0.5, "no": 0.0}  # "na" excluded

COMMON_PORTS = {
    21: ("FTP", "high", "Clear-text file transfer; replace with SFTP/HTTPS."),
    22: ("SSH", "medium", "Admin shell; key-only auth, never expose to internet without VPN/MFA."),
    23: ("Telnet", "critical", "Clear-text admin access; disable immediately."),
    25: ("SMTP", "medium", "Mail relay; ensure it is not an open relay."),
    53: ("DNS", "low", "DNS service; ensure it does not answer the whole internet (amplification)."),
    80: ("HTTP", "medium", "Plain HTTP admin/web; move to HTTPS."),
    443: ("HTTPS", "low", "HTTPS service."),
    445: ("SMB", "high", "Windows file sharing; ransomware favourite — never expose, segment it."),
    161: ("SNMP", "high", "SNMP; default community strings leak the whole network map."),
    3389: ("RDP", "critical", "Remote Desktop; brute-force target — VPN + MFA only."),
    5900: ("VNC", "high", "Remote desktop; weak auth history — VPN only."),
    8080: ("HTTP-alt", "medium", "Alternate web admin; check what it is and who can reach it."),
    8443: ("HTTPS-alt", "low", "Alternate HTTPS admin."),
    554: ("RTSP/CCTV", "medium", "Camera stream; cameras belong on an isolated VLAN."),
    3306: ("MySQL", "high", "Database port reachable on LAN; restrict to app servers only."),
    5432: ("PostgreSQL", "high", "Database port reachable on LAN; restrict to app servers only."),
    6379: ("Redis", "critical", "Redis often has no auth; bind to localhost/app only."),
    27017: ("MongoDB", "high", "Database port; require auth and restrict source IPs."),
}


# ---------------------------------------------------------------- discovery
def default_gateway():
    """Read default gateway from /proc/net/route (Linux) or fall back."""
    try:
        with open("/proc/net/route") as fh:
            for line in fh.readlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    return socket.inet_ntoa(bytes.fromhex(parts[2])[::-1])
    except OSError:
        pass
    return None


def dns_servers():
    servers = []
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                if line.strip().startswith("nameserver"):
                    parts = line.split()
                    if len(parts) > 1:
                        servers.append(parts[1])
    except OSError:
        pass
    return servers


def own_ip():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None


def subnet_hint(ip):
    if not ip:
        return None
    try:
        return str(ipaddress.ip_network(ip + "/24", strict=False))
    except ValueError:
        return None


def check_port(host, port, timeout=0.6):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_host(host, ports=None, timeout=0.6):
    """TCP-connect check of common ports on ONE authorized host."""
    results = []
    for port in (ports or sorted(COMMON_PORTS)):
        if check_port(host, port, timeout):
            name, risk, note = COMMON_PORTS.get(port, ("unknown", "low", ""))
            results.append({"port": port, "service": name, "risk": risk, "note": note})
    return results


def discover():
    gw = default_gateway()
    ip = own_ip()
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "own_ip": ip,
        "subnet_hint_/24": subnet_hint(ip),
        "default_gateway": gw,
        "dns_servers": dns_servers(),
        "dhcp_hint": ("Gateway also serves DNS — typical ISP-router DHCP setup; "
                      "check whether a real firewall/DHCP server should own this role."
                      if gw and gw in dns_servers() else
                      "DNS is separate from gateway — check DHCP scope options match this design."),
    }


# ---------------------------------------------------------------- scoring
def score_controls(answers):
    """answers: {control_id: yes|partial|no|na}. Returns scored rows."""
    rows, earned, possible = [], 0.0, 0.0
    for cid, cat, title, weight, question, rec, ref in CONTROLS:
        ans = str(answers.get(cid, "no")).lower()
        if ans == "na":
            rows.append({"id": cid, "category": cat, "title": title, "weight": weight,
                         "answer": "na", "points": None, "recommendation": rec, "ref": ref})
            continue
        value = ANSWER_VALUES.get(ans, 0.0)
        points = weight * value
        earned += points
        possible += weight
        rows.append({"id": cid, "category": cat, "title": title, "weight": weight,
                     "answer": ans, "points": points, "recommendation": rec, "ref": ref})
    percent = round(100 * earned / possible, 1) if possible else 0.0
    return rows, percent


def grade(percent):
    for cut, letter in [(90, "A"), (75, "B"), (60, "C"), (40, "D")]:
        if percent >= cut:
            return letter
    return "F"


def build_findings(discovery, host_scans, rows):
    findings = []
    for row in rows:
        if row["answer"] == "no":
            findings.append({"severity": "high" if row["weight"] >= 4 else "medium",
                             "title": "Missing: " + row["title"],
                             "detail": row["recommendation"], "ref": row["ref"]})
        elif row["answer"] == "partial":
            findings.append({"severity": "medium",
                             "title": "Partial: " + row["title"],
                             "detail": row["recommendation"], "ref": row["ref"]})
    for host, services in host_scans.items():
        for svc in services:
            if svc["risk"] in ("critical", "high"):
                findings.append({"severity": svc["risk"],
                                 "title": f"{svc['service']} ({svc['port']}) open on {host}",
                                 "detail": svc["note"], "ref": "Local scan (authorized)"})
    gw = discovery.get("default_gateway")
    if gw and gw in discovery.get("dns_servers", []):
        findings.append({"severity": "low", "title": "Gateway is also DNS/DHCP (ISP-router pattern)",
                         "detail": discovery["dhcp_hint"], "ref": "Discovery"})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(findings, key=lambda f: order.get(f["severity"], 9))


def run_audit(answers=None, scan=True, extra_hosts=None):
    answers = answers or {}
    discovery = discover()
    host_scans = {}
    if scan:
        targets = []
        if discovery["own_ip"]:
            targets.append(discovery["own_ip"])
        if discovery["default_gateway"]:
            targets.append(discovery["default_gateway"])
        for host in (extra_hosts or []):
            # Only private/loopback targets are ever scanned.
            try:
                if ipaddress.ip_address(host).is_private or ipaddress.ip_address(host).is_loopback:
                    targets.append(host)
            except ValueError:
                pass
        for host in dict.fromkeys(targets):
            host_scans[host] = scan_host(host)
    rows, percent = score_controls(answers)
    return {
        "tool": "local-network-auditor", "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "discovery": discovery,
        "host_scans": host_scans,
        "score_percent": percent, "grade": grade(percent),
        "controls": rows,
        "findings": build_findings(discovery, host_scans, rows),
        "missing_controls": [r["title"] for r in rows if r["answer"] == "no"],
    }


# ---------------------------------------------------------------- report
def render_html(report):
    d = report["discovery"]
    sev_color = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb"}
    findings = "".join(
        f'<tr><td style="color:{sev_color.get(f["severity"], "#333")};font-weight:700">'
        f'{html.escape(f["severity"].upper())}</td><td>{html.escape(f["title"])}</td>'
        f'<td>{html.escape(f["detail"])}</td><td>{html.escape(f["ref"])}</td></tr>'
        for f in report["findings"]) or '<tr><td colspan="4">No findings.</td></tr>'
    controls = "".join(
        f'<tr><td>{html.escape(r["category"])}</td><td>{html.escape(r["title"])}</td>'
        f'<td>{html.escape(r["answer"])}</td><td>{"" if r["points"] is None else r["points"]}/{r["weight"]}</td></tr>'
        for r in report["controls"])
    scans = "".join(
        f'<h3>{html.escape(host)}</h3><ul>' +
        ("".join(f'<li>{s["port"]} {html.escape(s["service"])} ({html.escape(s["risk"])})</li>'
                 for s in services) or "<li>No common ports open</li>") + "</ul>"
        for host, services in report["host_scans"].items()) or "<p>Scan skipped.</p>"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Local Network Audit — {report['score_percent']}% ({report['grade']})</title>
<style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111827}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #d1d5db;padding:.45rem;text-align:left}}
.score{{font-size:2.4rem;font-weight:800}}</style></head><body>
<h1>Local Network Audit Report</h1>
<p class="score">{report['score_percent']}% — Grade {report['grade']}</p>
<p>Generated {html.escape(report['generated_at'])} · Host {html.escape(str(d['hostname']))} ·
IP {html.escape(str(d['own_ip']))} · Gateway {html.escape(str(d['default_gateway']))} ·
DNS {html.escape(', '.join(d['dns_servers']) or 'none found')}</p>
<p>{html.escape(d['dhcp_hint'])}</p>
<h2>Findings — what is missing / exposed</h2>
<table><tr><th>Severity</th><th>Finding</th><th>Fix</th><th>Reference</th></tr>{findings}</table>
<h2>Open services (this host + gateway only)</h2>{scans}
<h2>CISA-aligned controls</h2>
<table><tr><th>Category</th><th>Control</th><th>Answer</th><th>Points</th></tr>{controls}</table>
<p><small>Authorized defensive audit only. Aligned with CISA Cybersecurity Performance Goals.</small></p>
</body></html>"""


# ---------------------------------------------------------------- web UI
def questionnaire_html():
    blocks = []
    for cid, cat, title, weight, question, rec, ref in CONTROLS:
        blocks.append(f"""<fieldset><legend>{html.escape(cat)} — {html.escape(title)} (weight {weight})</legend>
<p>{html.escape(question)}</p>
<label><input type="radio" name="{cid}" value="yes"> Yes</label>
<label><input type="radio" name="{cid}" value="partial"> Partial</label>
<label><input type="radio" name="{cid}" value="no" checked> No</label>
<label><input type="radio" name="{cid}" value="na"> N/A</label>
<small>{html.escape(ref)}</small></fieldset>""")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Local Network Auditor</title>
<style>body{{font-family:system-ui,sans-serif;max-width:880px;margin:2rem auto;padding:0 1rem}}
fieldset{{margin:1rem 0}}label{{margin-right:1rem}}button{{font-size:1.1rem;padding:.6rem 1.4rem}}</style></head>
<body><h1>Local Network Auditor</h1>
<p>Run this on a machine <b>inside your own network</b>. It checks this host + gateway
and scores CISA-aligned controls: firewall, VLANs, MFA, patching, backups, logging and more.
Authorized use only.</p>
<form method="post" action="/audit">{''.join(blocks)}
<p><label><input type="checkbox" name="scan" value="1" checked> Also check open ports on this host + gateway</label></p>
<button type="submit">Run audit</button></form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, ctype="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(questionnaire_html())
        elif self.path == "/health":
            self._send(json.dumps({"ok": True, "version": VERSION}), "application/json")
        else:
            self.send_response(404); self.end_headers()

    def do_POST(self):
        if self.path != "/audit":
            self.send_response(404); self.end_headers(); return
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        answers = {cid: form.get(cid, ["no"])[0] for cid, *_ in CONTROLS}
        report = run_audit(answers, scan="scan" in form)
        if form.get("format", [""])[0] == "json":
            self._send(json.dumps(report, indent=2), "application/json")
        else:
            self._send(render_html(report))


# ---------------------------------------------------------------- CLI
def require_authorized(args):
    if not getattr(args, "authorized", False):
        print("Refusing to run: pass --authorized to confirm this is your own "
              "network or you have written permission to audit it.", file=sys.stderr)
        sys.exit(2)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Authorized local network audit (CISA-aligned).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Run audit from CLI")
    p_audit.add_argument("--authorized", action="store_true")
    p_audit.add_argument("--answers", help="JSON file {control_id: yes|partial|no|na}")
    p_audit.add_argument("--no-scan", action="store_true")
    p_audit.add_argument("--host", action="append", help="Extra private IP to check (repeatable)")
    p_audit.add_argument("--json", dest="json_out")
    p_audit.add_argument("--html", dest="html_out")

    p_serve = sub.add_parser("serve", help="Web UI on this LAN machine")
    p_serve.add_argument("--authorized", action="store_true")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--bind", default="127.0.0.1",
                         help="Default localhost only; use 0.0.0.0 to share on LAN (trusted network only)")

    p_demo = sub.add_parser("demo", help="Sample report, no scanning")
    p_demo.add_argument("--html", dest="html_out")

    args = parser.parse_args(argv)

    if args.cmd == "demo":
        sample = {cid: ("yes" if i % 3 == 0 else "partial" if i % 3 == 1 else "no")
                  for i, (cid, *_) in enumerate(CONTROLS)}
        report = run_audit(sample, scan=False)
        print(f"Demo score: {report['score_percent']}% grade {report['grade']}")
        print("Missing:", ", ".join(report["missing_controls"]))
        if args.html_out:
            open(args.html_out, "w").write(render_html(report))
            print("HTML:", args.html_out)
        return 0

    require_authorized(args)

    if args.cmd == "serve":
        server = ThreadingHTTPServer((args.bind, args.port), Handler)
        print(f"Local Network Auditor v{VERSION}: http://{args.bind}:{args.port}/  (Ctrl+C to stop)")
        if args.bind == "0.0.0.0":
            print("WARNING: reachable from the LAN — trusted network only, stop when done.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0

    answers = {}
    if args.answers:
        answers = json.load(open(args.answers))
    report = run_audit(answers, scan=not args.no_scan, extra_hosts=args.host)
    print(f"Score: {report['score_percent']}%  Grade: {report['grade']}")
    print(f"Host {report['discovery']['own_ip']}  Gateway {report['discovery']['default_gateway']}  "
          f"DNS {', '.join(report['discovery']['dns_servers']) or '-'}")
    for f in report["findings"]:
        print(f"[{f['severity'].upper()}] {f['title']} — {f['detail']}")
    if args.json_out:
        open(args.json_out, "w").write(json.dumps(report, indent=2))
        print("JSON:", args.json_out)
    if args.html_out:
        open(args.html_out, "w").write(render_html(report))
        print("HTML:", args.html_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
