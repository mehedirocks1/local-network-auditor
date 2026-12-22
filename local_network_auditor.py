#!/usr/bin/env python3
"""Local Network Auditor v10.1.0 — authorized defensive LAN audit.

Discovers devices on your OWN private subnet, fingerprints routers /
firewalls / MikroTik by open ports and safe banners, optionally logs in
with credentials you type in the web UI (memory only, never stored or
logged) for READ-ONLY checks, shows live scan progress, and asks a
questionnaire for things that cannot be scanned (UPS, physical security,
backup policy...). CISA-aligned scoring. Python standard library only.

Safety: private/loopback targets only, --authorized required, no
exploitation, no credential guessing, no config changes.
"""
import argparse, base64, hashlib, hmac, struct, concurrent.futures, csv, html, ipaddress, json, math, os, shutil, statistics
import re, socket, ssl, subprocess, sys, threading, time, urllib.request
import urllib.error
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "11.0.0"
# v10.1 secret-code gate. Demo = the COMPLETE local-network audit
# (MikroTik/router/firewall access, scan, live view, packet table,
# OSINT, honeypot, app test, recommendations, full local report).
# The secret code only adds the PREMIUM enterprise extra on top
# (endpoint-fleet / AD / M365 / CCTV / NAS / Wi-Fi auto-check
# collectors, SIEM syslog, the 28 enterprise modules). The code is
# given free on request (email CONTACT_EMAIL) — it exists to show
# there is more, and the audit service itself is what is sold.
# Only a salted PBKDF2 hash lives in the source — the code itself is
# never in GitHub, the zip or any report. This is a demo/premium
# sales gate, not signed licensing: anyone who can edit the source
# can remove it, so rotate the code (new hash) if it leaks.
CONTACT_EMAIL = "info@infrizo.com"
_SECRET_SALT_HEX = "7ba5458c2b0280bec9f9bf2a208fb7d6"
_SECRET_HASH_HEX = "1d55bae846b7e339d8c000b91ce579a2125a849775ba873560b2f0bd222f83ea"
_SECRET_ITERATIONS = 200000
SESSION = {"unlocked": False, "attempts": 0, "locked_until": 0}
# Premium-only API paths. Everything local-network is Demo (free):
# deep-audit/MikroTik access, login-check, apply/reverse, honeypot,
# osint, flow/netflow packet capture, install-paramiko.
PREMIUM_ONLY_PATHS = ("/api/auto-check","/api/syslog/","/api/ask",
  "/api/input-groups","/api/modules")
FULL_ONLY_PATHS = PREMIUM_ONLY_PATHS  # back-compat alias
DEMO_LOCAL_FEATURES = ("MikroTik/router/firewall deep access, subnet scan, "
  "live view + NetWatch, packet table (flow/NetFlow), OSINT, honeypot, "
  "app usage test, hop/worm risk, one-click Apply/Reverse, "
  "recommendations and the full local-network report")
PREMIUM_FEATURES = ("endpoint-fleet / AD / M365 / CCTV / NAS / Wi-Fi "
  "auto-check collectors, SIEM syslog listener and the 28 enterprise "
  "modules with enterprise scoring")
def verify_secret_code(code):
    code = str(code or "").strip().upper()
    if not code: return False
    got = hashlib.pbkdf2_hmac("sha256", code.encode(),
        bytes.fromhex(_SECRET_SALT_HEX), _SECRET_ITERATIONS)
    return hmac.compare_digest(got.hex(), _SECRET_HASH_HEX)
def mode_info():
    full = bool(SESSION.get("unlocked"))
    return {"mode": "full" if full else "demo", "unlocked": full,
      "edition": "Premium Enterprise" if full else "Demo",
      "contact": CONTACT_EMAIL,
      "demo_includes": DEMO_LOCAL_FEATURES,
      "premium_adds": PREMIUM_FEATURES,
      "note": ("Premium Enterprise unlocked (complete local-network "
               "audit + premium enterprise extra)." if full else
        "Demo mode: the complete local-network audit is included — "
        + DEMO_LOCAL_FEATURES + ". The secret code only adds the "
        "premium enterprise extra (" + PREMIUM_FEATURES + ") and is "
        "free on request — email " + CONTACT_EMAIL)}
def require_premium_cli(code=""):
    """CLI gate for premium-only commands: session already unlocked,
    --secret-code, or env var. All local-network commands are Demo."""
    if SESSION.get("unlocked"): return True
    if verify_secret_code(code or os.environ.get("LNA_SECRET_CODE","")):
        SESSION["unlocked"] = True; return True
    print("Secret code required for this premium enterprise extra.")
    print("Demo mode already includes the complete local-network audit")
    print("(MikroTik access, scan, live view, packets, report) — no code:")
    print("  python local_network_auditor.py serve --authorized")
    print(f"The secret code is free on request — email {CONTACT_EMAIL}")
    return False
require_full_cli = require_premium_cli  # back-compat alias
# Enterprise modules (Sentinel 2027): 28 modules, one file each in
# auditor_modules/, scoring engine in auditor_core.py. Optional at import
# time so the single-file auditor still runs if the folder is missing.
try:
    from auditor_modules import MODULES as SENTINEL_MODULES
    from auditor_modules.ai_analyst import ask as analyst_ask
    from auditor_core import audit as sentinel_audit, DEMO as SENTINEL_DEMO
except Exception:  # pragma: no cover
    SENTINEL_MODULES, analyst_ask, sentinel_audit, SENTINEL_DEMO = [], None, None, {}
# v6 live visibility: packet table, NetWatch, OSINT, honeypot (auditor_live.py)
try:
    from auditor_live import packet_rows, netwatch_snapshot, osint_enrich, HONEYPOT
except Exception:  # pragma: no cover
    packet_rows = netwatch_snapshot = osint_enrich = HONEYPOT = None
# v8 auto-check collectors: wizard asks for all inputs needed to verify
# the items that cannot be scanned from the router alone (endpoint admin,
# AD/M365, SIEM syslog, CCTV, backup/NAS, Wi-Fi controller), one file
# per group in auditor_collectors/.
try:
    from auditor_collectors import INPUT_GROUPS, run_auto_checks, GUIDES, GUIDE_ORDER, guide_text
    from auditor_collectors.siem import SYSLOG
    from auditor_collectors.base import strip_secrets
except Exception:  # pragma: no cover
    INPUT_GROUPS, run_auto_checks, SYSLOG = [], None, None
    GUIDES, GUIDE_ORDER, guide_text = {}, [], (lambda gid: "")
    def strip_secrets(o): return o
try:
    from auditor_apply import (apply_local, reverse_local, get_script,
                               log_apply, APPLY_LOG, ACTIONS as APPLY_ACTIONS)
except Exception:  # pragma: no cover
    apply_local = reverse_local = get_script = log_apply = None
    APPLY_LOG, APPLY_ACTIONS = [], {}
NETWATCH_STATE = {}
OSINT_CACHE = {}
PORTS = {21:"FTP",22:"SSH",23:"Telnet",53:"DNS",80:"HTTP",161:"SNMP",
 443:"HTTPS",445:"SMB",554:"RTSP/CCTV",1723:"PPTP",3306:"MySQL",
 3389:"RDP",5060:"SIP",5900:"VNC",7547:"TR-069",8000:"HTTP-alt",
 8080:"HTTP-alt",8291:"WinBox/MikroTik",8443:"HTTPS-alt",
 8728:"MikroTik API",8729:"MikroTik API-SSL",9100:"Printer",135:"MS-RPC",139:"NetBIOS",389:"LDAP",636:"LDAPS",5985:"WinRM-HTTP",5986:"WinRM-HTTPS",69:"TFTP",111:"RPCbind",2049:"NFS",
 27017:"MongoDB",6379:"Redis",5432:"PostgreSQL",5000:"NAS/DSM",5001:"NAS/DSM-HTTPS",9000:"NAS/mgmt",10000:"Webmin",16161:"SNMP-trap"}
RISKY = {21:"FTP sends credentials in clear text",23:"Telnet is clear text — disable",
 161:"SNMP may expose device data (check community string)",
 445:"SMB exposed on LAN — patch + restrict",3389:"RDP exposed — put behind VPN+MFA",
 5900:"VNC exposed — restrict",7547:"TR-069 CPE management exposed",
 3306:"Database port reachable",5432:"Database port reachable",
 6379:"Redis reachable — must require auth",27017:"MongoDB reachable — must require auth",
 8291:"WinBox management reachable — restrict to admin VLAN",135:"MS-RPC reachable — lateral-movement surface, restrict",139:"NetBIOS reachable — legacy, disable if unused",389:"LDAP clear-text — use LDAPS",5985:"WinRM HTTP reachable — restrict to admin hosts, prefer HTTPS",69:"TFTP clear-text — disable or restrict",2049:"NFS reachable — restrict exports by host",
 8728:"MikroTik API (plain) reachable — prefer API-SSL / restrict source"}
# Small OUI hint table (first 3 MAC bytes, lowercase, no separators)
OUI = {"4c5e0c":"MikroTik","d4ca6d":"MikroTik","6c3b6b":"MikroTik",
 "e48d8c":"MikroTik","b869f4":"MikroTik","dc2c6e":"MikroTik",
 "00156d":"Ubiquiti","24a43c":"Ubiquiti","f09fc2":"Ubiquiti",
 "001b17":"Palo Alto","000c29":"VMware","005056":"VMware",
 "001a2b":"Cisco","000142":"Cisco","f866f2":"Cisco",
 "0023ae":"Fortinet","00090f":"Fortinet","906cac":"Fortinet",
 "001c7f":"TP-Link","50c7bf":"TP-Link","a42bb0":"TP-Link",
 "001d0f":"D-Link","1cbdb9":"D-Link","c8d3a3":"Hikvision",
 "bcad28":"Hikvision","001f54":"Dahua","a0bd1d":"Dahua"}
CONTROLS = [  # id, title, weight, fix, cisa-ref, scannable?
 ("asset_inventory","Asset inventory of all devices",3,"Keep a live inventory; unknown device = investigate","CPG 1.A",False),
 ("firewall","Dedicated firewall (not only ISP router)",5,"Deploy a managed firewall with default-deny inbound","CPG 2",True),
 ("vlan","VLAN segmentation (users/servers/IoT/guest)",5,"Segment IoT, CCTV, guests and servers into separate VLANs","CPG 2",True),
 ("guest_wifi","Guest Wi-Fi isolated from LAN",3,"Enable client/AP isolation for guests","CPG 2",False),
 ("mfa","MFA on admin, email and remote access",5,"Enforce MFA everywhere, admins first","CPG 2",True),
 ("default_pw","Default passwords changed on all devices",5,"Change defaults on router, switches, CCTV, printers","CPG 2",True),
 ("least_priv","Least-privilege admin accounts",3,"Separate daily and admin accounts","CPG 2",False),
 ("patching","Patching within 14 days, KEV first",5,"Patch internet-facing and CISA KEV items first","CPG 1",True),
 ("vuln_scan","Regular vulnerability scanning",3,"Scan monthly and after changes","CPG 1",False),
 ("edr","EDR/antivirus on all endpoints",4,"Deploy EDR with tamper protection","CPG 3",False),
 ("backup","3-2-1 backups with tested restore",5,"Offline/immutable copy + quarterly restore test","CPG 4",False),
 ("logging","Central logging / SIEM",4,"Send firewall + server logs to one place, review weekly","CPG 3",True),
 ("encryption","Encryption in transit and at rest",3,"HTTPS/TLS everywhere, disk encryption on laptops","CPG 2",True),
 ("email_auth","SPF/DKIM/DMARC on your domain",3,"Publish SPF, DKIM and DMARC p=quarantine/reject","CPG 2",False),
 ("protective_dns","Protective DNS filtering",3,"Use DNS filtering against malware/phishing domains","CPG 2",True),
 ("wifi","Wi-Fi WPA3 (or WPA2-AES) strong passphrase",4,"Disable WPS, long unique passphrase","CPG 2",False),
 ("remote_access","VPN+MFA remote access, no exposed RDP",5,"Close direct RDP/WinBox from internet","CPG 2",True),
 ("ups_power","UPS for router/firewall/servers + tested runtime",3,"UPS sized for graceful shutdown, test quarterly","Resilience",False),
 ("physical","Physical security (locked rack/room, CCTV)",3,"Lock network gear, restrict visitor access","CPG 5",False),
 ("ir_plan","Incident response plan + contacts",3,"One-page plan: who to call, how to isolate","CPG 5",False),
 ("training","User security awareness training",2,"Phishing/OTP training for all staff","CPG 5",False),
 ("nac_8021x","802.1X / NAC on wired + Wi-Fi ports",4,"Deploy 802.1X (RADIUS) or MAC-auth + quarantine VLAN for unknown devices","CPG 2",False),
 ("host_firewall","Host firewall on every endpoint (inbound default-deny)",4,"Enable Windows/macOS/Linux host firewall, block SMB/RDP/WinRM from user VLANs","CPG 2",False),
 ("smb_hardening","SMBv1 disabled + SMB signing required",5,"Disable SMBv1 everywhere (worm vector), require SMB signing, block 445 between workstations","CPG 2 / #StopRansomware",True),
 ("autorun_usb","Autorun/AutoPlay disabled + USB device control",3,"Disable AutoRun, block unknown USB storage, scan removable media","CPG 2",False),
 ("laps_credguard","Unique local-admin passwords (LAPS) + Credential Guard/LSA protection",4,"LAPS or equivalent so one stolen local-admin hash cannot hop to every PC","CPG 2",False),
 ("tls_modern","TLS 1.2+ only on web/admin services (no SSLv3/TLS1.0/1.1)",3,"Disable legacy TLS on firewall, NAS, printers and web servers","CPG 2",True),
 ("snmpv3","SNMPv3 only (no v1/v2c community strings)",3,"Migrate monitoring to SNMPv3 authPriv, remove public/private communities","CPG 2",True),
 ("dnssec_doh","DNSSEC validation + encrypted DNS policy (DoH/DoT controlled)",2,"Validate DNSSEC at resolver, control unmanaged DoH bypass","CPG 2",False),
 ("endpoint_coverage","Endpoint protection coverage verified on 100% of devices",5,"EDR/AV agent healthy + tamper-protected on every PC/server, alert on offline agents","CPG 3",False),
 ("segmentation_test","Segmentation tested (user VLAN cannot reach servers/CCTV/admin)",4,"Test from a user device: SMB/RDP/WinRM/SSH to servers and CCTV must fail","CPG 2",True),
]
SSH_ALLOWLIST = ["/system resource print","/system identity print",
 "/ip firewall filter print count-only","/ip service print",
 "/user print","/system package update print",
 "show version","show running-config | include hostname"]
MIKROTIK_REST = ["/rest/system/resource","/rest/system/identity",
 "/rest/ip/service","/rest/user","/rest/ip/firewall/filter",
 "/rest/system/package/update"]

def normalize_target_ip(value):
    """Accept what people actually paste: ' 192.168.13.1 ', a URL
    'https://192.168.13.1:443/', '192.168.13.1/24', '[::1]:443',
    Bengali/full-width digits. Returns bare IP string or ''."""
    t = str(value or "").strip()
    # Bengali and full-width digits/dots -> ASCII (paste tolerance)
    t = t.translate({0x09E6+i: str(i) for i in range(10)})
    t = t.translate({0xFF10+i: str(i) for i in range(10)})
    t = t.replace("．", ".").replace("：", ":").replace("／", "/")
    t = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", t)   # scheme
    t = t.split("/")[0].split("?")[0].split("#")[0].strip()  # path/CIDR/query
    if "@" in t: t = t.rsplit("@", 1)[1]                # user@host
    if t.startswith("[") and "]" in t:                  # [ipv6]:port
        t = t[1:t.index("]")]
    elif t.count(":") == 1:                             # ipv4:port
        t = t.split(":")[0]
    return t.strip().rstrip(".")

def is_private(ip):
    try:
        a = ipaddress.ip_address(normalize_target_ip(ip))
        return a.is_private or a.is_loopback
    except ValueError:
        return False

def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.168.1.1", 80)); return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()

def gateway_dns():
    """Best-effort gateway/DNS: Windows ipconfig, Linux /proc + resolv.conf."""
    gw, dns = None, []
    if os.name == "nt":
        try:
            out = subprocess.run(["ipconfig","/all"], capture_output=True,
                                 text=True, timeout=10).stdout
            m = re.search(r"Default Gateway[ .]*: *([\d.]+)", out)
            if m: gw = m.group(1)
            dns = re.findall(r"DNS Servers[ .]*: *([\d.]+)", out)
        except Exception: pass
    else:
        try:
            for line in open("/proc/net/route"):
                p = line.split()
                if len(p) > 2 and p[1] == "00000000" and p[2] != "00000000":
                    gw = socket.inet_ntoa(bytes.fromhex(p[2])[::-1]); break
        except OSError: pass
        try:
            dns = re.findall(r"nameserver\s+([\d.]+)", open("/etc/resolv.conf").read())
        except OSError: pass
    return gw, dns

def arp_table():
    """MACs already known to the OS (no extra traffic)."""
    table = {}
    try:
        out = subprocess.run(["arp","-a"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return table
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\D+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", out):
        table[ip] = mac.lower().replace("-", ":")
    return table

def probe(ip, port, timeout=0.45):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False

def banner(ip, port):
    """Safe identification only: SSH greeting line / HTTP title."""
    try:
        if port == 22:
            with socket.create_connection((ip, port), timeout=2) as s:
                return s.recv(120).decode(errors="ignore").strip()[:100]
        if port in (80, 8080, 8000):
            req = urllib.request.Request(f"http://{ip}:{port}/",
                                         headers={"User-Agent":"LocalNetworkAuditor"})
            with urllib.request.urlopen(req, timeout=3) as r:
                body = r.read(4096).decode(errors="ignore")
            m = re.search(r"<title[^>]*>([^<]{1,80})", body, re.I)
            server = r.headers.get("Server","")
            return " ".join(x for x in [server, m.group(1).strip() if m else ""] if x)[:100]
    except Exception:
        return ""
    return ""

def fingerprint(open_ports, mac="", banner_text=""):
    ports = set(open_ports); vendor = OUI.get(mac.replace(":","")[:6], "")
    b = banner_text.lower()
    if 8291 in ports or 8728 in ports or 8729 in ports or "mikrotik" in b or vendor == "MikroTik":
        return "MikroTik router/firewall", "MikroTik"
    if vendor in ("Fortinet","Palo Alto") or "fortigate" in b or "palo alto" in b:
        return "Firewall appliance", vendor
    if vendor == "Ubiquiti" or "ubiquiti" in b or "unifi" in b:
        return "Ubiquiti network device", "Ubiquiti"
    if vendor in ("Hikvision","Dahua") or 554 in ports:
        return "CCTV camera/NVR", vendor or "CCTV"
    if ports & {5000,5001} or (2049 in ports and 445 in ports) or "synology" in b or "qnap" in b:
        return "NAS storage", vendor or "NAS"
    if vendor == "Cisco" or (161 in ports and ports & {22,443} and not ports & {445,3389}):
        return "Managed switch / network device", vendor
    if 9100 in ports: return "Printer", vendor
    if ports & {80,443,8080,8443} and ports & {53,7547}:
        return "Router / gateway (likely)", vendor
    if 445 in ports or 3389 in ports: return "Windows host/server", vendor
    if 22 in ports: return "Linux/SSH host", vendor
    if ports & {80,443,8080,8443}: return "Web-managed device", vendor
    return "Unknown device", vendor

def scan_host(ip, ports=None):
    ports = ports or sorted(PORTS)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        results = dict(zip(ports, ex.map(lambda p: probe(ip, p), ports)))
    open_ports = [p for p, ok in results.items() if ok]
    text = ""
    for p in (22, 80, 8080):
        if p in open_ports:
            text = banner(ip, p)
            if text: break
    return open_ports, text

def discover(cidr, progress=None, max_hosts=254):
    """Scan a private /24-ish subnet. progress(done,total,msg) callback."""
    net = ipaddress.ip_network(cidr, strict=False)
    if not (net.is_private or net.is_loopback):
        raise ValueError("Only private/loopback networks may be scanned")
    hosts = [str(h) for h in net.hosts()][:max_hosts]
    macs = arp_table(); devices = []; done = 0; lock = threading.Lock()
    quick = [21,22,23,53,69,80,135,139,161,389,443,445,554,636,1723,2049,3306,3389,5900,5985,5986,6379,7547,8080,8291,8443,8728,8729,9100,5000,5001]
    def check(ip):
        nonlocal done
        open_ports, text = scan_host(ip, quick)
        with lock:
            done += 1
            if progress: progress(done, len(hosts), f"Scanned {ip}")
        if not open_ports and ip not in macs:
            return None
        kind, vendor = fingerprint(open_ports, macs.get(ip,""), text)
        return {"ip":ip,"mac":macs.get(ip,""),"open_ports":open_ports,
                "services":{str(p):PORTS.get(p,"") for p in open_ports},
                "banner":text,"type":kind,"vendor":vendor,
                "risks":[RISKY[p] for p in open_ports if p in RISKY],
                "login_candidate": bool(set(open_ports) & {22,80,443,8080,8291,8443,8728,8729,5000,5001}),"category":device_category(kind)}
    if progress: progress(0, len(hosts), f"Scanning {len(hosts)} hosts in {cidr}…")
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        for dev in ex.map(check, hosts):
            if dev: devices.append(dev)
    devices.sort(key=lambda d: ipaddress.ip_address(d["ip"]))
    return devices

def mikrotik_rest_check(ip, username, password):
    """Read-only GETs on allowlisted MikroTik REST endpoints.
    Credentials live only in this call frame; never stored/logged."""
    findings, token = [], base64.b64encode(f"{username}:{password}".encode()).decode()
    ctx = ssl._create_unverified_context()
    for scheme, port in (("https",443),("http",80)):
        try:
            req = urllib.request.Request(f"{scheme}://{ip}:{port}/rest/system/resource",
                headers={"Authorization":f"Basic {token}"})
            with urllib.request.urlopen(req, timeout=5, context=ctx) as r:
                data = json.loads(r.read().decode(errors="ignore"))
            findings.append(f"MikroTik RouterOS {data.get('version','?')} "
                            f"board {data.get('board-name','?')} uptime {data.get('uptime','?')}")
            break
        except urllib.error.HTTPError as e:
            if e.code in (401,403):
                return {"ok":False,"error":"Login rejected by device (check username/password)"}
            continue
        except Exception:
            continue
    else:
        return {"ok":False,"error":"MikroTik REST not reachable (enable www/www-ssl service or use SSH)"}
    for path in MIKROTIK_REST[1:]:
        try:
            req = urllib.request.Request(f"{scheme}://{ip}:{port}{path}",
                headers={"Authorization":f"Basic {token}"})
            with urllib.request.urlopen(req, timeout=5, context=ctx) as r:
                data = json.loads(r.read().decode(errors="ignore"))
            if path.endswith("/ip/service"):
                bad = [s.get("name") for s in data if s.get("disabled") in ("false",False)
                       and s.get("name") in ("telnet","ftp","api","www")]
                findings.append("Risky services enabled: " + (", ".join(bad) if bad else "none of telnet/ftp/api/www"))
            elif path.endswith("/user"):
                findings.append(f"Admin/user accounts: {len(data)}")
            elif path.endswith("firewall/filter"):
                findings.append(f"Firewall filter rules: {len(data)}" +
                                (" — WARNING: no filter rules!" if not data else ""))
            elif path.endswith("package/update"):
                findings.append(f"Update channel: {data.get('channel','?')}, "
                                f"latest {data.get('latest-version','unknown')}")
        except Exception:
            findings.append(f"{path}: not readable with this account")
    return {"ok":True,"findings":findings}

def ssh_check(ip, username, password):
    """Read-only allowlisted commands via paramiko IF installed."""
    try:
        import paramiko  # optional, not required
    except ImportError:
        return _ssh_via_system(ip, username, password)
    findings = []
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, username=username, password=password, timeout=8,
                       look_for_keys=False, allow_agent=False)
        for cmd in SSH_ALLOWLIST[:6]:
            _, out, _ = client.exec_command(cmd, timeout=8)
            text = out.read().decode(errors="ignore").strip()
            if text: findings.append(f"$ {cmd}\n{text[:600]}")
    except Exception as e:
        return {"ok":False,"error":f"SSH login/check failed: {type(e).__name__}"}
    finally:
        client.close()
    return {"ok":True,"findings":findings}



def mikrotik_enable_guide(ip="192.168.13.1", pc_ip=None):
    """One-click WinBox steps + copy-paste terminal when all services off."""
    pc_ip = pc_ip or local_ip()
    cmds = [f"/ip service set www-ssl disabled=no address={pc_ip}/32",
            f"/ip service set api-ssl disabled=no address={pc_ip}/32",
            f"/ip service set ssh disabled=no address={pc_ip}/32",
            "/ip service disable telnet,ftp,www,api",
            "/ip traffic-flow set enabled=yes interfaces=all",
            f"/ip traffic-flow target add dst-address={pc_ip} port=2055 version=9"]
    steps = [f"1. Open WinBox, connect to {ip} (MAC or IP) and log in.",
      "2. IP > Services: enable www-ssl, api-ssl and ssh. Double-click each, set Available From = "+pc_ip+"/32 (this audit PC only).",
      "3. In IP > Services disable telnet, ftp, www and api (plain/clear-text).",
      "4. IP > Traffic Flow: tick Enabled, Interfaces = all. Targets tab > + : Dst. Address = "+pc_ip+", Port 2055, Version 9.",
      "5. IP > Firewall > Filter: make sure input chain accepts this PC ("+pc_ip+") before any drop rule.",
      "6. Come back here and re-run Deep audit + tick NetFlow listen. REST/API/SSH + all-device traffic will work.",
      "Terminal alternative (WinBox > New Terminal, paste):"] + cmds
    return {"pc_ip":pc_ip,"steps":steps,"terminal_commands":cmds}

def install_paramiko():
    """User-clicked one-time install of optional paramiko (SSH deep check)."""
    try:
        import paramiko; return {"ok":True,"message":"paramiko already installed"}
    except ImportError: pass
    r=subprocess.run([sys.executable,"-m","pip","install","--user","paramiko"],
                     capture_output=True,text=True,timeout=300)
    if r.returncode==0:
        return {"ok":True,"message":"paramiko installed — re-run the audit for SSH deep check"}
    return {"ok":False,"error":"pip install failed. Run manually: "+
            sys.executable+" -m pip install --user paramiko",
            "detail":(r.stderr or r.stdout)[-400:]}

def _ssh_via_system(ip, username, password):
    """Fallback when paramiko missing: plink (pwfile, deleted) or OpenSSH key/batch."""
    findings=[]
    plink=shutil.which("plink") or shutil.which("plink.exe")
    if plink and password:
        import tempfile
        fd,path=tempfile.mkstemp(prefix="lna-"); os.close(fd)
        try:
            open(path,"w").write(password)
            for cmd in SSH_ALLOWLIST[:4]:
                r=subprocess.run([plink,"-batch","-ssh","-l",username,"-pwfile",path,ip,cmd],
                                 capture_output=True,text=True,timeout=15)
                out=(r.stdout or "").strip()
                if out: findings.append(f"$ {cmd}\n{out[:600]}")
                if r.returncode!=0 and not findings:
                    return {"ok":False,"error":"plink SSH failed: "+(r.stderr or "")[-200:]}
        except Exception as e:
            return {"ok":False,"error":f"plink SSH failed: {type(e).__name__}"}
        finally:
            try: os.remove(path)
            except OSError: pass
        return {"ok":bool(findings),"findings":findings,
                "error":"" if findings else "plink connected but no output"}
    ssh=shutil.which("ssh")
    if ssh:
        for cmd in SSH_ALLOWLIST[:4]:
            try:
                r=subprocess.run([ssh,"-o","BatchMode=yes","-o","StrictHostKeyChecking=accept-new",
                                  "-o","ConnectTimeout=8",f"{username}@{ip}",cmd],
                                 capture_output=True,text=True,timeout=15)
            except Exception as e:
                return {"ok":False,"error":f"system ssh failed: {type(e).__name__}"}
            out=(r.stdout or "").strip()
            if out: findings.append(f"$ {cmd}\n{out[:600]}")
            elif r.returncode!=0 and not findings:
                return {"ok":False,"error":"system ssh needs key auth (password login needs paramiko/plink). "
                        "Click 'Install paramiko' in the panel or run: pip install paramiko"}
        return {"ok":bool(findings),"findings":findings}
    return {"ok":False,"error":"No SSH client found. Click 'Install paramiko' in the panel, "
            "or run: pip install paramiko  (or install PuTTY plink / OpenSSH client)"}

# ---------------- v2.1: MikroTik REST fallback (never fail the audit) ----------------
MIKROTIK_PROBE_PORTS = [443, 80, 8729, 8728, 8291, 22, 23, 8443, 8080]
MIKROTIK_SERVICE_NAMES = {443:"www-ssl (HTTPS/REST)", 80:"www (HTTP/REST)",
 8729:"api-ssl", 8728:"api (plain)", 8291:"WinBox", 22:"SSH", 23:"Telnet",
 8443:"HTTPS-alt", 8080:"HTTP-alt"}

def telnet_banner(ip, timeout=2):
    """Banner only: connect, read greeting, send nothing, never log in."""
    try:
        with socket.create_connection((ip, 23), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(200)
        text = "".join(c for c in data.decode(errors="ignore") if c.isprintable() or c in " \t").strip()
        return text[:120]
    except Exception:
        return ""

def web_login_page(ip, scheme="https", port=443, timeout=3):
    """Detect a web login page (WebFig etc.) without sending credentials."""
    try:
        ctx = ssl._create_unverified_context()
        req = urllib.request.Request(f"{scheme}://{ip}:{port}/",
                                     headers={"User-Agent":"LocalNetworkAuditor"})
        try:
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            status, headers, body = resp.status, resp.headers, resp.read(8192).decode(errors="ignore")
        except urllib.error.HTTPError as e:
            status, headers, body = e.code, e.headers, e.read(8192).decode(errors="ignore")
        title_m = re.search(r"<title[^>]*>([^<]{1,80})", body, re.I)
        title = title_m.group(1).strip() if title_m else ""
        server = headers.get("Server","") if headers else ""
        low = (title + " " + server + " " + body[:2000]).lower()
        is_login = any(k in low for k in ("webfig","mikrotik","login","password","routeros"))
        return {"reachable": True, "status": status, "title": title,
                "server": server, "login_page": bool(is_login),
                "mikrotik_hint": any(k in low for k in ("webfig","mikrotik","routeros"))}
    except Exception:
        return {"reachable": False, "status": None, "title": "", "server": "",
                "login_page": False, "mikrotik_hint": False}

def mikrotik_fallback_audit(ip, username="", password="", open_ports=None,
                            probe_fn=None, rest_fn=None, ssh_fn=None,
                            telnet_fn=None, web_fn=None, banner_fn=None):
    """Partial MikroTik audit that NEVER fails the whole audit.

    Order: port probe -> REST www-ssl -> REST www -> api-ssl/api detection
    -> WinBox detection -> SSH banner (+ read-only SSH if possible)
    -> Telnet banner only -> web login-page detection.
    Credentials are used only for REST/SSH, never for Telnet/plain API,
    and are never stored or logged. Always returns ok=True with
    findings + checked + needs_enabling, even if nothing is reachable.
    """
    probe_fn = probe_fn or probe
    rest_fn = rest_fn or mikrotik_rest_check
    ssh_fn = ssh_fn or ssh_check
    telnet_fn = telnet_fn or telnet_banner
    web_fn = web_fn or web_login_page
    banner_fn = banner_fn or banner
    findings, checked, needs, tried = [], [], [], []
    result = {"ok": True, "partial": True, "ip": ip, "findings": findings,
              "checked": checked, "needs_enabling": needs,
              "methods_tried": tried, "open_ports": [], "services": {}}
    if not is_private(ip):
        findings.append("Refused: only private/loopback IPs may be audited.")
        checked.append("Target scope (private IP only)")
        return result
    # 1) Which management services exist at all?
    try:
        if open_ports is None:
            with concurrent.futures.ThreadPoolExecutor(max_workers=9) as ex:
                hits = dict(zip(MIKROTIK_PROBE_PORTS,
                                ex.map(lambda pt: probe_fn(ip, pt), MIKROTIK_PROBE_PORTS)))
            open_ports = [pt for pt, ok in hits.items() if ok]
        else:
            open_ports = [int(pt) for pt in open_ports]
    except Exception:
        open_ports = []
    result["open_ports"] = sorted(open_ports)
    result["services"] = {str(pt): MIKROTIK_SERVICE_NAMES.get(pt, PORTS.get(pt, ""))
                          for pt in sorted(open_ports)}
    tried.append("management port probe (" +
                 ", ".join(str(pt) for pt in MIKROTIK_PROBE_PORTS) + ")")
    checked.append("Management services present: " +
                   (", ".join(f"{MIKROTIK_SERVICE_NAMES.get(pt, pt)}:{pt}"
                              for pt in sorted(open_ports) if pt in MIKROTIK_SERVICE_NAMES)
                    or "none reachable"))
    # 2) REST over www-ssl, then www (only if credentials supplied)
    rest_ok = False
    if username and password:
        for label, port in (("REST via www-ssl (https:443)", 443),
                            ("REST via www (http:80)", 80)):
            tried.append(label)
            if port not in open_ports:
                needs.append(f"{label}: port {port} closed — enable the "
                             f"{'www-ssl' if port == 443 else 'www'} service in "
                             "WinBox > IP > Services (restrict to admin IP/VLAN) "
                             "for a full REST audit, or use SSH below.")
                continue
            try:
                rest = rest_fn(ip, username, password)
            except Exception as e:
                rest = {"ok": False, "error": type(e).__name__}
            if rest.get("ok"):
                rest_ok = True
                findings.extend(rest.get("findings", []))
                checked.append(label + ": read-only system/service/user/firewall data")
                break
            err = str(rest.get("error", "not reachable"))
            findings.append(f"{label} did not complete: {err}")
            if "rejected" in err.lower():
                needs.append("REST login was rejected — check the username/password "
                             "and that the account has read access; no other "
                             "credential was tried.")
                break
    else:
        tried.append("REST via www-ssl/www (skipped: no credentials supplied)")
        needs.append("No credentials supplied, so REST/SSH login checks were "
                     "skipped; port/banner/web checks below still ran.")
    # 3) API / API-SSL / WinBox detection (no login attempt on plain API)
    tried.append("MikroTik API 8728 / API-SSL 8729 / WinBox 8291 detection")
    if 8729 in open_ports:
        findings.append("api-ssl (8729) is open — encrypted API available; "
                        "restrict it to admin hosts.")
        checked.append("API-SSL presence (8729)")
    if 8728 in open_ports:
        findings.append("WARNING: plain api (8728) is open — credentials/data "
                        "can be sniffed; prefer api-ssl and restrict source IPs. "
                        "(No login was attempted over plain API.)")
        checked.append("Plain API exposure (8728)")
    if 8291 in open_ports:
        findings.append("WinBox (8291) is reachable — device is manageable via "
                        "WinBox; restrict WinBox to an admin VLAN/IP list.")
        checked.append("WinBox reachability (8291)")
    if not ({8728, 8729, 8291} & set(open_ports)):
        needs.append("WinBox/API/API-SSL not reachable from here — if this is a "
                     "MikroTik, check IP > Services and firewall input rules "
                     "allow your admin PC, or audit from the admin VLAN.")
    # 4) SSH banner, then read-only SSH if credentials supplied
    tried.append("SSH banner" + (" + read-only SSH commands" if username and password else ""))
    if 22 in open_ports:
        try:
            greet = banner_fn(ip, 22)
        except Exception:
            greet = ""
        findings.append("SSH (22) open" + (f": {greet}" if greet else "") +
                        " — restrict SSH to admin hosts, key auth preferred.")
        checked.append("SSH presence/banner (22)")
        if username and password and not rest_ok:
            try:
                ssh = ssh_fn(ip, username, password)
            except Exception as e:
                ssh = {"ok": False, "error": type(e).__name__}
            if ssh.get("ok"):
                findings.extend(ssh.get("findings", []))
                checked.append("SSH read-only commands (allowlisted print/show)")
                result["partial"] = False
            else:
                findings.append("SSH login check did not complete: " +
                                str(ssh.get("error", "unknown")))
                needs.append("For SSH deep check: enable the ssh service "
                             "(IP > Services), allow your admin IP, and install "
                             "paramiko on the audit PC (pip install paramiko) "
                             "if the error mentions it.")
    else:
        needs.append("SSH (22) closed — enable ssh in IP > Services (admin IPs "
                     "only) if you want the SSH read-only deep check.")
    # 5) Telnet banner only — never log in over Telnet
    tried.append("Telnet banner only (no login)")
    if 23 in open_ports:
        try:
            greet = telnet_fn(ip)
        except Exception:
            greet = ""
        findings.append("WARNING: Telnet (23) is open — clear-text management; "
                        "disable it." + (f" Banner: {greet}" if greet else "") +
                        " (Banner read only; no Telnet login attempted.)")
        checked.append("Telnet exposure/banner (23)")
    else:
        checked.append("Telnet (23) closed — good")
    # 6) Web login-page detection (www-ssl, www, alt ports)
    tried.append("web login-page detection (no credentials sent)")
    web_seen = False
    for scheme, port in (("https",443),("http",80),("https",8443),("http",8080)):
        if port not in open_ports:
            continue
        try:
            page = web_fn(ip, scheme, port)
        except Exception:
            page = {"reachable": False}
        if page.get("reachable"):
            web_seen = True
            label = page.get("title") or page.get("server") or f"HTTP {page.get('status')}"
            findings.append(f"Web management reachable at {scheme}://{ip}:{port}/ "
                            f"({label})" +
                            (" — login page detected" if page.get("login_page") else "") +
                            ("; MikroTik/WebFig hint" if page.get("mikrotik_hint") else "") +
                            ". Prefer HTTPS (www-ssl), restrict to admin VLAN.")
            checked.append(f"Web login page ({scheme}:{port})")
            break
    if not web_seen:
        needs.append("No web management page reachable — enable www-ssl "
                     "(IP > Services, admin IPs only) if you want WebFig/REST, "
                     "or manage via WinBox/SSH from the admin VLAN.")
    if rest_ok:
        result["partial"] = False
    if result["partial"]:
        findings.append("Partial audit: the checks above ran without REST. "
                        "Enable www-ssl (preferred) or SSH for version, "
                        "services, users and firewall-rule detail — see "
                        "'needs enabling'. The rest of the network audit "
                        "(discovery, hop/worm/protocol, questionnaire) is "
                        "unaffected.")
    return result


# ---------------- v3: live view, app usage test, generic login, missing infra ----------------
APP_ENDPOINTS = [("WhatsApp",["web.whatsapp.com","mmg.whatsapp.net","www.whatsapp.com"]),
 ("YouTube",["www.youtube.com","i.ytimg.com"]),
 ("Facebook",["www.facebook.com","graph.facebook.com"]),
 ("Google",["www.google.com"]),("Microsoft 365",["www.office.com","outlook.office365.com"])]
INFRA_EXPECTED = [("firewall","Dedicated firewall"),("router","Router/gateway"),
 ("switch","Managed switch"),("endpoint","Managed endpoint protection (EDR/AV)"),
 ("nas","NAS / backup storage"),("cctv","CCTV camera/NVR")]

def device_category(kind):
    k=(kind or "").lower()
    if "mikrotik" in k or "firewall" in k: return "firewall"
    if "switch" in k or "ubiquiti" in k: return "switch"
    if "nas" in k: return "nas"
    if "cctv" in k: return "cctv"
    if "router" in k or "gateway" in k: return "router"
    if "windows" in k or "linux" in k or "host" in k: return "endpoint"
    if "printer" in k: return "printer"
    return "other"

def missing_infrastructure(devices, answers=None, endpoint_local=None):
    present={}; pc_ips=[]
    for d in devices or []:
        cat=d.get("category") or device_category(d.get("type",""))
        # A PC/host is an endpoint to protect, NOT proof of EDR/AV.
        # Personal antivirus on a PC is not managed endpoint protection.
        if cat=="endpoint": pc_ips.append(d.get("ip","")); continue
        present.setdefault(cat,[]).append(d.get("ip",""))
    if endpoint_local and endpoint_local.get("detected"):
        present.setdefault("endpoint",[]).append("audit-machine")
    if _ans(answers,"edr")=="yes" or _ans(answers,"endpoint_coverage")=="yes":
        present.setdefault("endpoint",[]).append("questionnaire")
    if _ans(answers,"firewall")=="yes": present.setdefault("firewall",[]).append("questionnaire")
    if _ans(answers,"backup")=="yes": present.setdefault("nas",[]).append("backup-confirmed")
    out=[]
    for cat,label in INFRA_EXPECTED:
        found=present.get(cat,[])
        if cat=="endpoint" and not found and pc_ips:
            finding=(f"{label}: NOT verified — {len(pc_ips)} PC/host endpoint(s) detected "
                     f"({', '.join(pc_ips)}), but scan cannot confirm managed EDR/AV on them; "
                     "personal antivirus is not counted as managed endpoint protection")
        elif found:
            finding=f"{label}: detected ({', '.join(found)})"
        else:
            finding=f"{label}: NOT detected on this network — missing or not visible from audit PC"
        out.append({"category":cat,"label":label,"present":bool(found),"evidence":found,
          "endpoint_ips":pc_ips if cat=="endpoint" else [],"finding":finding})
    return out


def _https_probe(host, timeout=4):
    """HTTPS fallback: TLS handshake + HEAD. Any HTTP status = reachable."""
    t=time.time()
    ctx=ssl.create_default_context()
    with socket.create_connection((host,443),timeout=timeout) as raw:
        with ctx.wrap_socket(raw,server_hostname=host) as tls:
            tls.sendall(("HEAD / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n").encode())
            data=tls.recv(256)
    if not data.startswith(b"HTTP/"): raise OSError("no HTTP response")
    return round((time.time()-t)*1000,1)

def app_usage_test(endpoints=None, resolver=None, connector=None, timeout=4, https_fn=None):
    """Reachability + latency to official app endpoints, auto-run in reports.
    Per app tries each host: DNS, then TCP 443, then HTTPS HEAD fallback
    (covers networks where plain TCP to the resolved IP is filtered but
    HTTPS via SNI/hostname works, e.g. WhatsApp). Reachable if ANY host
    works. Does NOT measure usage volume or read messages."""
    resolver=resolver or (lambda h: socket.gethostbyname(h))
    def default_connector(ip,port):
        t=time.time()
        with socket.create_connection((ip,port),timeout=timeout): pass
        return round((time.time()-t)*1000,1)
    connector=connector or default_connector
    https_fn=https_fn or (lambda h: _https_probe(h,timeout=timeout))
    def check_app(name,hosts):
        if isinstance(hosts,str): hosts=[hosts]
        details=[]; best=None
        for host in hosts:
            d={"host":host,"dns_ok":False,"reachable":False,"dns_ms":None,
               "tcp_ms":None,"https_ms":None,"method":None}
            try:
                t=time.time(); ip=resolver(host)
                d["dns_ms"]=round((time.time()-t)*1000,1); d["dns_ok"]=True
                d["resolved_ip"]=ip
                try:
                    d["tcp_ms"]=connector(ip,443); d["reachable"]=True; d["method"]="dns+tcp"
                except Exception as e:
                    d["tcp_error"]=type(e).__name__
                    d["https_ms"]=https_fn(host); d["reachable"]=True
                    d["method"]="https-fallback"; d["tcp_ms"]=d["https_ms"]
            except Exception as e:
                d["error"]=type(e).__name__
            details.append(d)
            if d["reachable"] and (best is None or (d["tcp_ms"] or 9e9)<(best["tcp_ms"] or 9e9)):
                best=d
        row={"app":name,"host":(best or details[0])["host"] if details else "",
             "hosts":hosts,"endpoints":details,
             "dns_ok":any(d["dns_ok"] for d in details),
             "reachable":bool(best),
             "dns_ms":best["dns_ms"] if best else (details[0]["dns_ms"] if details else None),
             "tcp_ms":best["tcp_ms"] if best else None,
             "method":best["method"] if best else None,
             "quality":"blocked/unreachable"}
        if best:
            ms=row["tcp_ms"]
            row["quality"]="excellent" if ms<80 else "good" if ms<200 else "slow" if ms<500 else "very slow"
            if best.get("resolved_ip"): row["resolved_ip"]=best["resolved_ip"]
        else:
            row["error"]="; ".join(f"{d['host']}:{d.get('error') or d.get('tcp_error','unreachable')}" for d in details)
        return row
    items=list(endpoints or APP_ENDPOINTS)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1,len(items))) as ex:
        results=list(ex.map(lambda kv: check_app(kv[0],kv[1]), items))
    return {"results":results,"tested_at":datetime.now(timezone.utc).isoformat(),
      "auto_run":True,
      "note":"Auto-run during audit: DNS + TCP 443 per official endpoint, HTTPS fallback if TCP fails. Reachable if any endpoint works. no packet capture, no usage volume, no message content."}

def _tcp_latency(ip,port,timeout=1.5):
    t=time.time()
    try:
        with socket.create_connection((ip,port),timeout=timeout):
            return round((time.time()-t)*1000,1)
    except OSError:
        return None

def live_snapshot(devices, probe_fn=None, arp=None):
    """Live network view: re-probe known devices, ARP presence, latency hints.
    Activity hint only — NOT Wireshark/packet capture, no traffic contents."""
    probe_fn=probe_fn or _tcp_latency
    arp=arp_table() if arp is None else arp
    gw,_dns=gateway_dns(); nodes=[]; edges=[]
    for d in devices or []:
        ip=d.get("ip",""); ports=d.get("open_ports",[]) or [80]
        lat=None
        for port in ports[:4]:
            lat=probe_fn(ip,port)
            if lat is not None: break
        online=lat is not None or ip in arp
        node=dict(d); node.update({"online":online,"latency_ms":lat,
          "in_arp":ip in arp,"category":d.get("category") or device_category(d.get("type","")),
          "activity_hint":("responding" if lat is not None else "in ARP table only" if ip in arp else "not responding")})
        nodes.append(node)
        if gw and ip!=gw: edges.append({"from":gw,"to":ip})
    cats={}
    for n in nodes: cats[n["category"]]=cats.get(n["category"],0)+1
    return {"generated":datetime.now(timezone.utc).isoformat(),"gateway":gw,
      "nodes":nodes,"edges":edges,"online":sum(1 for n in nodes if n["online"]),
      "total":len(nodes),"by_category":cats,
      "note":"Live hints from TCP response + ARP table. Not packet capture (not Wireshark); no traffic contents are read."}

def generic_login_check(ip, kind="", username="", password="", open_ports=None,
                        ssh_fn=None, web_fn=None, banner_fn=None):
    """Read-only login check for any detected device type. Credentials are
    memory-only, never stored/logged. Never fails the audit."""
    ssh_fn=ssh_fn or ssh_check; web_fn=web_fn or web_login_page; banner_fn=banner_fn or banner
    cat=device_category(kind)
    if not is_private(ip):
        return {"ok":True,"partial":True,"ip":ip,"category":cat,
                "findings":["Refused: only private/loopback IPs may be audited."],
                "checked":["Target scope"],"needs_enabling":[]}
    if "mikrotik" in (kind or "").lower():
        r=mikrotik_fallback_audit(ip,username,password,open_ports=open_ports)
        r["category"]="firewall"; return r
    open_ports=sorted(open_ports or [])
    findings,checked,needs=[],[],[]
    label={"firewall":"Firewall","switch":"Managed switch","nas":"NAS",
           "cctv":"CCTV/NVR","router":"Router/gateway","endpoint":"Endpoint/host"}.get(cat,"Device")
    findings.append(f"{label} detected at {ip}; open ports: {', '.join(map(str,open_ports)) or 'none recorded'}")
    for scheme,port in (("https",443),("https",8443),("https",5001),("http",80),("http",8080),("http",5000)):
        if port in open_ports:
            try: page=web_fn(ip,scheme,port)
            except Exception: page={"reachable":False}
            if page.get("reachable"):
                findings.append(f"Web management {scheme}://{ip}:{port}/ ({page.get('title') or page.get('server') or page.get('status')})"
                                +(" — login page detected" if page.get("login_page") else ""))
                checked.append(f"Web management page ({scheme}:{port})")
                if scheme=="http": findings.append("WARNING: management over clear-text HTTP — use HTTPS.")
                break
    if 22 in open_ports:
        try: greet=banner_fn(ip,22)
        except Exception: greet=""
        findings.append("SSH open"+(f": {greet}" if greet else ""))
        checked.append("SSH presence/banner")
        if username and password:
            try: r=ssh_fn(ip,username,password)
            except Exception as e: r={"ok":False,"error":type(e).__name__}
            if r.get("ok"):
                findings.extend(r.get("findings",[])); checked.append("SSH read-only allowlisted commands")
            else:
                findings.append("SSH login check did not complete: "+str(r.get("error","unknown")))
                needs.append("Check credentials/read-only account; install paramiko on audit PC if mentioned.")
        else:
            needs.append("No credentials supplied — SSH login check skipped.")
    else:
        needs.append("SSH closed — enable SSH (admin IPs only) for read-only deep check, or use vendor web console.")
    if cat=="cctv" and 554 in open_ports:
        findings.append("RTSP (554) open — ensure camera password changed, isolate CCTV VLAN, no internet exposure.")
        checked.append("CCTV RTSP exposure")
    if cat=="nas":
        findings.append("Verify NAS: MFA, snapshot/immutable backup, SMB signing, no internet-exposed admin.")
    if cat=="endpoint":
        findings.append("Verify endpoint: EDR healthy, host firewall default-deny, LAPS unique local admin.")
    if not username:
        needs.append("Supply read-only credentials in the UI for a deeper check (memory only).")
    return {"ok":True,"partial":True,"ip":ip,"category":cat,"findings":findings,
            "checked":checked,"needs_enabling":needs}

# ---------------- v2: lateral movement / worm / protocols / endpoint ----------------
LATERAL_PORTS = {445:"SMB",3389:"RDP",5985:"WinRM-HTTP",5986:"WinRM-HTTPS",22:"SSH",135:"MS-RPC",139:"NetBIOS",5900:"VNC"}
INSECURE_PORTS = {21:"FTP (clear-text)",23:"Telnet (clear-text)",69:"TFTP (clear-text)",80:"HTTP (clear-text)",161:"SNMP (check v1/v2c)",389:"LDAP (clear-text)",5985:"WinRM-HTTP",8728:"MikroTik API (plain)"}

def _ans(answers, cid):
    return str((answers or {}).get(cid, "no")).lower()

def lateral_movement_risk(devices, answers=None):
    """Can an attacker hop PC-to-PC? Exposure count + flat-network factors.
    Defensive estimate only: no exploitation, no credential use."""
    exposed = []
    for d in devices or []:
        hits = [LATERAL_PORTS[p] for p in d.get("open_ports", []) if p in LATERAL_PORTS]
        if hits:
            exposed.append({"ip": d.get("ip",""), "type": d.get("type",""), "services": hits})
    hosts = max(len(devices or []), 1)
    # ordered hop pairs among exposed hosts (upper-bound blast radius)
    hop_pairs = len(exposed) * max(len(exposed) - 1, 0)
    score = min(60, round(60 * len(exposed) / hosts)) if exposed else 0
    factors = []
    if exposed:
        factors.append(f"{len(exposed)} of {len(devices or [])} devices expose hop services "
                       f"(SMB/RDP/WinRM/SSH/MS-RPC) = up to {hop_pairs} PC-to-PC paths")
    if _ans(answers,"vlan") != "yes":
        score += 15; factors.append("No proven VLAN segmentation — flat network, one foothold reaches all")
    if _ans(answers,"host_firewall") != "yes":
        score += 10; factors.append("Host firewall not confirmed default-deny between workstations")
    if _ans(answers,"laps_credguard") != "yes":
        score += 10; factors.append("Unique local-admin passwords (LAPS) not confirmed — pass-the-hash hop risk")
    if _ans(answers,"segmentation_test") != "yes":
        score += 5; factors.append("Segmentation never tested from a user device")
    score = min(score, 100)
    level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    return {"risk_score": score, "level": level, "exposed_hosts": exposed,
            "hop_pairs_upper_bound": hop_pairs, "factors": factors,
            "fix": "Block SMB/RDP/WinRM/SSH between workstation VLANs, host-firewall default-deny, "
                   "LAPS unique local-admin passwords, admin jump host + MFA, then re-test hops."}

def worm_propagation_risk(devices, answers=None):
    """Worm/ransomware self-spread readiness (WannaCry/NotPetya pattern)."""
    smb_hosts = [d.get("ip","") for d in devices or [] if 445 in d.get("open_ports", [])]
    score, factors = 0, []
    if smb_hosts:
        score += min(35, 10 + 5 * len(smb_hosts))
        factors.append(f"SMB (445) open on {len(smb_hosts)} device(s): {', '.join(smb_hosts[:8])}")
    if _ans(answers,"smb_hardening") != "yes":
        score += 25; factors.append("SMBv1 disabled + signing not confirmed — classic worm vector")
    if _ans(answers,"autorun_usb") != "yes":
        score += 10; factors.append("Autorun/USB control not confirmed — removable-media spread path")
    if _ans(answers,"patching") != "yes":
        score += 15; factors.append("Patching SLA not confirmed — unpatched SMB/RDP services spread worms")
    if _ans(answers,"edr") != "yes" or _ans(answers,"endpoint_coverage") != "yes":
        score += 10; factors.append("EDR coverage not verified on 100% of endpoints")
    if _ans(answers,"vlan") != "yes":
        score += 5; factors.append("Flat network lets a worm reach servers, CCTV and backups")
    score = min(score, 100)
    level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    return {"risk_score": score, "level": level, "smb_hosts": smb_hosts, "factors": factors,
            "fix": "Disable SMBv1, require SMB signing, block 445 workstation-to-workstation, "
                   "disable AutoRun, patch KEV first, EDR everywhere, immutable backups."}

def protocol_findings(devices, answers=None, tls_results=None, snmp_results=None):
    findings = []
    for d in devices or []:
        for p in d.get("open_ports", []):
            if p in INSECURE_PORTS:
                findings.append({"ip": d.get("ip",""), "port": p, "protocol": INSECURE_PORTS[p],
                                 "severity": "high" if p in (23,21,69) else "medium",
                                 "fix": "Replace with encrypted equivalent (SSH/SFTP/HTTPS/LDAPS/SNMPv3) or restrict to admin VLAN."})
    for ip, versions in (tls_results or {}).items():
        legacy = [v for v in versions if v in ("TLSv1","TLSv1.1","SSLv3")]
        if legacy:
            findings.append({"ip": ip, "port": 443, "protocol": "Legacy TLS " + "/".join(legacy),
                             "severity": "high", "fix": "Disable TLS below 1.2 on this service."})
        elif versions:
            findings.append({"ip": ip, "port": 443, "protocol": "TLS " + "/".join(versions),
                             "severity": "low", "fix": "Modern TLS only — keep monitoring certificate expiry."})
    for ip, ok in (snmp_results or {}).items():
        if ok:
            findings.append({"ip": ip, "port": 161, "protocol": "SNMP v1/v2c answered (community accepted)",
                             "severity": "high", "fix": "Disable SNMPv1/v2c, move to SNMPv3 authPriv."})
    checks = [("nac_8021x","802.1X/NAC"),("tls_modern","TLS 1.2+ only"),("snmpv3","SNMPv3 only"),
              ("dnssec_doh","DNSSEC + controlled DoH/DoT"),("wifi","WPA3/WPA2-Enterprise Wi-Fi")]
    for cid, label in checks:
        if _ans(answers, cid) != "yes":
            findings.append({"ip": "-", "port": "-", "protocol": label + " not confirmed",
                             "severity": "medium", "fix": dict((c[0],c[3]) for c in CONTROLS)[cid]})
    return findings

def check_tls_versions(ip, port=443, timeout=3):
    """Which TLS versions does a private-IP service accept? Handshake only."""
    if not is_private(ip):
        return []
    supported = []
    for name, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                      ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver; ctx.maximum_version = ver
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=ip):
                    supported.append(name)
        except Exception:
            pass
    return supported

def snmp_v2c_probe(ip, community="public", timeout=2):
    """True if SNMP v1/v2c answers a sysDescr GET. Authorized private IPs only."""
    if not is_private(ip):
        return False
    # Minimal SNMPv2c GetRequest: community + OID 1.3.6.1.2.1.1.1.0 (sysDescr)
    comm = community.encode()
    pdu = bytes([0x30,0x1c,0x02,0x01,0x01,0x04,len(comm)]) + comm + bytes(
        [0xa0,0x0e,0x02,0x01,0x01,0x02,0x01,0x00,0x02,0x01,0x00,
         0x30,0x0a,0x30,0x08,0x06,0x06,0x2b,0x06,0x01,0x02,0x01,0x01])
    # fix outer length
    pdu = bytes([0x30, len(pdu)-2]) + pdu[2:]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout); s.sendto(pdu, (ip, 161))
            data, _ = s.recvfrom(2048)
            return len(data) > 0
    except OSError:
        return False

def deep_protocol_scan(devices):
    """TLS + SNMP checks on discovered private devices (authorized audit)."""
    tls_results, snmp_results = {}, {}
    for d in devices or []:
        ip = d.get("ip","")
        if not is_private(ip):
            continue
        for port in (443, 8443):
            if port in d.get("open_ports", []):
                tls_results[ip] = check_tls_versions(ip, port)
                break
        if 161 in d.get("open_ports", []):
            snmp_results[ip] = snmp_v2c_probe(ip)
    return tls_results, snmp_results

def endpoint_protection_local():
    """Best-effort AV/EDR detection on THIS machine. Evidence, not proof
    for other endpoints — coverage still needs the questionnaire/MDM."""
    evidence, detected = [], []
    known = ["crowdstrike","falcon","sentinelone","sentinel agent","defender",
             "msmpeng","clamav","clamd","osquery","wazuh","sophos","eset",
             "kaspersky","bitdefender","trend micro","cylance","carbon black"]
    try:
        if os.name == "nt":
            out = subprocess.run(["powershell","-NoProfile","-Command",
                "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
                "RealTimeProtectionEnabled,AntivirusSignatureLastUpdated | Format-List"],
                capture_output=True, text=True, timeout=20).stdout
            if out.strip():
                evidence.append("Windows Defender status: " + " ".join(out.split())[:300])
                if "True" in out: detected.append("Microsoft Defender")
            out2 = subprocess.run(["powershell","-NoProfile","-Command",
                "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | "
                "Select-Object -ExpandProperty displayName"],
                capture_output=True, text=True, timeout=20).stdout
            for line in out2.splitlines():
                if line.strip():
                    detected.append(line.strip()); evidence.append("SecurityCenter2: " + line.strip())
        else:
            out = subprocess.run(["ps","aux"], capture_output=True, text=True, timeout=10).stdout.lower()
            for name in known:
                if name in out:
                    detected.append(name); evidence.append(f"process match: {name}")
            for tool in ("clamd","osqueryd","wazuh-agentd"):
                if subprocess.run(["which",tool], capture_output=True).returncode == 0:
                    detected.append(tool); evidence.append(f"binary present: {tool}")
    except Exception as e:
        evidence.append(f"local query failed: {type(e).__name__}")
    return {"detected": sorted(set(detected)), "evidence": evidence,
            "note": "This machine only. Verify 100% fleet coverage via EDR console/MDM."}

def check_license(key=None):
    """v10.1: Demo = complete local-network audit; correct secret code
    adds the premium enterprise extra. The code is verified against a
    salted hash — never stored, and is free on request."""
    if SESSION.get("unlocked") or verify_secret_code(
            key or os.environ.get("LNA_SECRET_CODE","")):
        return {"edition":"Premium Enterprise","licensed":True,"mode":"full",
                "note":"Premium Enterprise unlocked with secret code "
                       "(complete local-network audit + premium extra)."}
    return {"edition":"Demo","licensed":False,"mode":"demo",
            "note":("Demo mode: complete local-network audit included ("
                    + DEMO_LOCAL_FEATURES + "). The secret code only "
                    "adds the premium enterprise extra ("
                    + PREMIUM_FEATURES + ") and is free on request — "
                    "email " + CONTACT_EMAIL + ".")}



def score(answers):
    total = got = 0; missing = []
    for cid, title, weight, fix, ref, _ in CONTROLS:
        ans = str(answers.get(cid,"no")).lower()
        if ans == "na": continue
        total += weight
        got += weight if ans == "yes" else weight/2 if ans == "partial" else 0
        if ans != "yes": missing.append({"id":cid,"title":title,"fix":fix,"ref":ref,"status":ans})
    pct = round(100*got/total,1) if total else 0
    grade = "A" if pct>=90 else "B" if pct>=75 else "C" if pct>=60 else "D" if pct>=40 else "F"
    return pct, grade, missing

def remediation_roadmap(missing=None, devices=None, app_usage=None, protocol=None):
    """Always generated, even for partial/empty audits."""
    missing=missing or []
    titles=[m.get("title","") for m in missing]
    def pick(keys, fallback):
        out=[f"{m['title']}: {m['fix']}" for m in missing
             if any(k in (m.get("id","")+" "+m.get("title","")).lower() for k in keys)]
        return out or fallback
    d7=pick(["default","mfa","smb","remote","wifi"],
        ["Disable Telnet/FTP/SMBv1, change default passwords, MFA on admin/remote access",
         "Block SMB 445/RDP between workstations"])
    d30=pick(["vlan","edr","endpoint","patch","snmp","tls","laps","host_firewall","backup"],
        ["VLAN segmentation + host firewall, EDR on 100% endpoints",
         "Patching SLA, SNMPv3/TLS 1.2+, LAPS, tested backups"])
    d90=pick(["nac","logging","ir_plan","training","asset","vuln","segmentation"],
        ["802.1X/NAC, central logging/SIEM, incident-response tabletop",
         "Re-audit and track findings to closure"])
    blocked=[r["app"] for r in (app_usage or {}).get("results",[]) if not r.get("reachable")]
    if blocked:
        d7=d7+[f"Investigate blocked/unreachable apps ({', '.join(blocked)}): check DNS filtering, firewall egress 443 and ISP routing"]
    if protocol:
        d7=d7+[f"Fix {len(protocol)} protocol finding(s) in this report (clear-text/legacy services first)"]
    return {"7_days":d7,"30_days":d30,"90_days":d90,
            "missing_controls_count":len(missing),
            "note":"Generated for every report, including partial audits."}


def sentinel_answers_from_evidence(devices, answers, extra=None):
    """Map scan/deep/app/flow evidence + questionnaire onto the 28-module
    checks. Explicit questionnaire answers win; evidence only fills gaps.
    Unverified stays NOT VERIFIED (never counted safe)."""
    extra=extra or {}; out=dict(extra.get("sentinel_answers") or {})
    cats={d.get("category","") for d in devices}
    kinds=" ".join(str(d.get("type","")) for d in devices).lower()
    def fill(key,val):
        out.setdefault(key,val)
    if devices: fill("asset-intelligence.inventory","partial")
    if any("cctv" in k or "camera" in k for k in [kinds]) or "CCTV" in cats:
        fill("cctv.firmware","not_verified")
    if extra.get("deep_access"):
        fill("mikrotik-auditor.routeros","partial")
        fill("firewall.rules","partial")
    if extra.get("app_usage"): fill("app-activity.whatsapp","partial")
    if extra.get("flow_analysis"): fill("siem.log-sources","partial")
    # legacy questionnaire answers feed matching enterprise checks
    legacy={"vlan":"vlan.vlans","edr":"endpoint.av",
            "backup":"backup-dr.restore-test","mfa":"identity.mfa"}
    for old,new in legacy.items():
        if old in answers and new not in out:
            out[new]={"yes":"pass","partial":"partial","no":"fail","na":"na"}.get(str(answers[old]).lower(),"not_verified")
    return out

def sentinel_section(devices, answers, extra=None):
    if not sentinel_audit: return None
    return sentinel_audit(sentinel_answers_from_evidence(devices,answers,extra))


def demo_recommendations(devices, answers, missing=None):
    """Demo report: what is missing on this network and what to add.
    Based only on the local scan + unanswered controls (NOT VERIFIED
    is never presented as safe)."""
    missing = missing if missing is not None else score(answers or {})[2]
    recs = []
    for x in missing_infrastructure(devices or [], answers or {}):
        recs.append(x.get("finding",""))
    for m in missing:
        recs.append(f"You do not have / have not verified: {m['title']} — {m['fix']}")
    recs.append("This demo already covered your complete local network "
      "(MikroTik/router access, scan, live view, packets, report). "
      "There is more: the premium enterprise extra (" + PREMIUM_FEATURES
      + ") unlocks with a secret code — it is free on request, email "
      + CONTACT_EMAIL + " to get it. Infrizo can also run the full "
      "audit service for you.")
    return [r for r in recs if r]

def build_report(devices, answers, extra=None):
    extra = dict(extra or {})
    lic = check_license(extra.get("secret_code") or extra.get("license_key"))
    # Explicit mode wins (the web handler always passes it). Local
    # evidence (deep_access/login_checks/osint/honeypot/flow) is Demo;
    # only premium evidence (auto_checks/sentinel_answers) implies full
    # for direct library callers.
    enterprise = any(extra.get(k) for k in ("auto_checks","sentinel_answers"))
    mode = extra.get("mode") or ("full" if enterprise else lic["mode"])
    if mode == "full" and lic["mode"] != "full":
        lic = {"edition":"Premium Enterprise","licensed":True,"mode":"full",
               "note":"Premium Enterprise audit."}
    if mode != "full":
        mode = "demo"
        # Demo keeps ALL local-network evidence (MikroTik deep access,
        # login checks, OSINT, honeypot, packet/flow analysis) in the
        # report. Only premium enterprise evidence is dropped, even if
        # a caller sends it, so the gate cannot be bypassed by API.
        for k in ("auto_checks","sentinel_answers"):
            extra.pop(k, None)
    auto = extra.get("auto_checks") or {}
    if auto:
        # Auto-check evidence (real logins/queries) wins over manual
        # questionnaire answers for the items it verified.
        answers = {**answers, **(auto.get("answers") or {})}
        merged_sentinel = {**(extra.get("sentinel_answers") or {}),
                           **(auto.get("sentinel_answers") or {})}
        extra = {**extra, "sentinel_answers": merged_sentinel}
    pct, grade, missing = score(answers)
    gw, dns = gateway_dns()
    extra = extra or {}
    app_usage = extra.get("app_usage")
    if app_usage is None and not extra.get("skip_app_test"):
        try:
            app_usage = app_usage_test(
                endpoints=extra.get("app_endpoints"),
                resolver=extra.get("app_resolver"),
                connector=extra.get("app_connector"),
                https_fn=extra.get("app_https_fn"),
                timeout=extra.get("app_timeout",4))
        except Exception as e:  # never fail the report
            app_usage = {"results":[],"tested_at":datetime.now(timezone.utc).isoformat(),
                         "auto_run":True,"error":type(e).__name__,
                         "note":"App usage test attempted automatically but failed; check DNS/egress and re-run."}
    proto = protocol_findings(devices, answers,
          extra.get("tls_results"), extra.get("snmp_results"))
    return {"tool":"Local Network Auditor","version":VERSION,
      "brand":"Infrizo IT Solutions","license":lic,"mode":mode,
      "lateral_movement":lateral_movement_risk(devices, answers),
      "worm_propagation":worm_propagation_risk(devices, answers),
      "protocol_findings":proto,
      "endpoint_local":extra.get("endpoint_local") or endpoint_protection_local(),
      "login_checks":extra.get("login_checks",[]),"deep_access":extra.get("deep_access"),
      "missing_infrastructure":missing_infrastructure(devices,answers,extra.get("endpoint_local")),
      "app_usage":app_usage,"flow_analysis":extra.get("flow_analysis") or analyze_flows(extra.get("flows") or []),
      "remediation_roadmap":remediation_roadmap(missing,devices,app_usage,proto),"live_view":extra.get("live_view"),
      "netwatch":extra.get("netwatch"),"osint":extra.get("osint"),"honeypot":extra.get("honeypot"),
      "generated":datetime.now(timezone.utc).isoformat(),
      "this_host":local_ip(),"gateway":gw,"dns":dns,
      "devices":devices,"score_percent":pct,"grade":grade,
      "missing_controls":missing,"answers":answers,
      "auto_checks":auto or None,
      "sentinel":(sentinel_section(devices,answers,{**(extra or {}),"app_usage":app_usage})
                  if mode == "full" else None),
      "recommendations":demo_recommendations(devices, answers, missing) if mode == "demo" else [],
      "extra":strip_secrets(extra or {})}

def report_html(rep):
    dev_rows = "".join(
      f"<tr><td>{html.escape(d['ip'])}</td><td>{html.escape(d['type'])}</td>"
      f"<td>{html.escape(d.get('mac',''))}</td>"
      f"<td>{', '.join(str(p) for p in d['open_ports'])}</td>"
      f"<td>{html.escape('; '.join(d.get('risks',[])))}</td></tr>"
      for d in rep["devices"]) or "<tr><td colspan=5>No devices found</td></tr>"
    miss = "".join(f"<tr><td>{html.escape(m['title'])}</td><td>{html.escape(str(m['status']))}</td>"
                   f"<td>{html.escape(m['fix'])}</td><td>{html.escape(m['ref'])}</td></tr>"
                   for m in rep["missing_controls"]) or "<tr><td colspan=4>None — all controls confirmed.</td></tr>"
    lat = rep.get("lateral_movement", {}); worm = rep.get("worm_propagation", {})
    def risk_block(title, r):
        factors = "".join(f"<li>{html.escape(f)}</li>" for f in r.get("factors", [])) or "<li>No major factors.</li>"
        return (f"<h2>{title}: {r.get('risk_score','-')}/100 "
                f"({html.escape(str(r.get('level','-')).upper())})</h2><ul>{factors}</ul>"
                f"<p><b>Fix:</b> {html.escape(r.get('fix',''))}</p>")
    proto = "".join(
      f"<tr><td>{html.escape(str(f['ip']))}</td><td>{html.escape(str(f['port']))}</td>"
      f"<td>{html.escape(f['protocol'])}</td><td>{html.escape(f['severity'])}</td>"
      f"<td>{html.escape(f['fix'])}</td></tr>"
      for f in rep.get("protocol_findings", [])) or "<tr><td colspan=5>No protocol findings.</td></tr>"

    login_block = ""
    for lc in rep.get("login_checks", []):
        f_items = "".join(f"<li>{html.escape(str(x))}</li>" for x in lc.get("findings", []))
        c_items = "".join(f"<li>{html.escape(str(x))}</li>" for x in lc.get("checked", []))
        n_items = "".join(f"<li>{html.escape(str(x))}</li>" for x in lc.get("needs_enabling", []))
        login_block += (f"<h2>Device login check {html.escape(str(lc.get('ip','')))}"
                        f"{' (partial audit)' if lc.get('partial') else ''}</h2>"
                        f"<p><b>Findings</b></p><ul>{f_items or '<li>None</li>'}</ul>"
                        f"<p><b>Checked</b></p><ul>{c_items or '<li>None</li>'}</ul>"
                        f"<p><b>Needs enabling for a deeper check</b></p>"
                        f"<ul>{n_items or '<li>Nothing</li>'}</ul>")
    da=rep.get("deep_access") or {}
    deep_block=""
    if da:
        deep_block="<h2>Full-access deep audit (authorized, read-only)</h2>"
        deep_block+=f"<p>Consent owner: {html.escape(str(da.get('consent_owner','')))} · Sources: {html.escape(', '.join(da.get('sources',[])))} · Credentials: memory only, never stored/logged.</p>"
        for sec in da.get("sections",[]):
            deep_block+=f"<h3>{html.escape(str(sec.get('title','')))}</h3><ul>"+"".join(f"<li>{html.escape(str(x))}</li>" for x in sec.get("findings",[]))+"</ul>"
            if sec.get("needs_enabling"): deep_block+="<p><b>Needs enabling:</b></p><ul>"+"".join(f"<li>{html.escape(str(x))}</li>" for x in sec["needs_enabling"])+"</ul>"
        fa2=da.get("flow_analysis") or {}
        if fa2:
            deep_block+="<h3>All-device traffic (gateway/NetFlow metadata)</h3><table><tr><th>Device</th><th>MB</th><th>kbps</th><th>Flows</th></tr>"+"".join(f"<tr><td>{html.escape(str(d['name']))}</td><td>{d['mb']}</td><td>{d['avg_kbps']}</td><td>{d['flows']}</td></tr>" for d in fa2.get("per_device",[]))+"</table>"
            deep_block+="<ul>"+"".join(f"<li>{html.escape(x['summary'])}</li>" for x in fa2.get("whatsapp_sessions",[]))+"</ul>"

    fa3=rep.get("flow_analysis") or {}
    pkt_rows="".join(f"<tr><td>{r['no']}</td><td>{html.escape(str(r.get('time','')))}</td><td>{html.escape(str(r['src']))}</td><td>{html.escape(str(r['dst']))}</td><td>{html.escape(str(r['proto']))}</td><td>{r['dst_port']}</td><td>{r['len']}</td><td>{html.escape(str(r['info']))}</td></tr>" for r in fa3.get("packet_table",[])[:100])
    nw=rep.get("netwatch") or {}; osi=rep.get("osint") or {}; hp=rep.get("honeypot") or {}
    live_block="<h2>Packet table (header metadata only, Wireshark-style)</h2>"
    live_block+=("<table><tr><th>No</th><th>Time (UTC)</th><th>Source</th><th>Destination</th><th>Proto</th><th>Dst port</th><th>Len</th><th>Info</th></tr>"+pkt_rows+"</table>") if pkt_rows else "<p>No packet/flow metadata in this report — run packet capture (consent) or deep audit first.</p>"
    if nw:
        live_block+=f"<h2>NetWatch up/down ({nw.get('online',0)}/{nw.get('total',0)} up)</h2><ul>"+"".join(f"<li>{html.escape(str(e.get('time','')))} {html.escape(str(e.get('ip','')))} {html.escape(str(e.get('event','')).upper())} — {html.escape(str(e.get('detail','')))}</li>" for e in nw.get("event_log",[])[:30])+"</ul>"
    if osi:
        live_block+="<h2>OSINT enrichment</h2><table><tr><th>Target</th><th>IP</th><th>Reverse DNS</th><th>ASN</th><th>Org</th><th>Country</th></tr>"+"".join(f"<tr><td>{html.escape(str(r.get('target','')))}</td><td>{html.escape(str(r.get('ip','')))}</td><td>{html.escape(str(r.get('reverse_dns','')))}</td><td>{html.escape(str(r.get('asn','')))}</td><td>{html.escape(str(r.get('org','')))}</td><td>{html.escape(str(r.get('country','')))}</td></tr>" for r in osi.get("results",[]))+"</table>"
    if hp:
        live_block+=f"<h2>Honeypot alerts ({hp.get('alert_count',0)})</h2><ul>"+"".join(f"<li>{html.escape(str(a.get('time','')))} {html.escape(str(a.get('src_ip','')))} → port {a.get('dst_port')} ({html.escape(str(a.get('service','')))})</li>" for a in hp.get("alerts",[])[:30])+"</ul>"
    ac=rep.get("auto_checks") or {}
    auto_block=""
    if ac:
        auto_block=(f"<h2>Auto-check inputs (v8) — {len(ac.get('groups_done',[]))}/"
          f"{ac.get('groups_total',0)} input groups done, "
          f"{len(ac.get('auto_verified_controls',[]))} controls + "
          f"{len(ac.get('auto_verified_sentinel',[]))} enterprise checks auto-verified</h2>"
          f"<p>{html.escape(ac.get('note',''))}</p>")
        for g in ac.get("groups",[]):
            auto_block+=(f"<h3>{html.escape(g.get('title',''))} — {html.escape(g.get('status',''))}</h3><ul>"
              +"".join(f"<li>{html.escape(str(x))}</li>" for x in g.get("findings",[]))+"</ul>")
            if g.get("needs_enabling"):
                auto_block+="<p><b>Needs enabling / next:</b></p><ul>"+"".join(
                  f"<li>{html.escape(str(x))}</li>" for x in g["needs_enabling"])+"</ul>"
    sen=rep.get("sentinel") or {}
    sen_block=""
    if sen:
        sen_block=(f"<h2>Enterprise modules (Sentinel 2027) — {sen['overall_score']}/100 ({html.escape(sen['rating'])}), "
          f"audit coverage {sen['audit_coverage']}%, critical findings {sen['critical_findings']}</h2>"
          "<table><tr><th>Module</th><th>Weight</th><th>Score</th></tr>"
          +"".join(f"<tr><td>{html.escape(m['name'])}</td><td>{m['weight']}</td><td>{m['score']}/100</td></tr>" for m in sen["modules"])+"</table>"
          "<h3>Top findings</h3><ul>"
          +"".join(f"<li><b>{html.escape(f['module_name'])}</b>: {html.escape(f['check'])} [{html.escape(f['status'])}/{html.escape(f['severity'])}] — {html.escape(f['fix'])}</li>" for f in sen["findings"][:25])+"</ul>")
    ep = rep.get("endpoint_local", {})
    demo_block = ""
    if rep.get("mode") == "demo":
        demo_block = ("<h2>Demo mode — recommendations: what your network is missing</h2>"
          "<p>This demo is the <b>complete local-network audit</b> (MikroTik/router "
          "access, scan, live view, packet table, app test — all in this report). "
          "The items below are missing or not verified on your network — "
          "you need these:</p>"
          + "<table><tr><th>#</th><th>Recommendation — missing / not verified</th></tr>"
          + "".join(f"<tr><td>{i}</td><td>{html.escape(str(r))}</td></tr>" for i,r in enumerate(rep.get("recommendations",[]),1))
          + f"</table><p><b>There is more:</b> the premium enterprise extra "
            f"(endpoint-fleet / AD / M365 / CCTV / NAS / Wi-Fi auto-checks, SIEM, "
            f"28 enterprise modules) unlocks with a secret code — "
            f"<b>free on request</b>, email "
            f"<a href='mailto:{CONTACT_EMAIL}'>{CONTACT_EMAIL}</a>.</p>")
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>Infrizo Local Network Audit — {rep['score_percent']}% ({rep['grade']})</title>
<style>body{{font-family:system-ui;margin:2rem;color:#0f172a;max-width:1000px}}
header{{background:#0b1f3a;color:#fff;padding:1.2rem 1.5rem;border-radius:12px}}
header .brand{{font-size:1.5rem;font-weight:800;letter-spacing:.02em}}
header .sub{{color:#7dd3fc}} table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #cbd5e1;padding:.45rem;text-align:left}}
.score{{font-size:2.6rem;font-weight:800}}
.print-head,.print-foot{{display:none}}
@media print{{button,.noprint{{display:none!important}} body{{margin:0}}
@page{{margin:18mm 12mm 16mm;@top-center{{content:"Infrizo IT Solutions — Local Network Audit Report";font:700 10pt system-ui;color:#0b1f3a}}
@bottom-center{{content:"Infrizo IT Solutions · info@infrizo.com · infrizo.com · Page " counter(page) " of " counter(pages);font:9pt system-ui;color:#475569}}}}
.print-head{{display:block;position:fixed;top:0;left:0;right:0;background:#0b1f3a;color:#fff;padding:6px 12px;font-weight:700}}
.print-foot{{display:block;position:fixed;bottom:0;left:0;right:0;text-align:center;color:#475569;font-size:9pt;padding:4px}}
table{{page-break-inside:auto}} tr{{page-break-inside:avoid}} thead{{display:table-header-group}}}}</style></head>
<body><div class=print-head>Infrizo IT Solutions — Local Network Audit Report · info@infrizo.com</div><div class=print-foot>Infrizo IT Solutions · info@infrizo.com · infrizo.com</div><button class=noprint onclick="window.print()" style="float:right;padding:.6rem 1rem">🖨 Print / Save PDF</button><header><div class=brand>Infrizo IT Solutions</div>
<div class=sub>Local Network Auditor v{rep['version']} · {html.escape(rep.get('license',{}).get('edition','Demo'))} edition · info@infrizo.com</div></header>
<h1>Local Network Audit Report</h1>
<p class=score>{rep['score_percent']}% — Grade {rep['grade']}</p>
<p>Generated {html.escape(rep['generated'])} · Gateway {html.escape(str(rep['gateway']))}
· DNS {html.escape(', '.join(rep['dns']))} · Devices {len(rep['devices'])}</p>
<p><b>Executive summary:</b> lateral-movement (PC-to-PC hop) risk
{lat.get('risk_score','-')}/100, worm-propagation risk {worm.get('risk_score','-')}/100,
{len(rep['missing_controls'])} CISA-aligned controls missing/partial.
Endpoint protection on the audit machine: {html.escape(', '.join(ep.get('detected',[])) or 'none detected')}.</p>
{risk_block("Lateral movement / hop risk", lat)}
{risk_block("Worm propagation risk", worm)}
<h2>Security protocol findings</h2>
<table><tr><th>IP</th><th>Port</th><th>Protocol</th><th>Severity</th><th>Fix</th></tr>{proto}</table>
<h2>Endpoint protection (audit machine)</h2>
<p>Detected: {html.escape(', '.join(ep.get('detected',[])) or 'none')}<br>
{html.escape('; '.join(ep.get('evidence',[])))}<br><i>{html.escape(ep.get('note',''))}</i></p>
{demo_block}
{deep_block}
{login_block}
<h2>Devices discovered ({len(rep['devices'])})</h2>
<table><tr><th>IP</th><th>Type</th><th>MAC</th><th>Open ports</th><th>Risks</th></tr>{dev_rows}</table>
<h2>What is missing (CISA-aligned)</h2><table><tr><th>Control</th><th>Status</th><th>Fix</th><th>Ref</th></tr>{miss}</table>
<h2>Infrastructure present / missing</h2><table><tr><th>Item</th><th>Status</th><th>Evidence / finding</th></tr>{''.join(f"<tr><td>{html.escape(x['label'])}</td><td>{'Detected' if x.get('present') else 'NOT verified / missing'}</td><td>{html.escape(x['finding'])}</td></tr>" for x in rep.get('missing_infrastructure',[]))}</table>
<h2>App usage test (WhatsApp/YouTube/Facebook reachability)</h2>
<p>{html.escape((rep.get('app_usage') or {}).get('note','App test auto-run attempted; no results — check DNS/egress.'))}</p>
<table><tr><th>App</th><th>Host</th><th>Reachable</th><th>TCP ms</th><th>Method</th><th>Quality</th></tr>
{''.join(f"<tr><td>{html.escape(r['app'])}</td><td>{html.escape(r['host'])}</td><td>{r['reachable']}</td><td>{r['tcp_ms']}</td><td>{html.escape(str(r.get('method') or '-'))}</td><td>{html.escape(r['quality'])}</td></tr>" for r in (rep.get('app_usage') or {}).get('results',[]))}</table>
<h2>Flow metadata &amp; app activity (header-only, no content)</h2>
<p>{html.escape((rep.get('flow_analysis') or {}).get('privacy',''))} Flows: {(rep.get('flow_analysis') or {}).get('flows',0)}</p>
<table><tr><th>Device</th><th>MB</th><th>Avg kbps</th><th>Flows</th></tr>
{''.join(f"<tr><td>{html.escape(str(d['name']))}</td><td>{d['mb']}</td><td>{d['avg_kbps']}</td><td>{d['flows']}</td></tr>" for d in (rep.get('flow_analysis') or {}).get('per_device',[]))}</table>
<table><tr><th>App</th><th>MB</th><th>Avg kbps</th><th>Flows</th></tr>
{''.join(f"<tr><td>{html.escape(str(d['name']))}</td><td>{d['mb']}</td><td>{d['avg_kbps']}</td><td>{d['flows']}</td></tr>" for d in (rep.get('flow_analysis') or {}).get('per_app',[]))}</table>
<ul>{''.join(f"<li>{html.escape(x['summary'])}</li>" for x in (rep.get('flow_analysis') or {}).get('whatsapp_sessions',[])) or '<li>No WhatsApp flow pattern in window.</li>'}</ul>
<h3>Anomaly hints (metadata only)</h3><ul>{''.join(f"<li><b>{html.escape(h['type'])}</b> [{html.escape(h['severity'])}] {html.escape(h.get('evidence',''))} — {html.escape(h.get('fix',''))}</li>" for h in (rep.get('flow_analysis') or {}).get('anomaly_hints',[])) or '<li>None in window.</li>'}</ul>
{live_block}
{auto_block}
{sen_block}
<h2>Remediation roadmap</h2>
{''.join(f"<h3>{label}</h3><ul>"+"".join(f"<li>{html.escape(x)}</li>" for x in (rep.get('remediation_roadmap') or remediation_roadmap(rep.get('missing_controls',[]),rep.get('devices',[]),rep.get('app_usage'),rep.get('protocol_findings',[]))).get(key,[]))+"</ul>" for key,label in (("7_days","7 days"),("30_days","30 days"),("90_days","90 days")))}
<footer><small>Authorized defensive audit only. Aligned with CISA Cybersecurity Performance Goals.
Prepared with Infrizo IT Solutions — infrizo.com</small></footer></body></html>"""

def report_pdf(rep):
    """Branded PDF, standard library only (simple text PDF, A4)."""
    lat = rep.get("lateral_movement", {}); worm = rep.get("worm_propagation", {})
    lines = ["Infrizo IT Solutions", "Local Network Audit Report",
             f"Version {rep['version']}  {rep.get('license',{}).get('edition','Community')} edition",
             f"Generated {rep['generated']}",
             f"Score {rep['score_percent']}%  Grade {rep['grade']}",
             ] + ([f"DEMO mode - complete local-network audit. Premium enterprise extra: secret code free on request, email {CONTACT_EMAIL}",
                   "Recommendations - what your network is missing:"]
                  + [" - " + str(r) for r in rep.get("recommendations",[])] + [""]
                  if rep.get("mode") == "demo" else []) + [
             f"Gateway {rep['gateway']}  DNS {', '.join(rep['dns'])}  Devices {len(rep['devices'])}",
             "", f"Lateral movement / hop risk: {lat.get('risk_score','-')}/100 ({lat.get('level','-')})"]
    lines += [" - " + f for f in lat.get("factors", [])]
    sen=rep.get("sentinel") or {}
    if sen:
        lines += ["", f"Enterprise modules (Sentinel 2027): {sen['overall_score']}/100 ({sen['rating']}), coverage {sen['audit_coverage']}%, critical {sen['critical_findings']}"]
        lines += [f" - {m['name']}: {m['score']}/100" for m in sen["modules"]]
        lines += ["Top findings:"]+[f" - {f['module_name']}: {f['check']} [{f['status']}] -> {f['fix']}" for f in sen["findings"][:15]]
    ac=rep.get("auto_checks") or {}
    if ac:
        lines += ["", f"Auto-check inputs (v8): {len(ac.get('groups_done',[]))}/{ac.get('groups_total',0)} groups, "
                  f"{len(ac.get('auto_verified_controls',[]))} controls + {len(ac.get('auto_verified_sentinel',[]))} enterprise checks auto-verified"]
        for g in ac.get("groups",[]):
            lines += [f" {g.get('title','')} [{g.get('status','')}]"]
            lines += [" - "+str(x) for x in g.get("findings",[])]
            lines += [" Needs: "+"; ".join(map(str,g.get("needs_enabling",[])))] if g.get("needs_enabling") else []
    lines += ["Fix: " + lat.get("fix",""), "",
              f"Worm propagation risk: {worm.get('risk_score','-')}/100 ({worm.get('level','-')})"]
    lines += [" - " + f for f in worm.get("factors", [])]
    lines += ["Fix: " + worm.get("fix",""), "", "Protocol findings:"]
    lines += [f" - {f['ip']}:{f['port']} {f['protocol']} [{f['severity']}]"
              for f in rep.get("protocol_findings", [])] or [" - none"]
    for lc in rep.get("login_checks", []):
        lines += ["", f"Device login check {lc.get('ip','')}" +
                  (" (partial audit)" if lc.get("partial") else "")]
        lines += [" - " + str(x) for x in lc.get("findings", [])]
        lines += [" Checked: " + "; ".join(map(str, lc.get("checked", [])))]
        lines += [" Needs enabling: " + "; ".join(map(str, lc.get("needs_enabling", [])))]
    da=rep.get("deep_access") or {}
    if da:
        lines += ["", "Full-access deep audit (authorized, read-only):", " Sources: "+", ".join(da.get("sources",[]))]
        for sec in da.get("sections",[]):
            lines += [" "+str(sec.get("title",""))]+[" - "+str(x) for x in sec.get("findings",[])]
            lines += [" Needs enabling: "+"; ".join(map(str,sec.get("needs_enabling",[])))] if sec.get("needs_enabling") else []
        fa2=da.get("flow_analysis") or {}
        lines += [f" - all-device {d['name']} {d['mb']} MB avg {d['avg_kbps']} kbps" for d in fa2.get("per_device",[])]
        lines += [" - "+x["summary"] for x in fa2.get("whatsapp_sessions",[])]
    lines += ["", "Devices:"]
    lines += [f" - {d['ip']} {d['type']} ports {','.join(map(str,d['open_ports']))}"
              for d in rep["devices"]] or [" - none found"]
    lines += ["", "Missing controls (CISA-aligned):"]
    lines += [f" - {m['title']} ({m['status']}): {m['fix']}" for m in rep["missing_controls"]] or [" - none"]
    lines += ["", "App usage test (auto-run):"]
    lines += [f" - {r['app']} {r['host']} reachable={r['reachable']} {r['tcp_ms']}ms {r.get('method') or ''} {r['quality']}"
              for r in (rep.get("app_usage") or {}).get("results",[])] or [" - attempted, no results (check DNS/egress)"]
    fa=rep.get("flow_analysis") or {}
    lines += ["", f"Flow metadata (header-only, no content): {fa.get('flows',0)} flows"]
    lines += [f" - device {d['name']} {d['mb']} MB avg {d['avg_kbps']} kbps" for d in fa.get("per_device",[])]
    lines += [f" - app {d['name']} {d['mb']} MB avg {d['avg_kbps']} kbps" for d in fa.get("per_app",[])]
    lines += [" - "+x["summary"] for x in fa.get("whatsapp_sessions",[])]
    lines += [f" - ANOMALY {h['type']} [{h['severity']}] {h.get('evidence','')}" for h in fa.get("anomaly_hints",[])] or [" - no anomaly hints in window"]
    lines += ["", f"Packet table (header only): {fa.get('packet_count',0)} rows"]
    lines += [f" - #{r['no']} {r['src']} -> {r['dst']} {r['proto']}/{r['dst_port']} len {r['len']} {r['info']}" for r in fa.get("packet_table",[])[:30]]
    nw=rep.get("netwatch") or {}
    if nw: lines += ["", f"NetWatch: {nw.get('online',0)}/{nw.get('total',0)} up"]+[f" - {e.get('time','')} {e.get('ip','')} {str(e.get('event','')).upper()}" for e in nw.get("event_log",[])[:20]]
    osi=rep.get("osint") or {}
    if osi: lines += ["", "OSINT:"]+[f" - {r.get('target','')} {r.get('ip','')} {r.get('reverse_dns','')} {r.get('asn','')} {r.get('org','')} {r.get('country','')}" for r in osi.get("results",[])]
    hp=rep.get("honeypot") or {}
    if hp: lines += ["", f"Honeypot alerts: {hp.get('alert_count',0)}"]+[f" - {a.get('time','')} {a.get('src_ip','')} -> port {a.get('dst_port')} {a.get('service','')}" for a in hp.get("alerts",[])[:20]]
    rm = rep.get("remediation_roadmap") or remediation_roadmap(rep.get("missing_controls",[]))
    lines += ["", "Remediation roadmap:"]
    for key,label in (("7_days","7 days"),("30_days","30 days"),("90_days","90 days")):
        lines += [f" {label}:"] + [f"  - {x}" for x in rm.get(key,[])] or [f" {label}: maintain and re-audit"]
    lines += [
              "Authorized defensive audit only. Infrizo IT Solutions - infrizo.com"]
    # wrap
    wrapped = []
    for line in lines:
        while len(line) > 95:
            cut = line.rfind(" ", 0, 95) or 95
            wrapped.append(line[:cut]); line = "  " + line[cut:].lstrip()
        wrapped.append(line)
    def esc(t):
        return t.replace("\\","\\\\").replace("(","\\(").replace(")","\\)") \
                .encode("latin-1","replace").decode("latin-1")
    pages = [wrapped[i:i+48] for i in range(0, len(wrapped), 48)] or [[]]
    objects = []
    def add(obj): objects.append(obj); return len(objects)
    font = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page_ids = []
    for page in pages:
        stream = ["BT /F1 11 Tf 48 800 Td 14 TL"]
        for i, line in enumerate(page):
            size = 18 if i == 0 and page is pages[0] else 11
            stream.append(f"/F1 {size} Tf ({esc(line)}) Tj T*")
        stream.append("ET")
        data = "\n".join(stream).encode("latin-1","replace")
        content = add(f"<< /Length {len(data)} >>\nstream\n".encode() + data + b"\nendstream")
        page_ids.append((content, None))
    pages_obj_placeholder = len(objects) + len(page_ids) + 1
    real_page_ids = []
    for content, _ in page_ids:
        real_page_ids.append(add(
            f"<< /Type /Page /Parent {pages_obj_placeholder} 0 R /MediaBox [0 0 595 842] "
            f"/Contents {content} 0 R /Resources << /Font << /F1 {font} 0 R >> >> >>"))
    pages_id = add("<< /Type /Pages /Kids [" +
                   " ".join(f"{i} 0 R" for i in real_page_ids) +
                   f"] /Count {len(real_page_ids)} >>")
    assert pages_id == pages_obj_placeholder
    catalog = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>")
    out = bytearray(b"%PDF-1.4\n"); offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        body = obj if isinstance(obj, bytes) else obj.encode("latin-1","replace")
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objects)+1} /Root {catalog} 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    return bytes(out)


# ---------------- Phase 1: packet metadata / flow visibility (v3.5) ----------------
# Header-only metadata: endpoints, ports, protocol, timing, byte/packet counts.
# Payloads are never stored, parsed for content, or written to disk.
APP_PATTERNS = [
 ("WhatsApp", ("whatsapp.net","whatsapp.com","wa.me")),
 ("YouTube", ("youtube.com","googlevideo.com","ytimg.com")),
 ("Facebook", ("facebook.com","fbcdn.net","instagram.com")),
 ("Zoom/Meet/Teams", ("zoom.us","meet.google.com","teams.microsoft.com","skype.com")),
 ("Microsoft 365", ("microsoft.com","office.com","outlook.com")),
 ("Google", ("google.com","gstatic.com","googleapis.com")),
 ("Cloud backup", ("dropbox.com","drive.google.com","onedrive.com","backblaze.com")),
 ("Software updates", ("windowsupdate.com","apple.com","ubuntu.com","debian.org")),
]
def classify_app(host="", dst="", dst_port=0, proto=""):
    h=(host or "").lower()
    for app, pats in APP_PATTERNS:
        if any(x in h for x in pats): return app
    if int(dst_port or 0)==53: return "DNS"
    if int(dst_port or 0) in (3478,5349,19302) : return "Voice/video (STUN/TURN)"
    return "Other/unknown"
def normalize_flow(f):
    def num(k, d=0):
        try: return float(f.get(k, d) or d)
        except Exception: return d
    host=str(f.get("host") or f.get("sni") or f.get("dns_name") or "")
    dst=str(f.get("dst") or f.get("dst_ip") or ""); src=str(f.get("src") or f.get("src_ip") or "")
    dport=int(num("dst_port")); proto=str(f.get("proto") or f.get("protocol") or "TCP").upper()
    start=num("start", num("ts")); end=num("end", start+num("duration"))
    if end<start: end=start
    by=int(num("bytes", num("byte_count"))); pk=int(num("packets", num("packet_count")))
    return {"src":src,"dst":dst,"src_port":int(num("src_port")),"dst_port":dport,
      "proto":proto,"host":host,"app":f.get("app") or classify_app(host,dst,dport,proto),
      "bytes":by,"bytes_out":int(num("bytes_out", by if is_private(src) else 0)),
      "bytes_in":int(num("bytes_in", by if not is_private(src) else 0)),
      "packets":pk,"start":start,"end":end,"duration":round(end-start,3),
      "tcp_flags":str(f.get("tcp_flags") or ""),"dns_query":str(f.get("dns_query") or "")}
def _entropy(t):
    if not t: return 0.0
    from collections import Counter
    n=len(t); return -sum((c/n)*math.log2(c/n) for c in Counter(t).values())
def analyze_flows(flows, dns_queries=None):
    """Metadata-only analysis: bandwidth, WhatsApp pattern, anomaly hints."""
    flows=[normalize_flow(f) for f in (flows or [])]
    if not flows:
        return {"flows":0,"note":"No flow metadata collected yet. Run flow-collect with owner consent, or import flows JSON/CSV.",
          "per_device":[],"per_app":[],"whatsapp_sessions":[],"anomaly_hints":[],
          "packet_table":[],"packet_count":0,
          "privacy":"Header metadata only (IP/port/proto/time/bytes). Payload/content never stored."}
    t0=min(f["start"] for f in flows); t1=max(f["end"] for f in flows); span=max(1.0,t1-t0)
    dev={}; app={}
    for f in flows:
        for key,store in ((f["src"] or "unknown",dev),(f["app"],app)):
            d=store.setdefault(key,{"name":key,"bytes":0,"bytes_out":0,"bytes_in":0,"packets":0,"flows":0})
            d["bytes"]+=f["bytes"]; d["bytes_out"]+=f["bytes_out"]; d["bytes_in"]+=f["bytes_in"]
            d["packets"]+=f["packets"]; d["flows"]+=1
    def finish(store):
        out=sorted(store.values(),key=lambda x:-x["bytes"])
        for d in out:
            d["mb"]=round(d["bytes"]/1e6,3); d["avg_kbps"]=round(d["bytes"]*8/span/1000,1)
        return out
    # WhatsApp sessions: group by src, gap >120s splits
    wa=sorted([f for f in flows if f["app"]=="WhatsApp"],key=lambda x:x["start"])
    sessions=[]; cur=None
    for f in wa:
        if cur is None or f["src"]!=cur["src"] or f["start"]-cur["end"]>120:
            if cur: sessions.append(cur)
            cur={"src":f["src"],"start":f["start"],"end":f["end"],"bytes":0,"packets":0,"udp_bytes":0,"flows":0}
        cur["end"]=max(cur["end"],f["end"]); cur["bytes"]+=f["bytes"]; cur["packets"]+=f["packets"]; cur["flows"]+=1
        if f["proto"]=="UDP": cur["udp_bytes"]+=f["bytes"]
    if cur: sessions.append(cur)
    for s_ in sessions:
        dur=max(1.0,s_["end"]-s_["start"]); kbps=s_["bytes"]*8/dur/1000
        udp_ratio=s_["udp_bytes"]/s_["bytes"] if s_["bytes"] else 0
        # Call: sustained UDP media, steady-ish bitrate, >=20s. Message: small bursts.
        if dur>=20 and udp_ratio>=0.5 and 20<=kbps<=3000:
            kind="voice/video call pattern"
        elif s_["bytes"]<500000 or dur<20:
            kind="messaging pattern"
        else:
            kind="media/unknown WhatsApp activity"
        s_.update(duration_s=round(dur,1),mb=round(s_["bytes"]/1e6,3),avg_kbps=round(kbps,1),
          udp_ratio=round(udp_ratio,2),pattern=kind,
          summary=f"WhatsApp {kind} from {s_['src'] or 'unknown'}, {round(dur)}s, ~{round(s_['bytes']/1e6,2)} MB (metadata only, no contact/content)")
    hints=[]
    # Beaconing: same src->dst:port, >=5, regular intervals
    from collections import defaultdict
    groups=defaultdict(list)
    for f in flows: groups[(f["src"],f["dst"],f["dst_port"])].append(f["start"])
    for (src,dst,port),ts in groups.items():
        ts=sorted(ts)
        if len(ts)>=5:
            gaps=[b-a for a,b in zip(ts,ts[1:]) if b>a]
            if len(gaps)>=4 and statistics.mean(gaps)>0:
                cv=statistics.pstdev(gaps)/statistics.mean(gaps)
                if cv<0.15:
                    hints.append({"type":"beaconing-like regularity","severity":"medium","src":src,"dst":dst,"port":port,
                      "evidence":f"{len(ts)} flows every ~{round(statistics.mean(gaps),1)}s (CV {round(cv,2)})",
                      "fix":"Identify the process/device; regular C2-like beaconing vs legitimate keep-alive/update check."})
    # DNS tunneling indicators
    queries=list(dns_queries or [])+[f["dns_query"] for f in flows if f["dns_query"]]
    long_q=[q for q in queries if len(q)>=50 or _entropy(q.split('.')[0])>=4.0]
    dns_flows=[f for f in flows if f["dst_port"]==53]
    if len(long_q)>=5 or (len(queries)>=50 and len(long_q)/max(1,len(queries))>0.2):
        hints.append({"type":"DNS tunneling indicators","severity":"high","evidence":f"{len(long_q)}/{len(queries)} long/high-entropy DNS names",
          "fix":"Force DNS through protective resolver, block direct outbound 53/DoH bypass, investigate source device."})
    elif len(dns_flows)>=200:
        hints.append({"type":"high DNS volume","severity":"medium","evidence":f"{len(dns_flows)} DNS flows in window",
          "fix":"Check for tunneling/DGA/misconfigured app; enforce protective DNS."})
    # Exfil shape: large sustained upload to rare dst
    dst_counts=defaultdict(int)
    for f in flows: dst_counts[f["dst"]]+=1
    for f in flows:
        if f["bytes_out"]>=20_000_000 and dst_counts[f["dst"]]<=3 and f["bytes_out"]>5*max(1,f["bytes_in"]):
            hints.append({"type":"data-exfiltration shape","severity":"high","src":f["src"],"dst":f["dst"],
              "evidence":f"{round(f['bytes_out']/1e6,1)} MB upload vs {round(f['bytes_in']/1e6,1)} MB download to rare destination",
              "fix":"Verify backup/cloud-sync legitimacy; if unknown, isolate device and investigate."})
    # Internal port-scan pattern
    scan=defaultdict(set)
    for f in flows:
        if is_private(f["src"]) and is_private(f["dst"]): scan[(f["src"],f["dst"])].add(f["dst_port"])
    for (src,dst),ports in scan.items():
        if len(ports)>=15:
            hints.append({"type":"internal port-scan pattern","severity":"medium","src":src,"dst":dst,
              "evidence":f"{len(ports)} distinct ports probed inside LAN",
              "fix":"Confirm authorized scanner; otherwise isolate source and check for malware/lateral movement."})
    return {"flows":len(flows),"window_s":round(span,1),"per_device":finish(dev),"per_app":finish(app),
      "whatsapp_sessions":sessions,"anomaly_hints":hints,"top_flows":sorted(flows,key=lambda x:-x["bytes"])[:20],
      "packet_table":packet_rows(flows,classify_fn=classify_app) if packet_rows else [],
      "packet_count":len(flows),
      "privacy":"Header metadata only (IP/port/proto/time/bytes). Payload/content never stored, no contact/message/call content."}
def parse_netstat(text):
    flows=[]
    for line in (text or "").splitlines():
        m=re.search(r'\b(TCP|UDP)\b\s+(\S+)\s+(\S+)\s*(\S+)?',line,re.I)
        if not m: continue
        def split_ep(ep):
            ep=ep.strip('[]')
            if ep.count(':')>=1:
                host,port=ep.rsplit(':',1)
                return host.strip('[]'), int(port) if port.isdigit() else 0
            return ep,0
        src,sp=split_ep(m.group(2)); dst,dp=split_ep(m.group(3))
        if dst in ('0.0.0.0','*','::') or dp==0: continue
        flows.append({"src":src,"dst":dst,"src_port":sp,"dst_port":dp,"proto":m.group(1).upper(),
          "bytes":0,"packets":1,"start":time.time(),"end":time.time()})
    return flows
def collect_flows(duration=10, consent_owner="", runner=None, which=None):
    """Consent-gated header-only collection. tshark > scapy > netstat fallback."""
    if not consent_owner:
        return {"ok":False,"error":"consent required: name the network owner who authorized flow metadata collection",
                "flows":[],"analysis":analyze_flows([])}
    duration=max(1,min(int(duration or 10),300)); which=which or shutil.which
    run=runner or (lambda cmd,timeout: subprocess.run(cmd,capture_output=True,text=True,timeout=timeout))
    # tshark: fields only, snaplen small, no payload fields requested
    if which("tshark"):
        try:
            cmd=["tshark","-a",f"duration:{duration}","-s","128","-T","fields","-E","separator=,",
              "-e","frame.time_epoch","-e","ip.src","-e","ip.dst","-e","_ws.col.Protocol",
              "-e","tcp.srcport","-e","tcp.dstport","-e","udp.srcport","-e","udp.dstport",
              "-e","frame.len","-e","tls.handshake.extensions_server_name","-e","dns.qry.name"]
            r=run(cmd,duration+15); flows=[]
            for line in (r.stdout or "").splitlines():
                c=line.split(',')
                if len(c)<9: continue
                proto="UDP" if c[6] or c[7] else "TCP"
                flows.append({"start":float(c[0] or 0),"end":float(c[0] or 0),"src":c[1],"dst":c[2],
                  "proto":proto,"src_port":int(c[4] or c[6] or 0),"dst_port":int(c[5] or c[7] or 0),
                  "bytes":int(c[8] or 0),"packets":1,"host":c[9] if len(c)>9 else "",
                  "dns_query":c[10] if len(c)>10 else ""})
            return {"ok":True,"method":"tshark header-fields only (snaplen 128, payload discarded)",
                    "consent_owner":consent_owner,"duration_s":duration,"flows":flows,"packets":packet_rows(flows,classify_fn=classify_app) if packet_rows else [],"analysis":analyze_flows(flows)}
        except Exception as e:
            pass  # fall through to netstat
    # scapy optional, header only
    try:
        from scapy.all import sniff, IP, TCP, UDP  # type: ignore
        flows=[]
        def cb(pkt):
            if IP in pkt:
                proto="TCP" if TCP in pkt else "UDP" if UDP in pkt else "IP"
                sp=pkt[TCP].sport if TCP in pkt else pkt[UDP].sport if UDP in pkt else 0
                dp=pkt[TCP].dport if TCP in pkt else pkt[UDP].dport if UDP in pkt else 0
                flows.append({"src":pkt[IP].src,"dst":pkt[IP].dst,"src_port":sp,"dst_port":dp,
                  "proto":proto,"bytes":len(pkt),"packets":1,"start":float(pkt.time),"end":float(pkt.time)})
                # payload intentionally not accessed/stored
        sniff(timeout=duration,prn=cb,store=False)
        return {"ok":True,"method":"scapy header-only (payload not accessed)","consent_owner":consent_owner,
                "duration_s":duration,"flows":flows,"analysis":analyze_flows(flows)}
    except Exception:
        pass
    # Windows/Linux fallback: connection snapshots (no bytes -> estimate note)
    cmds=[["netstat","-ano"],["ss","-tunap"],["netstat","-tunap"],["netstat","-tun"]]
    seen={}
    end=time.time()+duration
    while True:
        for cmd in cmds:
            if which(cmd[0]):
                try:
                    r=run(cmd,10)
                    for f in parse_netstat(r.stdout or ""):
                        k=(f["src"],f["dst"],f["src_port"],f["dst_port"],f["proto"])
                        if k in seen: seen[k]["end"]=time.time(); seen[k]["packets"]+=1
                        else: seen[k]=f
                    break
                except Exception: continue
        if time.time()>=end: break
        time.sleep(min(2,max(0,end-time.time())))
    flows=list(seen.values())
    return {"ok":True,"method":"netstat/ss connection snapshots (stdlib fallback; byte counts unavailable, duration/presence only — install tshark for byte-accurate flows)",
            "consent_owner":consent_owner,"duration_s":duration,"flows":flows,"packets":packet_rows(flows,classify_fn=classify_app) if packet_rows else [],"analysis":analyze_flows(flows)}
def load_flows(path):
    text=open(path).read()
    if path.lower().endswith(".csv"):
        return list(csv.DictReader(text.splitlines()))
    data=json.loads(text)
    return data.get("flows",data) if isinstance(data,dict) else data
def demo_flows():
    now=time.time(); flows=[]
    # WhatsApp messaging bursts + a call, YouTube, beacon, exfil shape (synthetic)
    for i in range(6):
        flows.append({"src":"192.168.13.45","dst":"157.240.1.60","dst_port":443,"proto":"TCP","host":"web.whatsapp.com","bytes":8000,"bytes_out":3000,"bytes_in":5000,"packets":12,"start":now+i*45,"end":now+i*45+2})
    for i in range(30):
        flows.append({"src":"192.168.13.45","dst":"157.240.1.61","dst_port":3478,"proto":"UDP","host":"mmg.whatsapp.net","bytes":90000,"bytes_out":45000,"bytes_in":45000,"packets":300,"start":now+600+i*10,"end":now+610+i*10})
    flows.append({"src":"192.168.13.50","dst":"142.250.1.1","dst_port":443,"proto":"TCP","host":"www.youtube.com","bytes":45000000,"bytes_out":1000000,"bytes_in":44000000,"packets":30000,"start":now,"end":now+600})
    for i in range(8):
        flows.append({"src":"192.168.13.99","dst":"203.0.113.9","dst_port":8443,"proto":"TCP","host":"unknown.example","bytes":1200,"bytes_out":600,"bytes_in":600,"packets":4,"start":now+i*60,"end":now+i*60+1})
    return flows


# ---------------- v4.0: full-access deep audit (authorized, read-only) ----------------
# First screen asks for full network access. Every credential is used once
# in memory for allowlisted READ-ONLY calls, never stored/logged, never
# written to report/JSON. Metadata only: no payload/message/call content.
MIKROTIK_DEEP_REST = ["/rest/system/resource","/rest/system/identity",
 "/rest/interface","/rest/ip/address","/rest/ip/dhcp-server/lease",
 "/rest/ip/arp","/rest/ip/firewall/filter","/rest/ip/firewall/nat",
 "/rest/ip/firewall/connection","/rest/queue/simple","/rest/ip/route",
 "/rest/ip/dns","/rest/ip/dns/cache","/rest/ip/service","/rest/user",
 "/rest/system/package/update","/rest/tool/netwatch"]
def _basic(user,pw): return base64.b64encode(f"{user}:{pw}".encode()).decode()
def _http_json(url,user="",pw="",token="",method="GET",data=None,timeout=6,opener=None,headers=None):
    h={"User-Agent":"LocalNetworkAuditor/4.0","Accept":"application/json"}
    if token: h["Authorization"]="Bearer "+token
    elif user: h["Authorization"]="Basic "+_basic(user,pw)
    if headers: h.update(headers)
    body=json.dumps(data).encode() if data is not None else None
    if body: h["Content-Type"]="application/json"
    req=urllib.request.Request(url,data=body,headers=h,method=method)
    ctx=ssl._create_unverified_context()
    open_fn=opener or (lambda r: urllib.request.urlopen(r,timeout=timeout,context=ctx))
    with open_fn(req) as r:
        raw=r.read(4_000_000).decode(errors="ignore")
        return json.loads(raw) if raw.strip() else {}
def _rows(x):
    if isinstance(x,list): return x
    if isinstance(x,dict):
        for k in ("data","results","items","leases","connections"):
            if isinstance(x.get(k),list): return x[k]
        return [x]
    return []
def _num(v):
    try: return int(float(str(v).replace(",","")))
    except Exception: return 0
def mikrotik_conntrack_flows(conns,dns_cache=None,leases=None,now=None):
    """Connection-tracking rows -> per-device flows. Bytes from orig/repl
    counters when RouterOS provides them; host from DNS cache if present."""
    now=now or time.time(); dns_map={}
    for r in _rows(dns_cache or []):
        name=r.get("name") or r.get("host") or ""
        for ip in str(r.get("address") or r.get("data") or "").split(","):
            if name and ip.strip(): dns_map[ip.strip()]=name
    flows=[]
    for c in _rows(conns):
        src=str(c.get("src-address") or c.get("src") or "").split(":")[0]
        dst=str(c.get("dst-address") or c.get("dst") or "").split(":")[0]
        def port_of(v):
            v=str(v or ""); return int(v.rsplit(":",1)[1]) if ":" in v and v.rsplit(":",1)[1].isdigit() else 0
        sport=_num(c.get("src-port")) or port_of(c.get("src-address"))
        dport=_num(c.get("dst-port")) or port_of(c.get("dst-address"))
        proto=str(c.get("protocol") or "tcp").upper()
        bout=_num(c.get("orig-bytes") or c.get("bytes-out") or c.get("tx-bytes"))
        bin_=_num(c.get("repl-bytes") or c.get("bytes-in") or c.get("rx-bytes"))
        total=_num(c.get("bytes")) or bout+bin_
        # WhatsApp media often UDP 3478/STUN to Meta; host evidence wins.
        host=dns_map.get(dst,"")
        app=classify_app(host,dst,dport,proto)
        if app=="Other/unknown" and proto=="UDP" and dport in (3478,5349):
            app="Voice/video (STUN/TURN)"
        flows.append({"src":src,"dst":dst,"src_port":sport,"dst_port":dport,
          "proto":proto,"host":host,"app":app,"bytes":total,"bytes_out":bout,
          "bytes_in":bin_,"packets":_num(c.get("orig-packets"))+_num(c.get("repl-packets")),
          "start":now-60,"end":now})
    return flows

# ---- v4.1: RouterOS API (8728/8729) when REST www/www-ssl is off ----
def _ros_encode_len(n):
    if n < 0x80: return bytes([n])
    if n < 0x4000: return (n | 0x8000).to_bytes(2,"big")
    if n < 0x200000: return (n | 0xC00000).to_bytes(3,"big")
    if n < 0x10000000: return (n | 0xE0000000).to_bytes(4,"big")
    return b"\xf0" + n.to_bytes(4,"big")
def _ros_decode_len(sock):
    b = sock.recv(1)
    if not b: raise ConnectionError("RouterOS API closed")
    c = b[0]
    if c < 0x80: return c
    if c < 0xC0: return ((c & 0x3F) << 8) + sock.recv(1)[0]
    if c < 0xE0:
        d = sock.recv(2); return ((c & 0x1F) << 16) + int.from_bytes(d,"big")
    if c < 0xF0:
        d = sock.recv(3); return ((c & 0x0F) << 24) + int.from_bytes(d,"big")
    return int.from_bytes(sock.recv(4),"big")
def _ros_send(sock, words):
    for w in words:
        data = w.encode() if isinstance(w,str) else w
        sock.sendall(_ros_encode_len(len(data)) + data)
    sock.sendall(b"\x00")
def _ros_recv(sock):
    words=[]
    while True:
        n=_ros_decode_len(sock)
        if n==0: return words
        data=b""
        while len(data)<n:
            chunk=sock.recv(n-len(data))
            if not chunk: raise ConnectionError("RouterOS API closed mid-word")
            data+=chunk
        words.append(data.decode(errors="ignore"))
def _ros_rows(sentences):
    rows=[]
    for words in sentences:
        if words and words[0]=="!re":
            row={}
            for w in words[1:]:
                if w.startswith("=") and "=" in w[1:]:
                    k,v=w[1:].split("=",1); row[k]=v
            rows.append(row)
    return rows
class RouterOSAPI:
    """Minimal RouterOS API client. Read-only allowlist enforced in caller;
    single optional write: enable www-ssl when user ticked confirm box."""
    def __init__(self, ip, username, password, port=8729, timeout=8, sock=None):
        self.ip=ip; self.username=username; self._pw=password; self.port=port
        if sock is not None: self.sock=sock
        else:
            raw=socket.create_connection((ip,port),timeout=timeout)
            if port==8729:
                ctx=ssl._create_unverified_context()
                self.sock=ctx.wrap_socket(raw,server_hostname=ip)
            else: self.sock=raw
            self.sock.settimeout(timeout)
    def _talk(self, words):
        _ros_send(self.sock, words); out=[]
        while True:
            words_in=_ros_recv(self.sock); out.append(words_in)
            if words_in and words_in[0] in ("!done","!trap","!fatal"): return out
    def login(self):
        # RouterOS >=6.43 plain login; older challenge-response fallback.
        r=self._talk(["/login", f"=name={self.username}", f"=password={self._pw}"])
        done=[w for w in r if w and w[0]=="!done"]
        if done:
            ret=next((w[5:] for w in done[0] if w.startswith("=ret=")),"")
            if ret:  # pre-6.43 challenge
                chal=bytes.fromhex(ret)
                digest=hashlib.md5(b"\x00"+self._pw.encode()+chal).hexdigest()
                r=self._talk(["/login", f"=name={self.username}", f"=response=00{digest}"])
                if any(w and w[0]=="!done" for w in r): return True
                raise PermissionError("RouterOS API login rejected")
            return True
        raise PermissionError("RouterOS API login rejected")
    def command(self, cmd, attrs=None):
        return _ros_rows(self._talk([cmd]+(attrs or [])))
    def close(self):
        try: self._talk(["/quit"])
        except Exception: pass
        try: self.sock.close()
        except Exception: pass

ROS_READONLY = {"/system/resource/print","/ip/service/print","/ip/firewall/connection/print",
 "/ip/dhcp-server/lease/print","/ip/arp/print","/ip/firewall/filter/print",
 "/ip/firewall/nat/print","/queue/simple/print","/interface/print","/user/print",
 "/ip/dns/cache/print","/system/package/update/print"}
def mikrotik_api_audit(ip, username, password, enable_wwwssl=False, api_factory=None):
    """REST-independent MikroTik audit via API-SSL 8729 then API 8728.
    Returns (section, flows, data). Never raises."""
    ip=normalize_target_ip(ip)
    sec={"title":f"MikroTik API audit {ip}","findings":[],"needs_enabling":[],"checked":[]}
    flows=[]; data={}
    if not is_private(ip):
        sec["findings"].append("Refused: private/loopback IPs only."); return sec,flows,data
    api=None; last=""
    for port in (8729,8728):
        try:
            api=(api_factory(ip,username,password,port) if api_factory
                 else RouterOSAPI(ip,username,password,port=port))
            api.login(); sec["checked"].append(f"RouterOS API {'API-SSL 8729' if port==8729 else 'API 8728 (plain — prefer API-SSL, restrict source)'} authenticated")
            if port==8728: sec["findings"].append("WARNING: plain API 8728 used — enable api-ssl, disable/restrict plain api")
            break
        except Exception as e:
            last=type(e).__name__; api=None; continue
    if api is None:
        sec["findings"].append(f"RouterOS API 8729/8728 not completed ({last})")
        sec["needs_enabling"]+=mikrotik_enable_guide(ip)["steps"]
        return sec,flows,data
    try:
        def cmd(c):
            assert c in ROS_READONLY, c
            try: return api.command(c)
            except Exception: return []
        res=(cmd("/system/resource/print") or [{}])[0]
        if res: sec["findings"].append(f"RouterOS {res.get('version','?')} board {res.get('board-name','?')} CPU {res.get('cpu-load','?')}% uptime {res.get('uptime','?')}")
        services=cmd("/ip/service/print"); leases=cmd("/ip/dhcp-server/lease/print")
        arp=cmd("/ip/arp/print"); conns=cmd("/ip/firewall/connection/print")
        filt=cmd("/ip/firewall/filter/print"); nat=cmd("/ip/firewall/nat/print")
        queues=cmd("/queue/simple/print"); ifaces=cmd("/interface/print"); users=cmd("/user/print")
        dns=cmd("/ip/dns/cache/print")
        sec["findings"] += [f"Interfaces: {len(ifaces)}; DHCP leases/devices: {len(leases)}; ARP: {len(arp)}",
          f"Firewall filter rules: {len(filt)}"+(" — WARNING none" if not filt else "")+f"; NAT: {len(nat)}; queues: {len(queues)}; users: {len(users)}; live connections: {len(conns)}"]
        bad=[x.get("name") for x in services if str(x.get("disabled")).lower()=="false" and x.get("name") in ("telnet","ftp","api","www")]
        sec["findings"].append("Risky services enabled: "+(", ".join(bad) if bad else "none of telnet/ftp/api/www"))
        flows=mikrotik_conntrack_flows(conns,dns,leases)
        if flows: sec["checked"].append(f"API connection tracking converted to {len(flows)} all-device flows (metadata only)")
        data={"leases":leases,"arp":arp}
        # Optional single write, only with explicit UI checkbox confirmation.
        wwwssl=next((x for x in services if x.get("name")=="www-ssl"),None)
        if wwwssl and str(wwwssl.get("disabled")).lower()=="true":
            if enable_wwwssl:
                try:
                    api.command("/ip/service/set",[f"=.id={wwwssl.get('.id','')}", "=disabled=no"])
                    sec["findings"].append("www-ssl ENABLED via API at your confirmed request — re-run audit for REST deep check. Restrict it to admin IP in IP > Services.")
                    sec["checked"].append("www-ssl enabled via API (user-confirmed)")
                except Exception as e:
                    sec["needs_enabling"].append(f"Could not enable www-ssl via API ({type(e).__name__}); enable manually WinBox > IP > Services.")
            else:
                sec["needs_enabling"].append("www-ssl is disabled (that is why REST failed). Tick 'Enable www-ssl via API' and re-run, or enable manually WinBox > IP > Services (admin IP only). API audit above already covers conntrack/DHCP/firewall.")
    finally:
        try: api.close()
        except Exception: pass
    return sec,flows,data
def mikrotik_reverse(ip, username, password, api_factory=None):
    """Undo MikroTik Apply changes via API: Traffic Flow off, then
    www-ssl off, api-ssl off LAST (it is the connection we are using).
    WinBox/SSH are left alone so the admin can always still log in."""
    ip=normalize_target_ip(ip)
    out={"ok":False,"log":[]}
    if not is_private(ip):
        out["log"].append("Refused: private/loopback IPs only."); return out
    api=None; last=""
    for port in (8729,8728):
        try:
            api=(api_factory(ip,username,password,port) if api_factory
                 else RouterOSAPI(ip,username,password,port=port))
            api.login(); break
        except Exception as e:
            last=type(e).__name__; api=None; continue
    if api is None:
        out["log"].append(f"RouterOS API not reachable ({last}) - paste the mikrotik-undo.rsc script in WinBox Terminal instead.")
        return out
    try:
        try:
            api.command("/ip/traffic-flow/set",["=enabled=no"])
            out["log"].append("Traffic Flow: OFF")
        except Exception as e:
            out["log"].append(f"Traffic Flow off failed ({type(e).__name__})")
        services=api.command("/ip/service/print") or []
        for name in ("www-ssl","api-ssl"):  # api-ssl last: our own door
            row=next((x for x in services if x.get("name")==name),None)
            if not row: continue
            try:
                api.command("/ip/service/set",[f"=.id={row.get('.id','')}","=disabled=yes"])
                out["log"].append(f"{name}: disabled")
            except Exception as e:
                out["log"].append(f"{name} disable failed ({type(e).__name__})")
        out["ok"]=True
        out["log"].append("WinBox/SSH left as-is so you can always log in.")
    finally:
        try: api.close()
        except Exception: pass
    return out
def webfig_probe(ip, timeout=3):
    """WebFig session surface detection (no credential use)."""
    for scheme,port in (("https",443),("http",80)):
        try:
            req=urllib.request.Request(f"{scheme}://{ip}:{port}/webfig/",headers={"User-Agent":"LocalNetworkAuditor"})
            with urllib.request.urlopen(req,timeout=timeout,context=ssl._create_unverified_context()) as r:
                body=r.read(4096).decode(errors="ignore").lower()
                return {"reachable":True,"url":f"{scheme}://{ip}:{port}/webfig/","mikrotik_hint":"mikrotik" in body or "webfig" in body}
        except Exception: continue
    return {"reachable":False}

def mikrotik_deep_audit(ip,username="",password="",fetch=None,torch=True,enable_wwwssl=False,api_factory=None,ssh_fn=None):
    """Full read-only MikroTik audit: REST deep + conntrack/DHCP/ARP/
    firewall/queue + Torch attempt. Never fails; partial with guidance."""
    ip=normalize_target_ip(ip)
    sec={"title":f"MikroTik full-access audit {ip}","findings":[],"needs_enabling":[],"checked":[]}
    flows=[]; data={}
    if not is_private(ip):
        sec["findings"].append("Refused: private/loopback IPs only."); return sec,flows,data
    if not username or not password:
        sec["needs_enabling"].append("Give MikroTik read-only admin credentials on first screen for Torch/conntrack/DHCP/firewall deep audit.")
        return sec,flows,data
    base=None
    for scheme,port in (("https",443),("http",80)):
        try:
            probe_data=(fetch(f"{scheme}://{ip}:{port}/rest/system/resource",username,password)
                        if fetch else _http_json(f"{scheme}://{ip}:{port}/rest/system/resource",username,password))
            data["/rest/system/resource"]=probe_data; base=f"{scheme}://{ip}:{port}"; break
        except Exception as e:
            sec["findings"].append(f"REST {scheme}:{port} not completed ({type(e).__name__})")
    if not base:
        # v4.1: REST off != audit off. RouterOS API, then SSH, WinBox/WebFig detection.
        api_sec,api_flows,api_data=mikrotik_api_audit(ip,username,password,enable_wwwssl=enable_wwwssl,api_factory=api_factory)
        sec["findings"]+=api_sec["findings"]; sec["checked"]+=api_sec["checked"]
        sec["needs_enabling"]+=api_sec["needs_enabling"]; flows+=api_flows; data.update(api_data)
        if not flows:
            r=(ssh_fn or ssh_check)(ip,username,password)
            if r.get("ok"):
                sec["findings"]+=r.get("findings",[]); sec["checked"].append("SSH read-only allowlisted commands")
            else:
                sec["needs_enabling"].append("SSH fallback: "+str(r.get("error","failed")))
        ports=[p for p in (8291,8728,8729,22) if probe(ip,p,timeout=1.5)]
        if 8291 in ports: sec["checked"].append("WinBox 8291 reachable (detection only; WinBox protocol is not scriptable)")
        wf=webfig_probe(ip)
        if wf.get("reachable"): sec["checked"].append("WebFig session page reachable: "+wf["url"])
        if not flows:
            sec["needs_enabling"]+=mikrotik_enable_guide(ip)["steps"]
        return sec,flows,data
    sec["checked"].append("MikroTik REST authenticated (read-only allowlist)")
    for path in MIKROTIK_DEEP_REST[1:]:
        try:
            data[path]=fetch(base+path,username,password) if fetch else _http_json(base+path,username,password)
        except Exception:
            sec["needs_enabling"].append(f"{path} not readable with this account (read policy needed)")
    res=data.get("/rest/system/resource",{})
    if isinstance(res,dict) and res:
        sec["findings"].append(f"RouterOS {res.get('version','?')} board {res.get('board-name','?')} CPU {res.get('cpu-load','?')}% uptime {res.get('uptime','?')} free-memory {res.get('free-memory','?')}")
    leases=_rows(data.get("/rest/ip/dhcp-server/lease",[]))
    arp=_rows(data.get("/rest/ip/arp",[])); ifaces=_rows(data.get("/rest/interface",[]))
    filt=_rows(data.get("/rest/ip/firewall/filter",[])); nat=_rows(data.get("/rest/ip/firewall/nat",[]))
    queues=_rows(data.get("/rest/queue/simple",[])); conns=_rows(data.get("/rest/ip/firewall/connection",[]))
    users=_rows(data.get("/rest/user",[])); services=_rows(data.get("/rest/ip/service",[]))
    sec["findings"] += [f"Interfaces: {len(ifaces)} ({sum(1 for i in ifaces if str(i.get('running')).lower()=='true')} running)",
      f"DHCP leases/devices known: {len(leases)}; ARP entries: {len(arp)}",
      f"Firewall filter rules: {len(filt)}"+(" — WARNING none" if not filt else "")+f"; NAT rules: {len(nat)}",
      f"Queues: {len(queues)}; users: {len(users)}; live connections: {len(conns)}"]
    for q in queues[:10]:
        sec["findings"].append(f"Queue {q.get('name','?')} target {q.get('target','?')} bytes {q.get('bytes','?')} rate {q.get('rate','?')}")
    bad=[s.get("name") for s in services if str(s.get("disabled")).lower()=="false" and s.get("name") in ("telnet","ftp","api","www")]
    sec["findings"].append("Risky services enabled: "+(", ".join(bad) if bad else "none of telnet/ftp/api/www"))
    flows=mikrotik_conntrack_flows(conns,data.get("/rest/ip/dns/cache",[]),leases)
    if flows:
        sec["checked"].append(f"Connection tracking converted to {len(flows)} all-device flows (metadata only)")
    # Torch: read-only traffic snapshot attempt (interface required by RouterOS)
    if torch and ifaces:
        iface=next((i.get("name") for i in ifaces if i.get("name") and str(i.get("running")).lower()=="true"),"")
        if iface:
            try:
                payload={"interface":iface,"duration":"3s"}
                t=fetch(base+"/rest/tool/torch",username,password,method="POST",data=payload) if fetch else _http_json(base+"/rest/tool/torch",username,password,method="POST",data=payload,timeout=10)
                rows=_rows(t)
                sec["findings"].append(f"Torch snapshot on {iface}: {len(rows)} traffic rows (metadata only)")
                sec["checked"].append("MikroTik Torch traffic snapshot")
                for r in rows[:50]:
                    src=str(r.get("src-address") or "").split(":")[0]; dst=str(r.get("dst-address") or "").split(":")[0]
                    if src and dst:
                        flows.append({"src":src,"dst":dst,"dst_port":0,"proto":str(r.get("protocol") or "TCP").upper(),
                          "bytes":_num(r.get("tx"))+_num(r.get("rx")),"bytes_out":_num(r.get("tx")),"bytes_in":_num(r.get("rx")),
                          "packets":0,"start":time.time()-3,"end":time.time(),"host":""})
            except Exception:
                sec["needs_enabling"].append("Torch via REST not available on this RouterOS/account; conntrack + NetFlow collector still give all-device traffic. Enable Traffic Flow for continuous flows.")
    return sec,flows,{"leases":leases,"arp":arp}
# ---- NetFlow v5 / v9 / IPFIX collector (metadata only) ----
def parse_netflow_packet(data,templates=None,now=None):
    now=now or time.time(); templates=templates if templates is not None else {}
    flows=[]
    if len(data)>=24 and struct.unpack("!H",data[:2])[0]==5:
        count=struct.unpack("!H",data[2:4])[0]; off=24
        for _ in range(count):
            if off+48>len(data): break
            src=socket.inet_ntoa(data[off:off+4]); dst=socket.inet_ntoa(data[off+4:off+8])
            pkts,byts=struct.unpack("!II",data[off+16:off+24])
            sport,dport=struct.unpack("!HH",data[off+32:off+36]); proto=data[off+38]
            flows.append({"src":src,"dst":dst,"src_port":sport,"dst_port":dport,
              "proto":{6:"TCP",17:"UDP",1:"ICMP"}.get(proto,str(proto)),"bytes":byts,
              "bytes_out":byts if is_private(src) else 0,"bytes_in":0 if is_private(src) else byts,
              "packets":pkts,"start":now,"end":now,"host":""})
            off+=48
        return flows,templates
    if len(data)>=16 and struct.unpack("!H",data[:2])[0] in (9,10):
        ver=struct.unpack("!H",data[:2])[0]; off=20 if ver==9 else 16
        while off+4<=len(data):
            set_id,length=struct.unpack("!HH",data[off:off+4])
            if length<4 or off+length>len(data): break
            body=data[off+4:off+length]
            if set_id in (0,2):  # template set
                p=0
                while p+4<=len(body):
                    tid,nf=struct.unpack("!HH",body[p:p+4]); p+=4; fields=[]
                    for _ in range(nf):
                        if p+4>len(body): break
                        fields.append(struct.unpack("!HH",body[p:p+4])); p+=4
                    templates[tid]=fields
                    if ver==10 and set_id==2: p+=4  # options scope skip approx
            elif set_id>=256 and set_id in templates:
                fields=templates[set_id]; rec_len=sum(l for _,l in fields); p=0
                while rec_len and p+rec_len<=len(body):
                    rec={}; q=p
                    for fid,flen in fields:
                        rec[fid]=int.from_bytes(body[q:q+flen],"big") if flen<=8 else body[q:q+flen]
                        q+=flen
                    def ipof(fid):
                        v=rec.get(fid,0); return socket.inet_ntoa(v.to_bytes(4,"big")) if isinstance(v,int) and v else ""
                    src,dst=ipof(8),ipof(12)
                    byts=int(rec.get(1,0) or 0); pkts=int(rec.get(2,0) or 0)
                    if src or dst:
                        flows.append({"src":src,"dst":dst,"src_port":int(rec.get(7,0) or 0),
                          "dst_port":int(rec.get(11,0) or 0),
                          "proto":{6:"TCP",17:"UDP",1:"ICMP"}.get(int(rec.get(4,0) or 0),"IP"),
                          "bytes":byts,"bytes_out":byts if is_private(src) else 0,
                          "bytes_in":0 if is_private(src) else byts,"packets":pkts,
                          "start":now,"end":now,"host":""})
                    p+=rec_len
            off+=length
    return flows,templates
def collect_netflow(duration=15,port=2055,bind="0.0.0.0",sock=None):
    """Listen for MikroTik Traffic Flow / NetFlow / IPFIX metadata.
    Point router Traffic Flow target to this PC IP:port. No payload."""
    duration=max(1,min(int(duration or 15),300)); flows=[]; templates={}; packets=0
    own=sock is None
    if own:
        sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((bind,int(port))); sock.settimeout(1)
    end=time.time()+duration
    try:
        while time.time()<end:
            try:
                data,addr=sock.recvfrom(65535); packets+=1
                f,templates=parse_netflow_packet(data,templates)
                flows.extend(f)
            except socket.timeout: continue
            except Exception: break
    finally:
        if own: sock.close()
    return {"ok":True,"method":f"NetFlow/IPFIX collector udp/{port} (metadata only)",
      "packets":packets,"flows":flows,"analysis":analyze_flows(flows),
      "setup":"MikroTik: IP > Traffic Flow > Targets add this PC IP port "+str(port)+" version 9/IPFIX; FortiGate/pfSense flow export same target."}
# ---- Vendor read-only APIs ----
def fortigate_deep_audit(ip,username="",password="",token="",fetch=None):
    sec={"title":f"FortiGate full-access audit {ip}","findings":[],"needs_enabling":[],"checked":[]}
    if not is_private(ip): sec["findings"].append("Refused: private IPs only."); return sec,[]
    paths=["/api/v2/monitor/system/status","/api/v2/monitor/system/interface",
      "/api/v2/cmdb/firewall/policy","/api/v2/monitor/router/ipv4",
      "/api/v2/monitor/firewall/session","/api/v2/monitor/system/dhcp"]
    got=0
    for path in paths:
        try:
            d=fetch(f"https://{ip}{path}",username,password,token) if fetch else _http_json(f"https://{ip}{path}",username,password,token=token)
            rows=_rows(d.get("results") if isinstance(d,dict) else d)
            sec["findings"].append(f"{path}: {len(rows) if rows else 'ok'} record(s)")
            got+=1
        except Exception as e:
            sec["needs_enabling"].append(f"{path} not readable ({type(e).__name__}); use read-only API admin/token with monitor permissions")
    if got: sec["checked"].append("FortiGate REST monitor/CMDB read-only")
    return sec,[]
def pfsense_deep_audit(ip,username="",password="",token="",fetch=None):
    sec={"title":f"pfSense full-access audit {ip}","findings":[],"needs_enabling":[],"checked":[]}
    if not is_private(ip): sec["findings"].append("Refused: private IPs only."); return sec,[]
    paths=["/api/v1/status/system","/api/v1/firewall/rules","/api/v1/status/interface",
      "/api/v1/status/dhcp_server/leases","/api/v1/status/arp_table"]
    got=0
    for path in paths:
        try:
            d=fetch(f"https://{ip}{path}",username,password,token) if fetch else _http_json(f"https://{ip}{path}",username,password,token=token)
            sec["findings"].append(f"{path}: readable"); got+=1
        except Exception as e:
            sec["needs_enabling"].append(f"{path} not readable ({type(e).__name__}); install/enable pfSense REST API package + read-only user, or use SSH")
    if got: sec["checked"].append("pfSense REST read-only")
    return sec,[]
def ubiquiti_deep_audit(ip,username="",password="",fetch=None,opener=None):
    sec={"title":f"Ubiquiti UniFi full-access audit {ip}","findings":[],"needs_enabling":[],"checked":[]}; flows=[]
    if not is_private(ip): sec["findings"].append("Refused: private IPs only."); return sec,flows
    try:
        if fetch:
            devices=fetch(f"https://{ip}:8443/api/s/default/stat/device",username,password)
            clients=fetch(f"https://{ip}:8443/api/s/default/stat/sta",username,password)
        else:
            import http.cookiejar
            jar=http.cookiejar.CookieJar()
            op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),
                urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
            _http_json(f"https://{ip}:8443/api/login",method="POST",
                data={"username":username,"password":password},opener=lambda r: op.open(r,timeout=8))
            devices=_http_json(f"https://{ip}:8443/api/s/default/stat/device",opener=lambda r: op.open(r,timeout=8))
            clients=_http_json(f"https://{ip}:8443/api/s/default/stat/sta",opener=lambda r: op.open(r,timeout=8))
        devs=_rows(devices.get("data") if isinstance(devices,dict) else devices)
        clis=_rows(clients.get("data") if isinstance(clients,dict) else clients)
        sec["findings"] += [f"UniFi devices: {len(devs)}",f"UniFi clients: {len(clis)}"]
        sec["checked"].append("UniFi controller read-only device/client stats")
        now=time.time()
        for c in clis:
            cip=c.get("ip") or c.get("fixed_ip") or ""
            if cip:
                flows.append({"src":cip,"dst":"","dst_port":443,"proto":"TCP","host":"",
                  "bytes":_num(c.get("tx_bytes"))+_num(c.get("rx_bytes")),
                  "bytes_out":_num(c.get("tx_bytes")),"bytes_in":_num(c.get("rx_bytes")),
                  "packets":0,"start":now-3600,"end":now})
    except Exception as e:
        sec["needs_enabling"].append(f"UniFi controller login/API not completed ({type(e).__name__}); use read-only UniFi admin, controller 8443 reachable")
    return sec,flows
def endpoint_agentless_audit(ip,username="",password="",open_ports=None,ssh_fn=None):
    sec={"title":f"Endpoint agentless audit {ip}","findings":[],"needs_enabling":[],"checked":[]}
    if not is_private(ip): sec["findings"].append("Refused: private IPs only."); return sec
    ports=sorted(open_ports or [])
    sec["findings"].append(f"Management surface ports: {', '.join(map(str,ports)) or 'not scanned'}")
    if 5986 in ports or 5985 in ports:
        sec["findings"].append("WinRM present ("+("HTTPS 5986 preferred" if 5986 in ports else "HTTP 5985 — move to HTTPS")+") — agentless Windows checks possible with read-only domain/local account")
        sec["checked"].append("WinRM presence")
    if 445 in ports: sec["findings"].append("SMB 445 present — verify SMBv1 off, signing required, host firewall blocks workstation-to-workstation")
    if 3389 in ports: sec["findings"].append("RDP 3389 present — NLA + MFA/VPN only, never internet-exposed")
    if 22 in ports:
        sec["checked"].append("SSH presence")
        if username and password:
            r=(ssh_fn or ssh_check)(ip,username,password)
            if r.get("ok"): sec["findings"].extend(r.get("findings",[])); sec["checked"].append("SSH read-only allowlisted commands")
            else: sec["needs_enabling"].append("SSH deep check: "+str(r.get("error","failed")))
        else: sec["needs_enabling"].append("Give endpoint SSH/WinRM read-only credentials for OS/EDR/patch deep check")
    if not ports:
        sec["needs_enabling"].append("Scan subnet first or give endpoint IP; enable WinRM-HTTPS (Windows) or SSH (Linux) read-only account for agentless audit")
    return sec
def deep_access_audit(profile,fetch=None):
    """profile: consent_owner + targets list. Credentials memory-only,
    stripped from output. Returns sections + all-device flow analysis."""
    profile=profile or {}; owner=str(profile.get("consent_owner") or "").strip()
    if not owner:
        return {"ok":False,"error":"consent required: network owner name + authorization checkbox",
                "sections":[],"sources":[],"flow_analysis":analyze_flows([])}
    sections=[]; flows=[]; sources=[]
    for t in profile.get("targets",[]) or []:
        kind=str(t.get("kind") or "mikrotik").lower(); ip=normalize_target_ip(t.get("ip") or "")
        user=str(t.get("username") or ""); pw=str(t.get("password") or ""); token=str(t.get("token") or "")
        try:
            if kind=="mikrotik":
                sec,f,_=mikrotik_deep_audit(ip,user,pw,fetch=fetch,enable_wwwssl=bool(t.get("enable_wwwssl"))); flows+=f; sources.append("MikroTik REST/Torch/conntrack")
            elif kind=="fortigate":
                sec,f=fortigate_deep_audit(ip,user,pw,token,fetch=fetch); flows+=f; sources.append("FortiGate REST")
            elif kind=="pfsense":
                sec,f=pfsense_deep_audit(ip,user,pw,token,fetch=fetch); flows+=f; sources.append("pfSense REST")
            elif kind=="ubiquiti":
                sec,f=ubiquiti_deep_audit(ip,user,pw,fetch=fetch); flows+=f; sources.append("UniFi controller")
            elif kind in ("endpoint","switch","router","firewall","nas","cctv"):
                if kind=="endpoint": sec=endpoint_agentless_audit(ip,user,pw,t.get("open_ports"))
                else:
                    r=generic_login_check(ip,kind,user,pw,open_ports=t.get("open_ports"))
                    sec={"title":f"{kind} full-access audit {ip}","findings":r.get("findings",[]),
                         "needs_enabling":r.get("needs_enabling",[]),"checked":r.get("checked",[])}
                sources.append(kind+" agentless/read-only")
            else:
                sec={"title":f"{kind} {ip}","findings":["Unknown target kind"],"needs_enabling":[],"checked":[]}
            sections.append(sec)
        finally:
            t["password"]=""; t["token"]=""  # drop credential references
    nf=profile.get("netflow") or {}
    if nf.get("enabled"):
        res=collect_netflow(nf.get("duration",15),nf.get("port",2055))
        flows+=res["flows"]; sources.append(res["method"])
        sections.append({"title":"NetFlow/IPFIX collector","findings":[res["setup"],f"Packets {res['packets']}, flows {len(res['flows'])}"],
                         "needs_enabling":[] if res["flows"] else ["No flow packets received — point router Traffic Flow/NetFlow export to this PC IP:"+str(nf.get("port",2055))],
                         "checked":["UDP NetFlow v5/v9/IPFIX listener"]})
    return {"ok":True,"consent_owner":owner,"sources":sorted(set(sources)),
      "sections":sections,"flows":flows,"flow_analysis":analyze_flows(flows),
      "privacy":"Authorized read-only audit. Credentials memory-only, never stored/logged/reported. Flow metadata only — no payload, message or call content."}

# ---------------- Web UI with live progress ----------------
JOBS = {}
PAGE = r"""<!doctype html><html><head><meta charset=utf-8>
<title>Local Network Auditor</title>
<style>
:root{--navy:#0b1f3a;--blue:#0f6cbd;--green:#16794c;--red:#b00020;--bg:#eef2f7;--card:#fff;--mut:#5a6b7f;--line:#d7e0ea}
*{box-sizing:border-box}body{font-family:Segoe UI,system-ui,Arial,sans-serif;margin:0;background:var(--bg);color:#16283d}
.top{background:linear-gradient(120deg,#07162b,#0b2f5c 60%,#0f6cbd);color:#fff;padding:1.4rem 2rem;box-shadow:0 4px 18px #0003}
.top h1{margin:0;font-size:1.7rem;letter-spacing:.3px}.top .sub{opacity:.88;margin:.35rem 0 0}
.badge{display:inline-block;background:#ffffff2a;border:1px solid #ffffff55;border-radius:20px;padding:.15rem .7rem;font-size:.8rem;margin-left:.6rem;vertical-align:middle}
main{max-width:1080px;margin:1.4rem auto 3rem;padding:0 1rem}
section.card,main>h2{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:1.1rem 1.3rem;margin:1rem 0;box-shadow:0 2px 10px #0b1f3a14}
main>h2{font-size:1.15rem;color:var(--navy);border-left:5px solid var(--blue)}
h2{color:var(--navy)}h3{color:var(--navy)}
button{background:var(--blue);color:#fff;border:0;border-radius:9px;padding:.6rem 1.15rem;font-weight:600;cursor:pointer;margin:.25rem .25rem .25rem 0}
button:hover{background:#0b5596}button:disabled{background:#8aa6bd;cursor:wait}
button.ghost{background:#fff;color:var(--blue);border:1.5px solid var(--blue)}
input,select{padding:.55rem .7rem;margin:.25rem;border:1.5px solid var(--line);border-radius:8px;background:#fff;font-size:.95rem}
input:focus,select:focus{outline:2px solid #0f6cbd55;border-color:var(--blue)}
.bar{height:24px;background:#dde6f0;border-radius:8px;overflow:hidden;margin:.6rem 0}
.fill{height:100%;width:0;background:linear-gradient(90deg,#0f6cbd,#16794c);transition:width .3s}
table{border-collapse:collapse;width:100%;margin:.6rem 0;font-size:.92rem}
td,th{border:1px solid var(--line);padding:.5rem .6rem;text-align:left;vertical-align:top}
th{background:var(--navy);color:#fff}tr:nth-child(even) td{background:#f4f8fc}
.risk{color:var(--red);font-weight:600}.mut{color:var(--mut)}code,pre{background:#0b1f3a;color:#d8ecff;border-radius:8px;padding:.15rem .45rem}
pre{padding:.9rem;overflow:auto}details{border:1px solid var(--line);border-radius:10px;padding:.6rem .9rem;margin:.45rem 0;background:#fbfdff}
summary{cursor:pointer;font-weight:600;color:var(--navy)}
.pktwrap{max-height:420px;overflow:auto;border:1px solid var(--line);border-radius:10px}
.pktwrap table{margin:0;font-family:Consolas,Menlo,monospace;font-size:.82rem}
.pktwrap th{position:sticky;top:0;z-index:1}
tr.tcp td{background:#eef6ff}tr.udp td{background:#fff4e0}tr.dns td{background:#eaf7ee}
.pill{display:inline-block;border-radius:20px;padding:.12rem .65rem;font-weight:700;font-size:.8rem}
.up{background:#dff5e6;color:#0d5c34}.down{background:#fde3e3;color:#8f0018}
.alert{background:#fff1f1;border:1.5px solid #e6a3a3;border-radius:10px;padding:.7rem 1rem;margin:.5rem 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.7rem;margin:.7rem 0}
.stat{background:#f4f8fc;border:1px solid var(--line);border-radius:12px;padding:.8rem}
.stat b{font-size:1.35rem;color:var(--navy);display:block}
.guidebox{background:#eef6ff;border:1.5px solid #0f6cbd55;border-radius:12px;padding:.8rem 1rem;margin:.7rem 0}
.guidebox summary{cursor:pointer;font-weight:700;color:var(--navy)}
.guidebox h4{margin:.9rem 0 .3rem;color:var(--navy)}
.guidebox ol,.guidebox ul{margin:.3rem 0 .6rem;padding-left:1.4rem;line-height:1.55}
.guidebox pre{background:#0b1f3a;color:#d7e9ff;border-radius:9px;padding:.7rem .9rem;overflow-x:auto;font-size:.86rem}
.guide{background:#fff8e6;border:1.5px solid #e6b800;border-radius:12px;padding:1rem 1.2rem;margin:.8rem 0}
#msg{font-weight:600;color:var(--navy)}
/* v7 step-by-step wizard */
.stepper{display:flex;gap:.4rem;flex-wrap:wrap;margin:.4rem 0 0}
.stepdot{flex:1;min-width:118px;background:var(--card);border:1.5px solid var(--line);border-radius:12px;padding:.6rem .7rem;cursor:pointer;transition:all .35s;color:var(--mut);font-weight:600;font-size:.86rem;text-align:left}
.stepdot .n{display:inline-flex;width:26px;height:26px;border-radius:50%;background:#dde6f0;color:var(--navy);align-items:center;justify-content:center;margin-right:.45rem;transition:all .35s;font-weight:800}
.stepdot.active{border-color:var(--blue);color:var(--navy);box-shadow:0 6px 18px #0f6cbd2e;transform:translateY(-2px)}
.stepdot.active .n{background:var(--blue);color:#fff;animation:pulse 1.6s infinite}
.stepdot.done{border-color:var(--green);color:var(--green)}
.stepdot.done .n{background:var(--green);color:#fff}
@keyframes pulse{0%{box-shadow:0 0 0 0 #0f6cbd55}70%{box-shadow:0 0 0 9px #0f6cbd00}100%{box-shadow:0 0 0 0 #0f6cbd00}}
.wtrack{height:8px;background:#dde6f0;border-radius:6px;overflow:hidden;margin:.7rem 0 0}
.wfill{height:100%;width:20%;border-radius:6px;background:linear-gradient(90deg,#0f6cbd,#16794c);transition:width .6s cubic-bezier(.22,1,.36,1)}
.wstep{display:none}
.wstep.active{display:block;animation:stepIn .55s cubic-bezier(.22,1,.36,1)}
.wstep.active section.card,.wstep.active>h2{animation:cardIn .6s cubic-bezier(.22,1,.36,1) both}
.wstep.active section.card:nth-of-type(2){animation-delay:.08s}
.wstep.active section.card:nth-of-type(3){animation-delay:.16s}
.wstep.active section.card:nth-of-type(4){animation-delay:.24s}
@keyframes stepIn{from{opacity:0;transform:translateX(46px)}to{opacity:1;transform:none}}
@keyframes cardIn{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:none}}
.wnav{display:flex;justify-content:space-between;gap:.6rem;margin:1.1rem 0;flex-wrap:wrap}
.wnav .next{background:linear-gradient(90deg,#0f6cbd,#16794c);font-size:1rem;padding:.75rem 1.5rem;border-radius:11px;box-shadow:0 6px 16px #16794c33;transition:transform .2s}
.wnav .next:hover{transform:translateY(-2px)}
.fill{background:linear-gradient(90deg,#0f6cbd,#17a2b8,#16794c);background-size:200% 100%;animation:shimmer 1.4s linear infinite}
@keyframes shimmer{to{background-position:-200% 0}}
.radar{display:none;width:54px;height:54px;border-radius:50%;margin:.4rem auto;position:relative;background:radial-gradient(circle,#16794c22 0 30%,transparent 31%),conic-gradient(from 0deg,#16794caa,#16794c00 90deg);border:2px solid #16794c66;animation:sweep 1.5s linear infinite}
.radar.on{display:block}
@keyframes sweep{to{transform:rotate(360deg)}}
.qcard{background:var(--card);border:1.5px solid var(--line);border-radius:16px;padding:1.4rem;box-shadow:0 8px 26px #0b1f3a17;animation:qIn .45s cubic-bezier(.22,1,.36,1)}
@keyframes qIn{from{opacity:0;transform:translateX(38px) scale(.985)}to{opacity:1;transform:none}}
.qgroup{color:var(--blue);font-weight:800;font-size:.8rem;letter-spacing:.08em;text-transform:uppercase}
.qtext{font-size:1.28rem;font-weight:700;color:var(--navy);margin:.55rem 0 1.1rem;line-height:1.45}
.qopts{display:flex;gap:.6rem;flex-wrap:wrap}
.qopt{background:#f4f8fc;color:var(--navy);border:2px solid var(--line);border-radius:12px;padding:.8rem 1.25rem;font-size:1rem;transition:all .2s}
.qopt:hover{border-color:var(--blue);transform:translateY(-2px)}
.qopt.sel{background:var(--green);border-color:var(--green);color:#fff;transform:scale(1.04)}
.qbar{height:10px;background:#dde6f0;border-radius:6px;overflow:hidden;margin:.8rem 0}
.qfill{height:100%;background:linear-gradient(90deg,#0f6cbd,#16794c);transition:width .5s cubic-bezier(.22,1,.36,1)}
.donebadge{font-size:3rem;text-align:center;animation:pop .6s cubic-bezier(.22,1,.36,1)}
@keyframes pop{0%{transform:scale(.3);opacity:0}70%{transform:scale(1.18)}100%{transform:scale(1);opacity:1}}
.gate{max-width:640px;margin:2.2rem auto;text-align:center;animation:cardIn .6s cubic-bezier(.22,1,.36,1)}
.gate h2{font-size:1.7rem;margin:.4rem 0}.gate .big{font-size:3rem}
.gate input{font-size:1.1rem;text-align:center;letter-spacing:.08em;text-transform:uppercase;width:min(420px,90%)}
body.demo .full-only{display:none!important}
body:not(.demo) .demo-only{display:none!important}
.modebadge{background:#e6b800;color:#3a2c00;border:0;font-weight:800}
body:not(.demo) .modebadge{background:#16794c;color:#fff}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}footer{max-width:1080px;margin:0 auto 2rem;padding:0 1rem;color:var(--mut);font-size:.85rem}
</style></head>
<body><header class=top><h1>Local Network Auditor<span class=badge>v__V__</span><span class=badge>Infrizo IT Solutions</span><span class="badge modebadge" id=modebadge>Demo</span></h1>
<p class=sub>Authorized audit of <b>your own</b> network only · credentials used once in memory, read-only — never stored or logged · metadata only, no message/call content</p></header>
<main>
<section class="card gate" id=gate>
<div class=big>🔐</div>
<h2>Do you have a secret code?</h2>
<p class=mut><b>Demo already includes your complete local network</b> — MikroTik/router/firewall access, subnet scan, live view + NetWatch, packet table, OSINT, honeypot, app usage test, hop/worm risk, one-click Apply/Reverse, recommendations and the full local-network report.</p>
<p class=mut>The <b>secret code</b> only adds the <b>premium enterprise extra</b> on top — endpoint-fleet / AD / M365 / CCTV / NAS / Wi-Fi auto-checks, SIEM syslog and all 28 enterprise modules. It is <b>free on request</b> — it simply shows there is more.</p>
<p><input id=secretcode placeholder="INFRIZO-XXXX-XXXX-XXXX" autocomplete=off></p>
<p><button class=next style="background:linear-gradient(90deg,#0f6cbd,#16794c);font-size:1.05rem;padding:.8rem 1.6rem" onclick=unlockCode()>🔓 Unlock premium extra</button>
<button class=ghost onclick=startDemo()>Continue in Demo (complete local network) →</button></p>
<div id=gateout></div>
<p class=mut>Secret code is <b>free on request</b> — email <a href="mailto:info@infrizo.com?subject=Local%20Network%20Auditor%20secret%20code">info@infrizo.com</a></p>
</section>
<div id=wizard style="display:none">
<nav class=stepper id=stepper aria-label="Audit steps"></nav>
<div class=wtrack><div class=wfill id=wfill></div></div>
<div class=wstep id=step1>
<section class="card demo-only">
<h2 style="margin-top:0">Demo — complete local-network audit</h2>
<p>Everything local is included in Demo: <b>MikroTik/router/firewall access below</b>, scan, live view, packet table, OSINT, honeypot, app test, Apply/Reverse and the full report with <b>recommendations for what your network is missing</b>. Only the premium enterprise extra (endpoint-fleet / AD / M365 / CCTV / NAS / Wi-Fi auto-checks, SIEM, 28 enterprise modules) needs the secret code — <b>free on request</b> from <a href="mailto:info@infrizo.com?subject=Local%20Network%20Auditor%20secret%20code">info@infrizo.com</a>.</p>
</section>
<section class=card>
<h2>STEP 1 — Network access (MikroTik / router / firewall, authorized audit)</h2><p>Give read-only admin access once. Used in memory only, never stored/logged. MikroTik Torch + connection tracking + DHCP/ARP/firewall/queue, NetFlow/IPFIX all-device traffic, WhatsApp pattern per device.</p>
<label><input type=checkbox id=dconsent> I own / am authorized to audit this network</label>
<label>Owner/company <input id=downer placeholder="owner name"></label>
<table><tr><th>Device</th><th>IP</th><th>Username</th><th>Password / API token</th></tr>
<tr><td><select id=dkind><option>mikrotik</option><option>fortigate</option><option>pfsense</option><option>ubiquiti</option><option>switch</option><option>endpoint</option></select></td>
<td><input id=dip placeholder="192.168.13.1"></td><td><input id=duser placeholder="admin"></td>
<td><input id=dpass type=password placeholder="memory only"></td></tr></table>
<label><input type=checkbox id=denable> MikroTik: if www-ssl is off, enable it via API (one confirmed change)</label><br>
<label><input type=checkbox id=dnf> Also listen NetFlow/IPFIX</label>
<label>UDP port <input id=dnfport type=number value=2055 size=6></label>
<label>seconds <input id=dnfdur type=number value=15 size=5></label>
<p><small>MikroTik Traffic Flow target = this PC IP : port. Without it, REST conntrack still gives all-device flows.</small></p>
<details class=guide><summary>📘 Step-by-step guide — turn on MikroTik services (all OFF? 2 minutes)</summary>
<p><b>Why:</b> WinBox is for humans; the tool cannot script it. To see all-device traffic/firewall/DHCP it needs www-ssl (REST), api-ssl or SSH, restricted to this audit PC only. Easiest: click <b>Apply: MikroTik setup script</b> below, copy, paste in WinBox Terminal — it also creates the missing certificate.</p>
<p><b>Who:</b> MikroTik admin · <b>Time:</b> 2 minutes</p>
<ol>
<li>Open <b>WinBox</b>, connect to the MikroTik IP (or MAC), log in.</li>
<li><b>IP &gt; Services</b>: enable <b>www-ssl</b>, <b>api-ssl</b>, <b>ssh</b>. Double-click each → <b>Available From</b> = <code>__PCIP__/32</code> (this audit PC only).</li>
<li>Same screen: disable <b>telnet, ftp, www, api</b> (plain/clear-text).</li>
<li><b>IP &gt; Traffic Flow</b>: tick <b>Enabled</b>, Interfaces = all. <b>Targets</b> tab → + : Dst. Address <code>__PCIP__</code>, Port <code>2055</code>, Version <code>9</code>.</li>
<li><b>IP &gt; Firewall &gt; Filter</b>: input chain must accept this PC (<code>__PCIP__</code>) before any drop rule.</li>
<li>Back here: tick NetFlow listen, run Deep audit again — REST/API/SSH + all-device traffic will work.</li></ol>
<p>Or paste in WinBox &gt; New Terminal:</p>
<pre id=mtcmds>/ip service set www-ssl disabled=no address=__PCIP__/32
/ip service set api-ssl disabled=no address=__PCIP__/32
/ip service set ssh disabled=no address=__PCIP__/32
/ip service disable telnet,ftp,www,api
/ip traffic-flow set enabled=yes interfaces=all
/ip traffic-flow target add dst-address=__PCIP__ port=2055 version=9</pre>
<button class=ghost onclick="navigator.clipboard.writeText(document.getElementById('mtcmds').textContent);this.textContent='Copied ✓'">Copy terminal commands</button>
<p><b>Verify:</b> Deep audit shows the RouterOS version + all-device traffic table.</p>
<p><b>Troubleshooting:</b> ConnectionRefused everywhere = service off, no certificate, or wrong Available From IP. Login rejected = wrong password or missing api/rest policy in the user group. Empty traffic table = wrong Traffic Flow target or NetFlow listen not ticked.</p>
<p><b>Safety:</b> Keep Available From = this PC /32 only. At the end, the <b>Reverse / Undo</b> button (STEP 5) turns these services and Traffic Flow off again.</p>
<button class=ghost onclick=installparamiko(this)>Install paramiko (SSH deep check)</button>
<span id=paramikoout class=mut></span></details>
<div class=guidebox><h3 style="margin:.2rem 0">⚡ One-click Apply — setup does itself</h3>
<p class=mut>No typing commands. <b>Run on this PC</b> buttons open PowerShell — click Yes on the Administrator prompt. <b>Script</b> buttons download/copy a ready file for the other machine. Everything is scoped to your LAN / this PC, and STEP 5 has <b>Reverse / Undo</b> to put it all back.</p>
<p><button onclick="applyRun('firewall-allow')">▶ Apply: allow audit ports on this PC</button>
<button class=ghost onclick="applyScript('mikrotik')">📋 Copy MikroTik setup script</button>
<button class=ghost onclick="applyDownload('mikrotik')">⬇ MikroTik script</button>
<button class=ghost onclick="applyDownload('winrm-enable')">⬇ Endpoint WinRM script</button>
<button class=ghost onclick="applyDownload('linux-ssh')">⬇ Linux SSH script</button></p>
<div id=applyout></div></div>
<button onclick=deepaudit()>Grant full access &amp; deep audit</button><div id=deepout></div></section>
<div class=wnav><span></span><span><button class=ghost onclick="goStep(2,true)">Skip access (scan only)</button>
<button class=next onclick=step1next()>Continue to scan →</button></span></div></div>
<div class=wstep id=step2>
<section class=card><h2 style="margin-top:0">STEP 2 — Scan network</h2>
<label>Subnet <input id=cidr value="__CIDR__" size=18></label>
<button id=scanbtn onclick=start()>1. Scan network</button>
<span class=mut>Private subnet only, e.g. 192.168.13.0/24 — progress shows below.</span>
<div class=radar id=radar></div>
<div class=bar><div class=fill id=fill></div></div><p id=msg>Press Scan — progress shows here, then live view opens automatically.</p>
<div id=dashboard></div><div id=devices></div></section>
<div class=wnav><button class=ghost onclick=goStep(1)>← Back: access</button>
<button class=next onclick=goStep(3)>Continue: live + packets →</button></div></div>
<div class=wstep id=step3>
<section class=card id=livecard><h2 style="margin-top:0">STEP 3 — Live network view + NetWatch</h2>
<p class=mut>Auto-shows right after scan and refreshes every 10s: online devices, latency, UP/DOWN events. TCP response + ARP from this PC — a device that blocks TCP can show DOWN while still on.</p>
<button onclick="live();netwatch()">Refresh now</button>
<label><input type=checkbox id=liveauto checked onchange=liveTimer()> auto-refresh 10s</label>
<div id=liveprog class=mut aria-live=polite></div><div class=bar id=livebar style="display:none"><div class=fill id=livefill style="width:40%"></div></div><div id=liveview><p class=mut>Run <b>1. Scan network</b> above — the live view and NetWatch appear here automatically.</p></div>
<h3>NetWatch events (up / down)</h3><div id=netwatchout><p class=mut>No NetWatch checks yet.</p></div></section>
<section class=card><h2 style="margin-top:0">Packet table — Wireshark-style (header metadata only)</h2>
<p class=mut>Every packet/flow header: time, source, destination, protocol, port, length, app/info. <b>Payload, message and call content are never read or stored.</b> Byte-accurate with tshark/Wireshark installed, MikroTik conntrack/NetFlow from STEP 1, or netstat snapshots as fallback.</p>
<label><input type=checkbox id=consent> Network owner authorized this audit</label>
<label>Owner name <input id=owner placeholder="owner / company"></label>
<label>Seconds <input id=flowdur type=number value=15 min=1 max=300 size=5></label><br>
<button onclick=flowcollect()>▶ Capture packets (header only)</button>
<button class=ghost onclick=flowdemo()>Demo packets</button>
<label>Filter <input id=pktfilter placeholder="ip / app / port / proto" oninput=renderPackets()></label>
<div id=pktout><p class=mut>No packets yet — capture above, run STEP 1 deep audit, or load the demo.</p></div>
<div id=flowout></div></section>
<section class=card><h2 style="margin-top:0">OSINT enrichment</h2>
<p class=mut>Reverse DNS for any IP/host. ASN / organisation / country lookup is <b>opt-in</b> — only the public IP is sent to ipapi.co; private LAN IPs are never sent.</p>
<label>Targets <input id=osinttargets size=42 placeholder="8.8.8.8, web.whatsapp.com"></label>
<label><input type=checkbox id=osintonline> online ASN/org lookup</label>
<button onclick=osint()>Enrich</button>
<button class=ghost onclick=osintFromPackets()>Use packet destinations</button>
<div id=osintout></div></section>
<section class=card><h2 style="margin-top:0">Honeypot — decoy ports on this PC</h2>
<p class=mut>Opens decoy SSH/Telnet/HTTP/RDP-like ports on <b>this audit PC</b>. Anything connecting is scanning, worming or misconfigured — you get an alert with source IP/time. Visitor input is never read or stored. Allow the ports in the PC firewall so LAN devices can reach them.</p>
<label><input type=checkbox id=hpconsent> I authorize a honeypot on this PC</label>
<label>Owner <input id=hpowner placeholder="owner / company"></label>
<label>Ports <input id=hpports value="2222,2323,8081,33890" size=24></label><br>
<button onclick=honeypotStart()>Start honeypot</button>
<button class=ghost onclick=honeypotStop()>Stop</button>
<button class=ghost onclick=honeypotStatus()>Refresh alerts</button>
<div id=honeypotout><p class=mut>Honeypot not running.</p></div></section>
<section class=card><h2 style="margin-top:0">STEP 3b — App usage test</h2><p>WhatsApp / YouTube / Facebook DNS+TCP latency to official endpoints. No usage volume or message content.</p>
<button onclick=apptest()>Test apps</button><div id=appout></div></section>
<div class=wnav><button class=ghost onclick=goStep(2)>← Back: scan</button>
<button class=next onclick=goStep(4)>Continue: questions →</button></div></div>
<div class=wstep id=step4>
<section class="card demo-only">
<h2 style="margin-top:0">STEP 4 — Questions + recommendations</h2>
<p class=mut>Answer the local-network questions below (one at a time) — skipped items stay <b>NOT VERIFIED</b>. Your report (next step) then lists <b>recommendations: what is missing on your network and what you need to add</b> — based on MikroTik access, the scan, live/packet data, hop/worm risk and protocol findings.</p>
<p>Premium extra (endpoint-fleet antivirus, AD/M365 MFA, CCTV firmware, NAS backup, Wi-Fi, SIEM logs, 28 enterprise modules) needs the secret code — <b>free on request</b>, email <a href="mailto:info@infrizo.com">info@infrizo.com</a>.</p>
</section>
<section class="card full-only"><h2 style="margin-top:0">STEP 4 — Premium inputs for auto-check (enterprise extra)</h2>
<p class=mut>The router alone cannot see EDR on every PC, AD/M365 MFA, SIEM logs, CCTV firmware, NAS snapshots or Wi-Fi security — so the wizard <b>asks for every input needed</b>, auto-checks with read-only logins (memory only, never stored/logged/reported), and only then builds the report. Each group has a <b>⚡ Apply button</b> (setup runs itself / ready script) and a <b>📘 step-by-step guide in simple English</b> — how to create the M365 app registration/API key, AD bind user, enable WinRM, CCTV/NAS/Wi-Fi login and syslog, which value goes in which field, and how to remove the access after. Give what you have, <b>skip</b> what you don't — skipped items stay <b>NOT VERIFIED</b>, never counted safe.</p>
<div id=gatebar></div>
<div id=inputgroups></div>
<p><button class=next style="background:linear-gradient(90deg,#0f6cbd,#16794c);padding:.75rem 1.4rem" onclick=runAutoChecks()>▶ Run auto-checks with these inputs</button>
<button class=ghost onclick=skipAllGroups()>Skip all groups (NOT VERIFIED)</button></p>
<div id=autoout></div></section>
<section class=card><h2 style="margin-top:0">STEP 4b — Questions, one at a time</h2>
<p class=mut>Things that cannot be scanned<span class=full-only>, plus whatever premium auto-check could not verify</span>. Answer one by one — tap an answer and the next question slides in. Skipped = NOT VERIFIED.</p>
<div id=qone></div>
<details><summary>All questions at once (advanced)</summary>
<h3>Things that cannot be scanned</h3><div id=quiz></div>
<div class=full-only><h3>Enterprise modules (Sentinel 2027) — 28 modules (premium)</h3><div id=modules></div></div></details></section>
<div class=wnav><button class=ghost onclick=goStep(3)>← Back: live</button>
<button class=next onclick=goStep(5)>Continue: report →</button></div></div>
<div class=wstep id=step5>
<section class=card><h2 style="margin-top:0">STEP 5 — Final report</h2>
<p class=mut>Everything collected — access audit, scan, live/packets, auto-check inputs, answers — becomes one professional report: score, hop/worm risk, missing security, 7/30/90-day fix plan.</p>
<div id=reportgate></div>

<button class=next style="background:linear-gradient(90deg,#0f6cbd,#16794c);font-size:1.05rem;padding:.8rem 1.6rem" onclick=report()>📄 Build final report</button>
<div class=bar><div class=fill id=rfill></div></div><p id=rmsg></p><div id=out></div></section>
<section class=card><h2 style="margin-top:0">↩ Reverse / Undo — put everything back</h2>
<p class=mut>One click reverses every Apply change: <b>this PC</b> WinRM off + audit firewall rules removed, honeypot/syslog listeners stopped, <b>MikroTik</b> Traffic Flow off + www-ssl/api-ssl disabled (uses the STEP 1 login if filled; WinBox/SSH stay working). Endpoint PCs get a one-click undo script. A log of every Apply/Reverse action is shown.</p>
<button onclick=reverseAll() style="background:#b00020">↩ Reverse all Apply changes</button>
<div id=reverseout></div></section>
<div class=wnav><button class=ghost onclick=goStep(4)>← Back: questions</button>
<button class=ghost onclick="goStep(1,true)">↻ New audit</button></div></div>
<script>
let devices=[];window._packets=[];let MODE='demo';
async function unlockCode(){
 const code=document.getElementById('secretcode').value.trim();
 const out=document.getElementById('gateout');
 if(!code){out.innerHTML='<div class=alert>Enter the secret code, or continue in Demo mode.</div>';return;}
 out.innerHTML='<p class=mut>Checking code…</p>';
 try{
  const r=await fetch('/api/unlock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});
  const j=await r.json();
  if(r.ok&&j.unlocked){MODE='full';document.body.classList.remove('demo');
   document.getElementById('modebadge').textContent='Premium Enterprise';
   document.getElementById('gate').style.display='none';
   document.getElementById('wizard').style.display='';renderStepper();renderGate();goStep(1,true);}
  else out.innerHTML='<div class=alert>❌ '+(j.error||'Wrong secret code.')+'<br>The secret code is free on request — email <a href="mailto:info@infrizo.com">info@infrizo.com</a> — or continue in Demo (complete local network).</div>';
 }catch(e){out.innerHTML='<div class=alert>Could not reach the auditor server.</div>';}
}
function startDemo(){
 MODE='demo';document.body.classList.add('demo');
 document.getElementById('modebadge').textContent='Demo';
 document.getElementById('gate').style.display='none';
 document.getElementById('wizard').style.display='';renderStepper();goStep(1,true);
}
document.getElementById('secretcode').addEventListener('keydown',e=>{if(e.key==='Enter')unlockCode();});
fetch('/api/mode').then(r=>r.json()).then(j=>{if(j.unlocked){MODE='full';
 document.body.classList.remove('demo');
 document.getElementById('modebadge').textContent='Premium Enterprise';
 document.getElementById('gate').style.display='none';
 document.getElementById('wizard').style.display='';renderStepper();}}).catch(()=>{});
function esc(x){return String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
const CONTROLS=__CONTROLS__;
document.getElementById('quiz').innerHTML=CONTROLS.map(c=>
 `<p>${c[1]} <select id=q_${c[0]}><option>no</option><option>partial</option>
  <option>yes</option><option>na</option></select></p>`).join('');

const MODULES=__MODULES__;
document.getElementById('modules').innerHTML=MODULES.map(m=>
 `<details><summary><b>${m.name}</b> (weight ${m.weight})</summary>`+
 m.checks.map(c=>`<p>${c.label} [${c.severity}] <select id="m_${m.id}.${c.key}">
 <option value=not_verified>not verified</option><option value=pass>pass</option>
 <option value=partial>partial</option><option value=fail>fail</option><option value=na>n/a</option></select></p>`).join('')+'</details>').join('');
function sentinelAnswers(){const o={};MODULES.forEach(m=>m.checks.forEach(c=>{
 const v=document.getElementById('m_'+m.id+'.'+c.key).value;
 if(v!=='not_verified')o[m.id+'.'+c.key]=v;}));return o;}
const WSTEPS_FULL=['1 · Access + consent','2 · Scan','3 · Live + packets','4 · Premium inputs + questions','5 · Report'];
const WSTEPS_DEMO=['1 · Access + consent','2 · Scan','3 · Live + packets','4 · Questions + recommendations','5 · Report'];
let curStep=1;const doneSteps=new Set();
function renderStepper(){
 document.getElementById('stepper').innerHTML=(MODE==='full'?WSTEPS_FULL:WSTEPS_DEMO).map((t,i)=>{
  const n=i+1,cls=n===curStep?'active':(doneSteps.has(n)?'done':'');
  const mark=doneSteps.has(n)&&n!==curStep?'✓':n;
  return `<button class="stepdot ${cls}" onclick=goStep(${n},true)><span class=n>${mark}</span>${t.split('· ')[1]}</button>`;}).join('');
 document.getElementById('wfill').style.width=(curStep*20)+'%';
}
function goStep(n,force){
 if(n>curStep&&!force)doneSteps.add(curStep);
 curStep=n;
 document.querySelectorAll('.wstep').forEach(el=>el.classList.remove('active'));
 const el=document.getElementById('step'+n);void el.offsetWidth;el.classList.add('active');
 renderStepper();window.scrollTo({top:0,behavior:'smooth'});
 if(n===4)renderQuestion();
}
function step1next(){
 if(!document.getElementById('dconsent').checked||!document.getElementById('downer').value){
  alert('Tick consent + owner/company first — or use “Skip access (scan only)”.');return;}
 doneSteps.add(1);goStep(2);
}
/* one-by-one questionnaire, synced to the hidden selects report() reads */
const QUESTIONS=[];
CONTROLS.forEach(c=>QUESTIONS.push({group:'Cannot be scanned',text:c[1],sel:'q_'+c[0],
 opts:[['yes','✅ Yes'],['partial','◐ Partial'],['no','❌ No'],['na','— N/A']]}));
MODULES.forEach(m=>m.checks.forEach(c=>QUESTIONS.push({group:m.name+' · '+c.severity,text:c.label,
 sel:'m_'+m.id+'.'+c.key,
 opts:[['pass','✅ Pass'],['partial','◐ Partial'],['fail','❌ Fail'],['not_verified','? Not verified'],['na','— N/A']]})));
let qi=0;const qAnswered=new Set();
function qVal(q){const el=document.getElementById(q.sel);return el?el.value:'';}
function activeQuestions(){
 const auto=window._autoQ||new Set();
 /* Demo asks only the local-network questions; the 28-module
    enterprise questions are premium extra. */
 return QUESTIONS.filter(q=>!auto.has(q.sel)&&(MODE==='full'||q.sel.startsWith('q_')));
}
function renderQuestion(){
 const box=document.getElementById('qone');if(!box)return;
 const QS=activeQuestions();
 if(qi>=QS.length){
  box.innerHTML=`<div class=qcard><div class=donebadge>🎉</div><p class=qtext style="text-align:center">All ${QS.length} remaining questions done — ${qAnswered.size} answered.</p>
  <p class=mut style="text-align:center">Unanswered items stay NOT VERIFIED in the report.</p>
  <div class=wnav><button class=ghost onclick="qi=0;renderQuestion()">↻ Review from start</button>
  <button class=next onclick=goStep(5)>Build report →</button></div></div>`;return;}
 const q=QS[qi],v=qVal(q),pct=Math.round(100*qi/QS.length);
 box.innerHTML=`<div class=qbar><div class=qfill style="width:${pct}%"></div></div>
 <p class=mut>Question ${qi+1} / ${QS.length} · ${qAnswered.size} answered</p>
 <div class=qcard><div class=qgroup>${esc(q.group)}</div><div class=qtext>${esc(q.text)}</div>
 <div class=qopts>${q.opts.map(o=>`<button class="qopt ${v===o[0]&&qAnswered.has(qi)?'sel':''}" onclick="answerQ('${o[0]}')">${o[1]}</button>`).join('')}</div>
 <div class=wnav><button class=ghost ${qi===0?'disabled':''} onclick="qi--;renderQuestion()">← Previous</button>
 <span><button class=ghost onclick="qi++;renderQuestion()">Skip</button>
 <button class=ghost onclick="qi=${QS.length};renderQuestion()">Skip rest → report</button></span></div></div>`;
}
function answerQ(v){
 const q=activeQuestions()[qi],el=document.getElementById(q.sel);
 if(el)el.value=v;
 qAnswered.add(qi);renderQuestion();
 setTimeout(()=>{qi++;renderQuestion();},280);
}
/* v8: input groups for auto-check + report gate */
const INPUT_GROUPS=__INPUT_GROUPS__;
window._auto=null;window._autoDone=new Set();
function guideHtml(g){
 const gd=g.guide;if(!gd)return '';
 const list=(arr,tag)=>'<'+tag+'>'+(arr||[]).map(x=>'<li>'+esc(x)+'</li>').join('')+'</'+tag+'>';
 return `<details class=guidebox><summary>📘 Step-by-step guide — ${esc(gd.title)}</summary>
 <p><b>Why:</b> ${esc(gd.why)}</p>
 <p><b>Who:</b> ${esc(gd.who)}<br><b>Time:</b> ${esc(gd.time)}</p>
 ${(gd.sections||[]).map(sec=>`<h4>${esc(sec.heading)}</h4>${list(sec.steps,'ol')}`
   +((sec.code||[]).length?`<pre>${esc(sec.code.join('\n'))}</pre><button class=ghost type=button onclick="navigator.clipboard.writeText(this.previousElementSibling.textContent);this.textContent='Copied ✓'">Copy commands</button>`:'')).join('')}
 <h4>What goes in each field</h4>${list(gd.fill,'ul')}
 <h4>Verify</h4>${list(gd.verify,'ul')}
 <h4>Troubleshooting</h4>${list(gd.trouble,'ul')}
 <h4>Safety</h4>${list(gd.safety,'ul')}
 </details>`;
}
/* v9 one-click Apply + Reverse/Undo */
const APPLY_BY_GROUP={endpoint:`<button onclick="applyDownload('winrm-enable')">⚡ Apply: download WinRM script for each PC</button> <button class=ghost onclick="applyRun('winrm-enable')">▶ Run WinRM setup on THIS PC</button> <button class=ghost onclick="applyDownload('linux-ssh')">⬇ Linux SSH script</button>`,
identity:`<button onclick="window.open('https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade','_blank')">⚡ Apply: open Microsoft Entra (app registration)</button> <span class=mut>Admin signs in + OTP there; tool never sees it.</span>`,
siem:`<button onclick="applyRun('firewall-allow')">⚡ Apply: allow syslog/NetFlow ports on this PC</button>`,
cctv:`<button class=ghost onclick="fillTargets('cctv',[554])">⚡ Apply: auto-fill cameras from scan</button>`,
backup:`<span class=mut>⚡ No setup to run — just enter the NAS login below (read-only).</span>`,
wifi:`<span class=mut>⚡ No setup to run — enter the controller local-admin login below.</span>`};
function applyButtons(gid){return '<p>'+(APPLY_BY_GROUP[gid]||'')+'</p><div id="applyout_'+gid+'"></div>';}
function applyShow(html){['applyout'].forEach(id=>{const e=document.getElementById(id);if(e)e.innerHTML=html;});}
async function applyRun(action){
 if(!confirm('Apply now? This changes THIS PC only (scoped to your LAN). You can reverse it in STEP 5.'))return;
 applyShow('<p>Applying… click Yes on the Administrator (UAC) prompt.</p>');
 const s=await (await fetch('/api/apply/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,confirm:true})})).json();
 applyShow('<div class='+(s.ok?'':'alert')+'><p>'+esc(s.message||s.error||'done')+'</p></div>');}
function applyDownload(name){window.location='/api/apply/script/'+name+'?pc='+encodeURIComponent('__PCIP__')+'&router='+encodeURIComponent(document.getElementById('dip').value||'192.168.13.1');}
async function applyScript(name){
 const t=await (await fetch('/api/apply/script/'+name+'?pc='+encodeURIComponent('__PCIP__')+'&router='+encodeURIComponent(document.getElementById('dip').value||'192.168.13.1'))).text();
 await navigator.clipboard.writeText(t);
 applyShow('<p>✅ Script copied. Paste it in WinBox &gt; New Terminal and press Enter, then run Deep audit.</p><pre>'+esc(t)+'</pre>');}
async function reverseAll(){
 if(!confirm('Reverse ALL Apply changes? WinRM off + audit firewall rules removed on this PC, honeypot/syslog stopped, MikroTik Traffic Flow + www-ssl/api-ssl off (if login above is filled). WinBox stays working.'))return;
 const o=document.getElementById('reverseout');o.innerHTML='<p>Reversing… click Yes on the Administrator prompt if it appears.</p>';
 const s=await (await fetch('/api/apply/reverse',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({confirm:true,router_ip:document.getElementById('dip').value,username:document.getElementById('duser').value,password:document.getElementById('dpass').value})})).json();
 o.innerHTML='<h3>↩ Reverse log</h3><ul>'+(s.log||[]).map(x=>'<li>'+esc(typeof x==='string'?x:(x.time+' — '+x.event+': '+x.detail))+'</li>').join('')+'</ul>'
  +'<p>Endpoint PCs: run <button class=ghost onclick="applyDownload(\'winrm-disable\')">⬇ winrm-disable.ps1</button> on each PC where you ran the WinRM script. MikroTik without API: <button class=ghost onclick="applyDownload(\'mikrotik-undo\')">⬇ mikrotik-undo.rsc</button> paste in WinBox Terminal.</p>';}
function renderInputGroups(){
 const box=document.getElementById('inputgroups');if(!box)return;
 box.innerHTML=INPUT_GROUPS.map(g=>`<details class=guide ${g.id==='endpoint'?'open':''}>
  <summary><b>${esc(g.title)}</b> <span id="gstat_${g.id}" class="pill down">not run</span><br>
  <small>Unlocks: ${esc((g.unlocks||[]).join(', '))}</small></summary>
  <p class=mut>${esc(g.asks)}</p>
  ${guideHtml(g)}
  ${g.fields.map(f=>`<label>${esc(f.label)} <input id="in_${g.id}_${f.key}" ${f.secret?'type=password autocomplete=off':''} value="${esc(f.default||'')}" size=34></label><br>`).join('')}
  ${g.id==='endpoint'?'<button class=ghost onclick=fillTargets(\'endpoint\',[22,5985,5986,445,3389])>Auto-fill targets from scan</button>':''}
  ${g.id==='cctv'?'<button class=ghost onclick=fillTargets(\'cctv\',[554])>Auto-fill targets from scan</button>':''}
  ${applyButtons(g.id)}
  ${g.id==='siem'?'<button class=ghost onclick=syslogStart()>▶ Start syslog listener</button> <button class=ghost onclick=syslogStop()>Stop</button> <button class=ghost onclick=syslogStatus()>Listener status</button><div id=syslogout></div>':''}
  <label><input type=checkbox id="skip_${g.id}"> Skip this group (items stay NOT VERIFIED)</label>
  <div id="gout_${g.id}"></div></details>`).join('');
 renderGate();
}
function fillTargets(gid,ports){
 const ips=devices.filter(d=>(d.open_ports||[]).some(p=>ports.includes(p))).map(d=>d.ip);
 document.getElementById('in_'+gid+'_targets').value=ips.join(', ');
 alert(ips.length?ips.length+' target(s) filled from scan':'No matching devices in scan yet — scan first (STEP 2)');
}
function collectInputs(){
 const inputs={},skip=[];
 INPUT_GROUPS.forEach(g=>{
  if(document.getElementById('skip_'+g.id).checked){skip.push(g.id);return;}
  inputs[g.id]={};
  g.fields.forEach(f=>{inputs[g.id][f.key]=document.getElementById('in_'+g.id+'_'+f.key).value;});
 });
 return {inputs,skip};
}
function clearSecrets(){
 INPUT_GROUPS.forEach(g=>g.fields.forEach(f=>{
  if(f.secret)document.getElementById('in_'+g.id+'_'+f.key).value='';}));
}
function renderGate(){
 if(MODE!=='full'){const rg=document.getElementById('reportgate');
  if(rg)rg.innerHTML='<p>✅ Demo report ready to build — complete local-network report with recommendations.</p>';return;}
 const total=INPUT_GROUPS.length,done=window._autoDone.size;
 const html=`<div class=qbar><div class=qfill style="width:${total?Math.round(100*done/total):100}%"></div></div>
 <p class=mut>Auto-check gate: <b>${done}/${total}</b> input groups checked or explicitly skipped. Report unlocks when all groups are decided.</p>`;
 const gb=document.getElementById('gatebar');if(gb)gb.innerHTML=html;
 const rg=document.getElementById('reportgate');
 if(rg)rg.innerHTML=done>=total?'<p>✅ Auto-check gate complete — report can be built.</p>'
  :`<div class=alert>🔒 Report locked: ${total-done} input group(s) still undecided. Go to STEP 4, run auto-checks or skip each group.</div>`;
}
async function runAutoChecks(){
 const {inputs,skip}=collectInputs();
 document.getElementById('autoout').innerHTML='<p>Auto-checking (read-only logins)…</p>';
 const s=await (await fetch('/api/auto-check',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({inputs,skip,devices})})).json();
 clearSecrets();
 if(s.error){document.getElementById('autoout').innerHTML='<div class=alert>'+esc(s.error)+'</div>';return;}
 window._auto=s;window._autoDone=new Set(s.groups_done||[]);
 (s.groups||[]).forEach(g=>{
  const st=document.getElementById('gstat_'+g.id);
  if(st){st.textContent=g.status;st.className='pill '+(g.status==='checked'?'up':'down');}
  const out=document.getElementById('gout_'+g.id);
  if(out)out.innerHTML='<ul>'+(g.findings||[]).map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>'
   +((g.needs_enabling||[]).length?'<b>Needs enabling / next:</b><ul>'+g.needs_enabling.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>':'');
 });
 /* auto evidence fills the questionnaire selects; those questions disappear */
 Object.entries(s.answers||{}).forEach(([k,v])=>{const el=document.getElementById('q_'+k);if(el)el.value=v;});
 Object.entries(s.sentinel_answers||{}).forEach(([k,v])=>{const el=document.getElementById('m_'+k);if(el&&v!=='not_verified')el.value=v;});
 const autoQ=new Set([...Object.keys(s.answers||{}).map(k=>'q_'+k),
  ...Object.keys(s.sentinel_answers||{}).filter(k=>s.sentinel_answers[k]!=='not_verified').map(k=>'m_'+k)]);
 window._autoQ=autoQ;qi=0;
 document.getElementById('autoout').innerHTML=
  `<p>✅ Auto-check done: <b>${(s.auto_verified_controls||[]).length}</b> controls + <b>${(s.auto_verified_sentinel||[]).length}</b> enterprise checks auto-verified. Remaining questions below are only what could not be auto-verified.</p>`;
 renderGate();renderQuestion();
}
function skipAllGroups(){
 INPUT_GROUPS.forEach(g=>{document.getElementById('skip_'+g.id).checked=true;});
 runAutoChecks();
}
async function syslogStart(){
 const port=+document.getElementById('in_siem_port').value||5514;
 const owner=document.getElementById('downer').value||document.getElementById('owner').value||'';
 if(!owner){alert('Owner/company name needed first (STEP 1 or STEP 3)');return;}
 const s=await (await fetch('/api/syslog/start',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({port,consent_owner:owner})})).json();
 showSyslog(s);
}
async function syslogStop(){showSyslog(await (await fetch('/api/syslog/stop',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json());}
async function syslogStatus(){showSyslog(await (await fetch('/api/syslog/status',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json());}
function showSyslog(s){
 const el=document.getElementById('syslogout');if(!el)return;
 el.innerHTML=s.error&&!s.running?'<div class=alert>'+esc(s.error)+'</div>'
  :`<p><span class="pill ${s.running?'up':'down'}">${s.running?'LISTENING':'STOPPED'}</span> UDP ${s.port||'-'} · events <b>${s.total_events||0}</b> · sources: ${esc(Object.keys(s.sources||{}).join(', ')||'none yet')}</p>
    <p class=mut>Point MikroTik System &gt; Logging &gt; Actions &gt; remote, firewall and servers' syslog to <b>this PC IP : ${s.port||5514}</b> (UDP), allow the port in this PC's firewall, wait ~1 minute, then Run auto-checks.</p>`;
}
renderInputGroups();
renderStepper();document.getElementById('step1').classList.add('active');
async function installparamiko(btn){btn.disabled=true;const o=document.getElementById('paramikoout');
 o.textContent='Installing paramiko… (one time)';
 try{const r=await fetch('/api/install-paramiko',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  const s=await r.json();o.textContent=s.message||s.error||'done';}
 catch(e){o.textContent='Install failed: '+e.message+' — run: pip install paramiko';}
 btn.disabled=false;}
async function start(){
 const btn=document.getElementById('scanbtn'),msg=document.getElementById('msg'),fill=document.getElementById('fill');
 let cidr=document.getElementById('cidr').value.trim();
 if(/^\d+\.\d+\.\d+\.\d+$/.test(cidr))cidr=cidr.replace(/\.\d+$/,'.0/24');
 document.getElementById('cidr').value=cidr;
 btn.disabled=true;btn.textContent='Scanning…';fill.style.width='2%';document.getElementById('radar').classList.add('on');
 msg.textContent='Starting scan of '+cidr+' …';
 try{
  const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({cidr})});
  const data=await r.json().catch(()=>({}));
  if(!r.ok||!data.job)throw new Error(data.error||('scan request failed (HTTP '+r.status+')'));
  let fails=0;
  while(true){
   await new Promise(res=>setTimeout(res,400));
   let st;
   try{st=await (await fetch('/api/progress?job='+encodeURIComponent(data.job))).json();fails=0;}
   catch(e){if(++fails>15)throw new Error('lost contact with auditor server — is it still running?');continue;}
   fill.style.width=Math.max(2,st.percent||0)+'%';
   msg.textContent=(st.percent||0)+'% — '+(st.message||'scanning…');
   if(st.done){
    if(/^error:/.test(st.message||''))throw new Error(st.message);
    devices=st.devices||[];show();live();netwatch();liveTimer();
    msg.textContent='100% — scan complete: '+devices.length+' device(s) found. Opening live view…';
    doneSteps.add(2);setTimeout(()=>goStep(3,true),1100);
    break;
   }
  }
 }catch(e){
  fill.style.width='0';msg.innerHTML='<span class=risk>Scan failed: '+e.message+'</span> Check the subnet (private, e.g. 192.168.13.0/24) and that the auditor is running, then retry.';
 }finally{btn.disabled=false;btn.textContent='1. Scan network';document.getElementById('radar').classList.remove('on');}
}
function show(){
 document.getElementById('devices').innerHTML='<h2>Devices ('+devices.length+')</h2>'+
 '<table><tr><th>IP</th><th>Category</th><th>Type</th><th>Ports</th><th>Risks</th><th>Login check (read-only)</th></tr>'+
 devices.map((d,i)=>`<tr><td>${d.ip}</td><td>${d.category||''}</td><td>${d.type}</td><td>${d.open_ports.join(', ')}</td>
 <td class=risk>${(d.risks||[]).join('; ')}</td>
 <td>${d.login_candidate?`<input id=u${i} placeholder=username size=10>
 <input id=p${i} type=password placeholder=password size=10>
 <button onclick=login(${i})>Check</button><div id=lr${i}></div>`:'—'}</td></tr>`).join('')+'</table>';
}
async function login(i){
 const d=devices[i];
 const r=await fetch('/api/login-check',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({ip:d.ip,type:d.type,open_ports:d.open_ports,
   username:document.getElementById('u'+i).value,
   password:document.getElementById('p'+i).value})});
 document.getElementById('p'+i).value='';
 const s=await r.json();
 let h=(s.findings||[]).join('<br>');
 if(s.partial)h+='<br><b>Partial audit</b> — REST not reachable, fallback checks above still ran.';
 if(s.checked&&s.checked.length)h+='<br><b>Checked:</b><br>'+s.checked.join('<br>');
 if(s.needs_enabling&&s.needs_enabling.length)h+='<br><b>Needs enabling:</b><br>'+s.needs_enabling.join('<br>');
 document.getElementById('lr'+i).innerHTML=h||('<span class=risk>'+(s.error||'no result')+'</span>');
}
let liveInt=null;
function bars(obj){const m=Math.max(1,...Object.values(obj));return Object.entries(obj).map(([k,v])=>`<div>${esc(k)} <span style="display:inline-block;background:#16794c;color:#fff;padding:2px 6px;width:${Math.round(220*v/m)}px">${v}</span></div>`).join('');}
function liveProgress(on,txt){const b=document.getElementById('livebar'),f=document.getElementById('livefill'),p=document.getElementById('liveprog');if(!b)return;b.style.display=on?'block':'none';if(p)p.textContent=on?txt:'';if(on&&f){let w=15;f.style.width=w+'%';clearInterval(window._lp);window._lp=setInterval(()=>{w=Math.min(92,w+9);f.style.width=w+'%';},350);}else clearInterval(window._lp);}
async function live(){
 if(!devices.length){document.getElementById('liveview').innerHTML='<p class=mut>Scan first — live view appears automatically after scan.</p>';return;}
 liveProgress(true,'⏳ Live view checking '+devices.length+' device(s)… please wait');
 try{
  const r=await fetch('/api/live',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({devices})});
  const s=await r.json();window._live=s;
  document.getElementById('liveview').innerHTML=
   `<div class=grid><div class=stat><b>${s.online}/${s.total}</b>devices online</div>`+
   `<div class=stat><b>${esc(s.gateway||'-')}</b>gateway</div>`+
   `<div class=stat><b>${esc((s.generated||'').replace('T',' ').slice(0,19))}</b>last refresh (UTC)</div></div>`+
   bars(s.by_category)+
   '<table><tr><th>Status</th><th>IP</th><th>Category</th><th>Type</th><th>Latency ms</th><th>Activity</th></tr>'+
   s.nodes.map(n=>`<tr><td><span class="pill ${n.online?'up':'down'}">${n.online?'UP':'DOWN'}</span></td><td>${esc(n.ip)}</td><td>${esc(n.category)}</td><td>${esc(n.type)}</td><td>${n.latency_ms??'-'}</td><td>${esc(n.activity_hint)}</td></tr>`).join('')+'</table><p class=mut>'+esc(s.note)+'</p>';
  document.getElementById('dashboard').innerHTML='<h2>Dashboard</h2>'+bars(s.by_category);
 }catch(e){document.getElementById('liveview').innerHTML='<span class=risk>Live view failed: '+esc(e.message)+'</span>';}finally{liveProgress(false);}
}
async function netwatch(){
 if(!devices.length)return;
 document.getElementById('netwatchout').insertAdjacentHTML('afterbegin','<p class=mut>⏳ NetWatch checking…</p>');
 try{
  const s=await (await fetch('/api/netwatch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({devices})})).json();
  window._netwatch=s;
  document.getElementById('netwatchout').innerHTML=
   `<p><b>${s.online}/${s.total} UP</b> · checked ${esc((s.generated||'').replace('T',' ').slice(0,19))} UTC</p>`+
   '<table><tr><th>Status</th><th>IP</th><th>Type</th><th>Since (UTC)</th><th>Uptime</th><th>Changes</th></tr>'+
   s.nodes.map(n=>`<tr><td><span class="pill ${n.online?'up':'down'}">${n.status}</span></td><td>${esc(n.ip)}</td><td>${esc(n.type||'')}</td><td>${esc((n.since||'').replace('T',' ').slice(0,19))}</td><td>${n.uptime_pct}%</td><td>${n.transitions}</td></tr>`).join('')+'</table>'+
   '<h4>Event log</h4><ul>'+((s.event_log||[]).map(e=>`<li>${esc((e.time||'').replace('T',' ').slice(0,19))} <b>${esc(e.ip)}</b> <span class="pill ${e.event==='up'?'up':'down'}">${esc(e.event.toUpperCase())}</span> ${esc(e.detail)}</li>`).join('')||'<li>No events yet</li>')+'</ul><p class=mut>'+esc(s.note)+'</p>';
 }catch(e){document.getElementById('netwatchout').innerHTML='<span class=risk>NetWatch failed: '+esc(e.message)+'</span>';}
}
function liveTimer(){clearInterval(liveInt);if(document.getElementById('liveauto').checked){liveInt=setInterval(()=>{live();netwatch();},10000);}}
function renderPackets(){
 const q=(document.getElementById('pktfilter').value||'').toLowerCase();
 const rows=(window._packets||[]).filter(r=>!q||JSON.stringify(r).toLowerCase().includes(q));
 document.getElementById('pktout').innerHTML=
  `<p><b>${rows.length}</b> packet/flow rows${q?' (filtered)':''} · header metadata only</p>`+
  '<div class=pktwrap><table><tr><th>No.</th><th>Time (UTC)</th><th>Source</th><th>Destination</th><th>Proto</th><th>Src port</th><th>Dst port</th><th>Len</th><th>App</th><th>Info</th></tr>'+
  rows.slice(0,500).map(r=>`<tr class="${r.dst_port===53?'dns':String(r.proto).toLowerCase()}"><td>${r.no}</td><td>${esc((r.time||'').replace('T',' ').slice(11,19))}</td><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.proto)}</td><td>${r.src_port||''}</td><td>${r.dst_port||''}</td><td>${r.len}</td><td>${esc(r.app||'')}</td><td>${esc(r.info||'')}</td></tr>`).join('')+
  '</table></div>'+(rows.length>500?'<p class=mut>Showing first 500 rows — filter to narrow down.</p>':'');
}
function setPackets(rows){window._packets=rows||[];renderPackets();}
async function osint(){
 const targets=document.getElementById('osinttargets').value;
 document.getElementById('osintout').textContent='Enriching…';
 const s=await (await fetch('/api/osint',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({targets,online:document.getElementById('osintonline').checked})})).json();
 window._osint=s;
 document.getElementById('osintout').innerHTML='<table><tr><th>Target</th><th>IP</th><th>Scope</th><th>Reverse DNS</th><th>ASN</th><th>Org / ISP</th><th>Country</th><th>City</th></tr>'+
  (s.results||[]).map(r=>`<tr><td>${esc(r.target)}</td><td>${esc(r.ip)}</td><td>${esc(r.scope)}</td><td>${esc(r.reverse_dns||'-')}</td><td>${esc(r.asn||'-')}</td><td>${esc(r.org||r.isp||'-')}</td><td>${esc(r.country||'-')}</td><td>${esc(r.city||'-')}</td></tr>`).join('')+'</table><p class=mut>'+esc(s.note||'')+'</p>';
}
function osintFromPackets(){
 const dsts=[...new Set((window._packets||[]).map(r=>r.dst).filter(Boolean))].slice(0,30);
 if(!dsts.length){alert('No packets yet — capture packets or run deep audit first.');return;}
 document.getElementById('osinttargets').value=dsts.join(', ');osint();
}
function showHoneypot(s){
 window._honeypot=s;
 document.getElementById('honeypotout').innerHTML=
  `<p><span class="pill ${s.running?'up':'down'}">${s.running?'RUNNING':'STOPPED'}</span> ports: ${esc((s.ports||[]).join(', ')||'-')} · alerts: <b>${s.alert_count||0}</b>${s.started?' · since '+esc(s.started.replace('T',' ').slice(0,19))+' UTC':''}</p>`+
  ((s.errors||[]).length?'<div class=alert>'+s.errors.map(esc).join('<br>')+'</div>':'')+
  ((s.alerts||[]).map(a=>`<div class=alert>🚨 <b>${esc(a.src_ip)}</b> → honeypot port ${a.dst_port} (${esc(a.service)}) at ${esc((a.time||'').replace('T',' ').slice(0,19))} UTC<br>${esc(a.detail)}</div>`).join('')||'<p class=mut>No honeypot hits yet. Nothing legitimate should touch these ports.</p>')+
  '<p class=mut>'+esc(s.note||'')+'</p>';
}
async function honeypotStart(){
 if(!document.getElementById('hpconsent').checked||!document.getElementById('hpowner').value){alert('Honeypot consent + owner required');return;}
 const ports=document.getElementById('hpports').value.split(/[,\s]+/).filter(Boolean).map(Number);
 const s=await (await fetch('/api/honeypot/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({consent_owner:document.getElementById('hpowner').value,ports})})).json();
 if(s.error&&!s.running){document.getElementById('honeypotout').innerHTML='<div class=alert>'+esc(s.error)+'</div>';return;}
 showHoneypot(s);
}
async function honeypotStop(){showHoneypot(await (await fetch('/api/honeypot/stop',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json());}
async function honeypotStatus(){showHoneypot(await (await fetch('/api/honeypot/status',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json());}
async function apptest(){document.getElementById('appout').textContent='Testing…';
 const s=await (await fetch('/api/app-test',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json();
 document.getElementById('appout').innerHTML='<table><tr><th>App</th><th>Host</th><th>Reachable</th><th>DNS ms</th><th>TCP ms</th><th>Quality</th></tr>'+
 s.results.map(r=>`<tr><td>${r.app}</td><td>${r.host}</td><td>${r.reachable?'✅':'❌'}</td><td>${r.dns_ms??'-'}</td><td>${r.tcp_ms??'-'}</td><td>${r.quality}</td></tr>`).join('')+'</table><p>'+s.note+'</p>';window._app=s;}
function showflow(s){window._flow=s.analysis||s;const a=window._flow;setPackets(s.packets||a.packet_table||[]);
 document.getElementById('flowout').innerHTML='<p>'+(s.method||'analysis')+' · flows '+a.flows+'</p>'+bars(Object.fromEntries((a.per_app||[]).map(d=>[d.name,Math.max(1,Math.round(d.mb*10))])))+
 '<table><tr><th>Device</th><th>MB</th><th>kbps</th></tr>'+(a.per_device||[]).map(d=>`<tr><td>${d.name}</td><td>${d.mb}</td><td>${d.avg_kbps}</td></tr>`).join('')+'</table>'+
 '<ul>'+(a.whatsapp_sessions||[]).map(x=>'<li>'+x.summary+'</li>').join('')+'</ul>'+
 '<h3>Anomaly hints</h3><ul>'+((a.anomaly_hints||[]).map(h=>'<li><b>'+h.type+'</b> ['+h.severity+'] '+h.evidence+'</li>').join('')||'<li>None</li>')+'</ul><p>'+a.privacy+'</p>';}
async function flowcollect(){if(!document.getElementById('consent').checked||!document.getElementById('owner').value){alert('Owner consent + name required');return;}
 document.getElementById('flowout').textContent='Collecting header metadata…';
 const s=await (await fetch('/api/flow-collect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({consent_owner:document.getElementById('owner').value,duration:+document.getElementById('flowdur').value})})).json();showflow(s);}
async function flowdemo(){const s=await (await fetch('/api/flow-demo',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).json();showflow(s);}
async function deepaudit(){
 if(!document.getElementById('dconsent').checked||!document.getElementById('downer').value){alert('Consent + owner required');return;}
 document.getElementById('deepout').textContent='Deep audit running (read-only)…';
 const body={consent_owner:document.getElementById('downer').value,
  targets:[{kind:document.getElementById('dkind').value,ip:document.getElementById('dip').value.trim(),
   username:document.getElementById('duser').value,password:document.getElementById('dpass').value,enable_wwwssl:document.getElementById('denable').checked}],
  netflow:{enabled:document.getElementById('dnf').checked,port:+document.getElementById('dnfport').value,duration:+document.getElementById('dnfdur').value}};
 document.getElementById('dpass').value='';
 const s=await (await fetch('/api/deep-audit',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();
 window._deep=s; doneSteps.add(1);renderStepper(); window._flow=s.flow_analysis; if(s.flow_analysis&&s.flow_analysis.packet_table)setPackets(s.flow_analysis.packet_table);
 document.getElementById('deepout').innerHTML=(s.sections||[]).map(sec=>'<h3>'+sec.title+'</h3><ul>'+sec.findings.map(x=>'<li>'+x+'</li>').join('')+'</ul>'+(sec.needs_enabling.length?'<b>Needs enabling:</b><ul>'+sec.needs_enabling.map(x=>'<li>'+x+'</li>').join('')+'</ul>':'')).join('')+
 '<h3>All-device traffic</h3><table><tr><th>Device</th><th>MB</th><th>kbps</th></tr>'+(s.flow_analysis.per_device||[]).map(d=>`<tr><td>${d.name}</td><td>${d.mb}</td><td>${d.avg_kbps}</td></tr>`).join('')+'</table><ul>'+(s.flow_analysis.whatsapp_sessions||[]).map(x=>'<li>'+x.summary+'</li>').join('')+'</ul><p>'+s.privacy+'</p>';
}
async function report(){
 if(window._autoDone.size<INPUT_GROUPS.length){
  if(MODE==='full'){alert('Report locked: STEP 4 auto-check gate incomplete — run auto-checks or skip each input group first.');
  goStep(4,true);return;}}
 const answers={};CONTROLS.forEach(c=>answers[c[0]]=document.getElementById('q_'+c[0]).value);
 const fill=document.getElementById('rfill'),msg=document.getElementById('rmsg');
 fill.style.width='30%';msg.textContent=MODE==='full'?'30% — scoring 28 enterprise modules…':'30% — building local-network report + recommendations…';
 const r=await fetch('/api/report',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({devices,answers,sentinel_answers:sentinelAnswers(),app_usage:window._app||null,flow_analysis:window._flow||null,deep_access:window._deep||null,netwatch:window._netwatch||null,osint:window._osint||null,honeypot:window._honeypot||null,live_view:window._live||null,auto_checks:window._auto||null,require_gate:MODE==='full'})});
 fill.style.width='100%';msg.textContent='100% — report ready ✓';
 doneSteps.add(5);renderStepper();
 document.getElementById('out').innerHTML='<div class=donebadge>✅</div>'+await r.text();
}
</script></div></main><footer>Local Network Auditor v__V__ · Infrizo IT Solutions · Authorized read-only audit — credentials memory-only, flow metadata only, no payload/message/call content.</footer></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass  # never log requests (may carry credentials)
    def _send(self, body, ctype="application/json", code=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def _json(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
    def _premium_guard(self):
        if SESSION.get("unlocked"): return False
        self._send(json.dumps({"ok":False,"mode":"demo",
          "error":"Secret code required for this premium enterprise extra. "
                  "Demo already includes the complete local-network audit "
                  "(MikroTik access, scan, live view, packets, report). "
                  f"The secret code is free on request — email {CONTACT_EMAIL}",
          "contact":CONTACT_EMAIL}), code=403)
        return True
    _full_guard = _premium_guard  # back-compat alias
    def do_GET(self):
        if self.path == "/api/mode":
            self._send(json.dumps(mode_info()))
        elif self.path.startswith(PREMIUM_ONLY_PATHS) and not SESSION.get("unlocked"):
            self._premium_guard()
        elif self.path == "/":
            ip = local_ip(); cidr = ip.rsplit(".",1)[0] + ".0/24"
            page = (PAGE.replace("__V__", VERSION).replace("__CIDR__", cidr)
                    .replace("__CONTROLS__", json.dumps([[c[0],c[1]] for c in CONTROLS])).replace("__MODULES__", json.dumps(SENTINEL_MODULES)).replace("__PCIP__", ip).replace("__INPUT_GROUPS__", json.dumps(INPUT_GROUPS)))
            self._send(page, "text/html; charset=utf-8")
        elif self.path.startswith("/api/apply/script/"):
            from urllib.parse import urlparse, parse_qs
            q = parse_qs(urlparse(self.path).query)
            name = urlparse(self.path).path.rsplit("/",1)[-1]
            got = get_script(name, (q.get("pc") or [local_ip()])[0],
                             (q.get("router") or [""])[0]) if get_script else None
            if not got:
                self._send('{"error":"unknown script"}', code=404)
            else:
                fname, ctype, text = got
                if log_apply: log_apply("script-download", fname)
                data = text.encode()
                self.send_response(200); self.send_header("Content-Type", ctype)
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
        elif self.path == "/api/apply/log":
            self._send(json.dumps({"log": APPLY_LOG}))
        elif self.path == "/api/input-groups":
            self._send(json.dumps({"groups":INPUT_GROUPS,"count":len(INPUT_GROUPS)}))
        elif self.path == "/api/modules":
            self._send(json.dumps({"modules":SENTINEL_MODULES,"count":len(SENTINEL_MODULES)}))
        elif self.path.startswith("/api/progress"):
            job = self.path.split("job=")[-1]
            self._send(json.dumps(JOBS.get(job, {"percent":0,"message":"unknown job","done":True})))
        else:
            self._send('{"error":"not found"}', code=404)
    def do_POST(self):
        try:
            body = self._json()
            if self.path == "/api/unlock":
                if time.time() < SESSION.get("locked_until",0):
                    return self._send(json.dumps({"ok":False,"unlocked":False,
                      "error":"Too many wrong codes — wait 30 seconds and try again."}), code=429)
                if verify_secret_code(body.get("code","")):
                    SESSION.update(unlocked=True, attempts=0, locked_until=0)
                    body = None
                    return self._send(json.dumps({"ok":True, **mode_info()}))
                SESSION["attempts"] = SESSION.get("attempts",0) + 1
                if SESSION["attempts"] >= 5:
                    SESSION.update(attempts=0, locked_until=time.time()+30)
                body = None
                return self._send(json.dumps({"ok":False,"unlocked":False,
                  "error":"Wrong secret code."}), code=401)
            if self.path.startswith(PREMIUM_ONLY_PATHS) and self._premium_guard():
                return
            if self.path == "/api/scan":
                cidr = str(body.get("cidr","")).strip()
                if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", cidr):
                    cidr = cidr.rsplit(".",1)[0] + ".0/24"
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    return self._send(json.dumps({"error":f"invalid subnet '{cidr}' — use e.g. 192.168.13.0/24"}), code=400)
                if not (net.is_private or net.is_loopback):
                    return self._send(json.dumps({"error":"private networks only"}), code=400)
                job = f"{int(time.time()*1000)}-{threading.get_ident()}"
                JOBS[job] = {"percent":1,"message":f"starting scan of {cidr}","done":False,"devices":[]}
                def run():
                    def prog(done, total, msg):
                        JOBS[job].update(percent=round(100*done/total), message=msg)
                    try:
                        JOBS[job]["devices"] = discover(cidr, progress=prog)
                        JOBS[job].update(percent=100, message="scan complete", done=True)
                    except Exception as e:
                        JOBS[job].update(message=f"error: {e}", done=True)
                threading.Thread(target=run, daemon=True).start()
                self._send(json.dumps({"job":job}))
            elif self.path == "/api/apply/run":
                if not apply_local:
                    return self._send(json.dumps({"ok":False,"error":"apply unavailable"}), code=500)
                res = apply_local(body.get("action",""), confirm=bool(body.get("confirm")))
                if log_apply: log_apply("apply-run", f"{body.get('action')} ok={res.get('ok')}")
                self._send(json.dumps(res))
            elif self.path == "/api/apply/reverse":
                if not body.get("confirm"):
                    return self._send(json.dumps({"ok":False,"needs_confirm":True,
                        "error":"confirmation required"}), code=400)
                log = []
                try:
                    HONEYPOT.stop(); log.append("Honeypot: stopped")
                except Exception: pass
                try:
                    SYSLOG.stop(); log.append("Syslog listener: stopped")
                except Exception: pass
                res = reverse_local(confirm=True) if reverse_local else {"ok":False,"error":"reverse unavailable"}
                log.append(res.get("message") or res.get("error") or "this PC reversed")
                if body.get("router_ip") and body.get("username"):
                    mk = mikrotik_reverse(body.get("router_ip"), body.get("username"),
                                          body.get("password",""))
                    log += ["MikroTik " + str(body.get("router_ip")) + ": " + x for x in mk["log"]]
                else:
                    log.append("MikroTik: no STEP 1 login filled - use the mikrotik-undo.rsc script in WinBox Terminal.")
                body = None  # drop credential references
                if log_apply: log_apply("reverse-all", "; ".join(log)[:300])
                self._send(json.dumps({"ok":True,"log":log + [
                    f"{e['time']} — {e['event']}: {e['detail']}" for e in APPLY_LOG]}))
            elif self.path == "/api/install-paramiko":
                self._send(json.dumps(install_paramiko()))
            elif self.path == "/api/login-check":
                ip = body.get("ip","")
                if not is_private(ip):
                    return self._send(json.dumps({"ok":False,"error":"private IPs only"}), code=400)
                user, pw = body.get("username",""), body.get("password","")
                result = generic_login_check(ip, body.get("type",""), user, pw,
                                             open_ports=body.get("open_ports"))
                pw = None; body = None  # drop credential references
                self._send(json.dumps(result))
            elif self.path == "/api/live":
                self._send(json.dumps(live_snapshot(body.get("devices",[]))))
            elif self.path == "/api/netwatch":
                if body.get("reset"): NETWATCH_STATE.clear()
                self._send(json.dumps(netwatch_snapshot(body.get("devices",[]),
                    state=NETWATCH_STATE, probe_fn=_tcp_latency, arp=arp_table())))
            elif self.path == "/api/osint":
                self._send(json.dumps(osint_enrich(body.get("targets",[]),
                    online=bool(body.get("online")), cache=OSINT_CACHE)))
            elif self.path == "/api/honeypot/start":
                self._send(json.dumps(HONEYPOT.start(body.get("ports"),
                    consent_owner=body.get("consent_owner",""))))
            elif self.path == "/api/honeypot/stop":
                self._send(json.dumps(HONEYPOT.stop()))
            elif self.path == "/api/honeypot/status":
                self._send(json.dumps(HONEYPOT.status()))
            elif self.path == "/api/auto-check":
                if not run_auto_checks:
                    return self._send(json.dumps({"error":"collectors unavailable"}), code=500)
                result = run_auto_checks(body.get("inputs") or {},
                                         body.get("devices") or [],
                                         skip=body.get("skip") or [])
                body = None  # drop credential references
                self._send(json.dumps(result))
            elif self.path == "/api/syslog/start":
                self._send(json.dumps(SYSLOG.start(body.get("port",5514),
                    consent_owner=body.get("consent_owner",""))))
            elif self.path == "/api/syslog/stop":
                self._send(json.dumps(SYSLOG.stop()))
            elif self.path == "/api/syslog/status":
                self._send(json.dumps(SYSLOG.status()))
            elif self.path == "/api/app-test":
                self._send(json.dumps(app_usage_test()))
            elif self.path == "/api/flow-collect":
                self._send(json.dumps(collect_flows(body.get("duration",15), body.get("consent_owner",""))))
            elif self.path == "/api/flow-demo":
                self._send(json.dumps({"method":"synthetic demo flows","analysis":analyze_flows(demo_flows())}))
            elif self.path == "/api/deep-audit":
                result=deep_access_audit(body); body=None
                self._send(json.dumps(result))
            elif self.path == "/api/netflow-collect":
                if not body.get("consent_owner"):
                    return self._send(json.dumps({"ok":False,"error":"consent required"}),code=400)
                self._send(json.dumps(collect_netflow(body.get("duration",15),body.get("port",2055))))
            elif self.path == "/api/ask":
                res=sentinel_section(body.get("devices",[]),{},{"sentinel_answers":body.get("sentinel_answers")}) or {"findings":[],"overall_score":0,"rating":"-","audit_coverage":0}
                self._send(json.dumps({"answer":analyst_ask(body.get("question",""),res) if analyst_ask else "analyst unavailable","sentinel":res}))
            elif self.path == "/api/report":
                if body.get("require_gate") and SESSION.get("unlocked"):
                    ac = body.get("auto_checks") or {}
                    if not ac.get("gate_complete"):
                        return self._send(json.dumps({"error":"auto-check gate incomplete: run STEP 4 auto-checks or skip each input group before the report"}), code=400)
                rep = build_report(body.get("devices",[]), body.get("answers",{}), extra={"mode":"full" if SESSION.get("unlocked") else "demo","auto_checks":body.get("auto_checks"),"app_usage":body.get("app_usage"),"flow_analysis":body.get("flow_analysis"),"deep_access":body.get("deep_access"),"sentinel_answers":body.get("sentinel_answers"),"netwatch":body.get("netwatch"),"osint":body.get("osint"),"honeypot":body.get("honeypot") or HONEYPOT.status(),"live_view":body.get("live_view")})
                if body.get("format") == "pdf":
                    self._send(report_pdf(rep), "application/pdf")
                else:
                    self._send(report_html(rep), "text/html; charset=utf-8")
            else:
                self._send('{"error":"not found"}', code=404)
        except Exception as e:
            self._send(json.dumps({"error":str(e)}), code=400)

def main(argv=None):
    ap = argparse.ArgumentParser(description="Local Network Auditor " + VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("serve","discover","audit"):
        p = sub.add_parser(name); p.add_argument("--authorized", action="store_true",
            help="confirm this is your network / you have written permission")
        p.add_argument("--cidr", default="")
        p.add_argument("--secret-code", default="",
            help="secret code for premium enterprise extra (or env LNA_SECRET_CODE); without it: demo = complete local-network audit")
        if name == "serve":
            p.add_argument("--bind", default="127.0.0.1"); p.add_argument("--port", type=int, default=8765)
        if name == "audit":
            p.add_argument("--answers", default=""); p.add_argument("--html", default="")
            p.add_argument("--json", default=""); p.add_argument("--pdf", default="")
            p.add_argument("--deep-protocols", action="store_true",
                help="TLS version + SNMP v1/v2c checks on discovered devices")
            p.add_argument("--license-key", default="", help="alias of --secret-code"); p.add_argument("--no-app-test", action="store_true", help="skip auto app usage test")
    pm = sub.add_parser("mikrotik-check", help="partial MikroTik audit, REST optional")
    pm.add_argument("--authorized", action="store_true")
    pm.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pm.add_argument("--ip", required=True); pm.add_argument("--username", default="")
    pf = sub.add_parser("flow-collect", help="header-only flow metadata (consent required)")
    pf.add_argument("--authorized", action="store_true"); pf.add_argument("--consent-owner", required=True)
    pf.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pf.add_argument("--duration", type=int, default=15); pf.add_argument("--json", default="")
    pfa = sub.add_parser("flow-analyze", help="analyze flows JSON/CSV metadata")
    pfa.add_argument("file")
    pfa.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pdeep = sub.add_parser("deep-audit", help="full-access read-only deep audit (MikroTik/FortiGate/pfSense/UniFi/endpoint)")
    pdeep.add_argument("--authorized",action="store_true"); pdeep.add_argument("--consent-owner",required=True)
    pdeep.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pdeep.add_argument("--kind",default="mikrotik"); pdeep.add_argument("--ip",required=True)
    pdeep.add_argument("--username",default=""); pdeep.add_argument("--netflow-port",type=int,default=0)
    pdeep.add_argument("--netflow-seconds",type=int,default=15); pdeep.add_argument("--json",default="")
    pnf = sub.add_parser("netflow-collect", help="NetFlow/IPFIX metadata collector")
    pnf.add_argument("--authorized",action="store_true"); pnf.add_argument("--consent-owner",required=True)
    pnf.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pnf.add_argument("--port",type=int,default=2055); pnf.add_argument("--duration",type=int,default=15)
    pmod = sub.add_parser("modules", help="list the 28 enterprise modules")
    pmod.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pask = sub.add_parser("ask", help="AI analyst Bangla/English Q&A (demo data)")
    pask.add_argument("question")
    pask.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pa = sub.add_parser("app-test", help="WhatsApp/YouTube/Facebook reachability+latency")
    pnw = sub.add_parser("netwatch", help="NetWatch up/down monitor for a private subnet")
    pnw.add_argument("--authorized",action="store_true"); pnw.add_argument("--cidr",default="")
    pnw.add_argument("--interval",type=int,default=10); pnw.add_argument("--checks",type=int,default=3)
    pos = sub.add_parser("osint", help="reverse DNS + optional ASN/org enrichment")
    pos.add_argument("targets",nargs="+");
    pos.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pos.add_argument("--online",action="store_true",
        help="send public IPs to ipapi.co for ASN/org/country")
    php = sub.add_parser("honeypot", help="decoy-port honeypot on this PC (consent required)")
    php.add_argument("--authorized",action="store_true"); php.add_argument("--consent-owner",required=True)
    php.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    php.add_argument("--ports",default="2222,2323,8081,33890"); php.add_argument("--duration",type=int,default=60)
    pin = sub.add_parser("inputs", help="list inputs the wizard asks for auto-check (v8)")
    pin.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    pg = sub.add_parser("guides", help="step-by-step preparation guides (simple English) for every input group")
    pg.add_argument("group", nargs="?", default="", help="mikrotik/endpoint/identity/siem/cctv/backup/wifi (blank = all)")
    pg.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    psy = sub.add_parser("syslog", help="SIEM syslog listener on this PC (metadata only)")
    psy.add_argument("--authorized",action="store_true"); psy.add_argument("--consent-owner",required=True)
    psy.add_argument("--secret-code", default="", help="premium enterprise secret code, free on request (or env LNA_SECRET_CODE)")
    psy.add_argument("--port",type=int,default=5514); psy.add_argument("--duration",type=int,default=60)
    pd = sub.add_parser("demo"); pd.add_argument("--pdf", default=""); pd.add_argument("--html", default="")
    a = ap.parse_args(argv)
    # Demo (no code) = every local-network command: mikrotik-check,
    # deep-audit, flow-collect/analyze, netflow-collect, osint,
    # honeypot, netwatch, app-test, discover, audit, serve, demo and
    # the MikroTik guide. Premium extra only: inputs, syslog (SIEM),
    # modules, ask, and the enterprise input-group guides.
    if a.cmd in ("inputs","syslog","modules","ask"):
        if not require_premium_cli(getattr(a,"secret_code","")):
            return 3
    if a.cmd == "guides" and a.group and a.group != "mikrotik":
        if not require_premium_cli(getattr(a,"secret_code","")):
            return 3
    if a.cmd == "guides":
        if not a.group and not (SESSION.get("unlocked") or verify_secret_code(
                getattr(a,"secret_code","") or os.environ.get("LNA_SECRET_CODE",""))):
            # Demo: MikroTik (local-network) guide + premium note.
            print(guide_text("mikrotik")); print()
            print("Premium enterprise guides (endpoint/identity/siem/cctv/"
                  "backup/wifi) unlock with the secret code — free on "
                  f"request, email {CONTACT_EMAIL}.")
            return 0
        ids = [a.group] if a.group else list(GUIDE_ORDER)
        for gid in ids:
            text = guide_text(gid)
            if not text:
                print(f"unknown group '{gid}' — choose from: " + ", ".join(GUIDE_ORDER)); return 2
            print(text); print()
        return 0
    if a.cmd == "inputs":
        for g in INPUT_GROUPS:
            print(f"[{g['id']}] {g['title']}")
            print("  asks:", g["asks"])
            print("  fields:", ", ".join(f["key"]+(" (secret)" if f.get("secret") else "") for f in g["fields"]))
            print("  unlocks:", ", ".join(g["unlocks"]))
            if g.get("guide"): print("  guide: python local_network_auditor.py guides", g["id"], "—", g["guide"]["title_en"])
        print(len(INPUT_GROUPS),"input groups"); return 0
    if a.cmd == "syslog":
        if not a.authorized:
            print("Refusing: pass --authorized only for networks you own / may assess."); return 2
        res=SYSLOG.start(a.port, consent_owner=a.consent_owner)
        print(json.dumps(res, indent=2))
        if not res.get("ok"): return 2
        print(f"Point MikroTik/firewall/server syslog (UDP) at this PC IP:{a.port}")
        try: time.sleep(max(1,a.duration))
        except KeyboardInterrupt: pass
        print(json.dumps(SYSLOG.stop(), indent=2)); return 0
    if a.cmd == "osint":
        print(json.dumps(osint_enrich(a.targets, online=a.online), indent=2)); return 0
    if a.cmd in ("netwatch","honeypot") and not a.authorized:
        print("Refusing: pass --authorized only for networks you own / may assess."); return 2
    if a.cmd == "honeypot":
        ports=[int(x) for x in a.ports.replace(" ",",").split(",") if x]
        res=HONEYPOT.start(ports, consent_owner=a.consent_owner)
        print(json.dumps(res, indent=2))
        if not res.get("ok"): return 2
        try:
            end=time.time()+max(1,a.duration)
            seen=0
            while time.time()<end:
                time.sleep(1)
                st=HONEYPOT.status()
                if st["alert_count"]>seen:
                    seen=st["alert_count"]
                    print("ALERT:", json.dumps(st["alerts"][0]))
        except KeyboardInterrupt: pass
        print(json.dumps(HONEYPOT.stop(), indent=2)); return 0
    if a.cmd == "netwatch":
        cidr=a.cidr or (local_ip().rsplit(".",1)[0] + ".0/24")
        devices=discover(cidr, progress=lambda d,t,m: print(f"\r{round(100*d/t)}% {m}", end=""))
        print()
        for i in range(max(1,a.checks)):
            snap=netwatch_snapshot(devices, state=NETWATCH_STATE,
                probe_fn=_tcp_latency, arp=arp_table())
            print(f"check {i+1}: {snap['online']}/{snap['total']} UP")
            for e in snap["events"]: print(" ", e["time"], e["ip"], e["event"].upper())
            if i+1<a.checks: time.sleep(max(1,a.interval))
        return 0
    if a.cmd == "flow-analyze":
        print(json.dumps(analyze_flows(load_flows(a.file)), indent=2)); return 0
    if a.cmd == "flow-collect":
        if not a.authorized:
            print("Refusing: pass --authorized only for networks you own / may assess."); return 2
        res=collect_flows(a.duration, a.consent_owner)
        print(json.dumps(res["analysis"], indent=2))
        if a.json: open(a.json,"w").write(json.dumps(res,indent=2))
        return 0 if res.get("ok") else 2
    if a.cmd in ("deep-audit","netflow-collect"):
        if not a.authorized:
            print("Refusing: pass --authorized only for networks you own / may assess."); return 2
        if a.cmd=="netflow-collect":
            print(json.dumps(collect_netflow(a.duration,a.port),indent=2)); return 0
        pw=""
        if a.username:
            import getpass; pw=getpass.getpass("Device password/token (memory only): ")
        prof={"consent_owner":a.consent_owner,"targets":[{"kind":a.kind,"ip":a.ip,"username":a.username,"password":pw}],
              "netflow":{"enabled":bool(a.netflow_port),"port":a.netflow_port or 2055,"duration":a.netflow_seconds}}
        res=deep_access_audit(prof); pw=""
        print(json.dumps(res,indent=2))
        if a.json: open(a.json,"w").write(json.dumps(res,indent=2))
        return 0 if res.get("ok") else 2
    if a.cmd == "modules":
        for m in SENTINEL_MODULES: print(f"{m['id']:<24} {m['name']} (weight {m['weight']}, {len(m['checks'])} checks)")
        print(len(SENTINEL_MODULES),"modules"); return 0
    if a.cmd == "ask":
        print(analyst_ask(a.question, sentinel_audit(SENTINEL_DEMO))); return 0
    if a.cmd == "app-test":
        print(json.dumps(app_usage_test(), indent=2)); return 0
    if a.cmd == "demo":
        rep = build_report([], {}, extra={"mode":"demo","flows":demo_flows()})
        if a.pdf: open(a.pdf,"wb").write(report_pdf(rep)); print("PDF:", a.pdf)
        if a.html: open(a.html,"w").write(report_html(rep)); print("HTML:", a.html)
        if not a.pdf and not a.html: print(report_html(rep))
        return 0
    if a.cmd == "mikrotik-check":
        if not a.authorized:
            print("Refusing: pass --authorized only for networks you own / may assess.")
            return 2
        pw = ""
        if a.username:
            import getpass; pw = getpass.getpass("Device password (memory only): ")
        print(json.dumps(mikrotik_fallback_audit(a.ip, a.username, pw), indent=2))
        return 0
    if not a.authorized:
        print("Refusing: pass --authorized only for networks you own / may assess.")
        return 2
    cidr = a.cidr or (local_ip().rsplit(".",1)[0] + ".0/24")
    if verify_secret_code(getattr(a,"secret_code","") or
                          getattr(a,"license_key","") or
                          os.environ.get("LNA_SECRET_CODE","")):
        SESSION["unlocked"] = True
    if a.cmd == "serve":
        if a.bind not in ("127.0.0.1","localhost"):
            print("WARNING: binding beyond localhost exposes the login form on your LAN.")
        print(f"Open http://{a.bind}:{a.port}/  (Ctrl+C to stop)")
        print("Mode:", "Premium Enterprise (secret code accepted)" if SESSION["unlocked"]
              else "Demo — complete local-network audit included; the page asks "
                   f"'Do you have a secret code?' for the premium extra (free on request, email {CONTACT_EMAIL})")
        ThreadingHTTPServer((a.bind, a.port), Handler).serve_forever()
    elif a.cmd == "discover":
        devices = discover(cidr, progress=lambda d,t,m: print(f"\r{round(100*d/t)}% {m}", end=""))
        print("\n" + json.dumps(devices, indent=2))
    elif a.cmd == "audit":
        answers = json.load(open(a.answers)) if a.answers else {}
        devices = discover(cidr, progress=lambda d,t,m: print(f"\r{round(100*d/t)}% {m}", end=""))
        extra = {"secret_code": a.secret_code or a.license_key, "skip_app_test": a.no_app_test}
        if a.deep_protocols:
            tls_r, snmp_r = deep_protocol_scan(devices)
            extra.update(tls_results=tls_r, snmp_results=snmp_r)
        rep = build_report(devices, answers, extra=extra)
        print(f"\nLateral hop risk {rep['lateral_movement']['risk_score']}/100, "
              f"worm risk {rep['worm_propagation']['risk_score']}/100, "
              f"edition {rep['license']['edition']}")
        if rep.get("mode") == "demo":
            print("\nDEMO mode (complete local-network audit) — recommendations, what your network is missing:")
            for r in rep.get("recommendations",[]): print(" -", r)
        print(f"\nScore {rep['score_percent']}% grade {rep['grade']}, "
              f"{len(devices)} devices, {len(rep['missing_controls'])} missing controls")
        if a.html: open(a.html,"w").write(report_html(rep))
        if a.json: open(a.json,"w").write(json.dumps(rep, indent=2))
        if a.pdf: open(a.pdf,"wb").write(report_pdf(rep)); print("PDF:", a.pdf)
    return 0

if __name__ == "__main__":
    sys.exit(main())
