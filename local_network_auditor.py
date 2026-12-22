#!/usr/bin/env python3
"""Local Network Auditor v1.2.0 — authorized defensive LAN audit.

Discovers devices on your OWN private subnet, fingerprints routers /
firewalls / MikroTik by open ports and safe banners, optionally logs in
with credentials you type in the web UI (memory only, never stored or
logged) for READ-ONLY checks, shows live scan progress, and asks a
questionnaire for things that cannot be scanned (UPS, physical security,
backup policy...). CISA-aligned scoring. Python standard library only.

Safety: private/loopback targets only, --authorized required, no
exploitation, no credential guessing, no config changes.
"""
import argparse, base64, concurrent.futures, html, ipaddress, json, os
import re, socket, ssl, subprocess, sys, threading, time, urllib.request
import urllib.error
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.2.0"
PORTS = {21:"FTP",22:"SSH",23:"Telnet",53:"DNS",80:"HTTP",161:"SNMP",
 443:"HTTPS",445:"SMB",554:"RTSP/CCTV",1723:"PPTP",3306:"MySQL",
 3389:"RDP",5060:"SIP",5900:"VNC",7547:"TR-069",8000:"HTTP-alt",
 8080:"HTTP-alt",8291:"WinBox/MikroTik",8443:"HTTPS-alt",
 8728:"MikroTik API",8729:"MikroTik API-SSL",9100:"Printer",
 27017:"MongoDB",6379:"Redis",5432:"PostgreSQL"}
RISKY = {21:"FTP sends credentials in clear text",23:"Telnet is clear text — disable",
 161:"SNMP may expose device data (check community string)",
 445:"SMB exposed on LAN — patch + restrict",3389:"RDP exposed — put behind VPN+MFA",
 5900:"VNC exposed — restrict",7547:"TR-069 CPE management exposed",
 3306:"Database port reachable",5432:"Database port reachable",
 6379:"Redis reachable — must require auth",27017:"MongoDB reachable — must require auth",
 8291:"WinBox management reachable — restrict to admin VLAN",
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
]
SSH_ALLOWLIST = ["/system resource print","/system identity print",
 "/ip firewall filter print count-only","/ip service print",
 "/user print","/system package update print",
 "show version","show running-config | include hostname"]
MIKROTIK_REST = ["/rest/system/resource","/rest/system/identity",
 "/rest/ip/service","/rest/user","/rest/ip/firewall/filter",
 "/rest/system/package/update"]

def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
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

def probe(ip, port, timeout=0.6):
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
    if 9100 in ports: return "Printer", vendor
    if ports & {80,443,8080,8443} and ports & {53,7547}:
        return "Router / gateway (likely)", vendor
    if 445 in ports or 3389 in ports: return "Windows host/server", vendor
    if 22 in ports: return "Linux/SSH host", vendor
    if ports & {80,443,8080,8443}: return "Web-managed device", vendor
    return "Unknown device", vendor

def scan_host(ip, ports=None):
    ports = ports or sorted(PORTS)
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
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
    quick = [22,23,53,80,161,443,445,554,3389,7547,8080,8291,8443,8728,8729,9100]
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
                "login_candidate": bool(set(open_ports) & {22,80,443,8080,8291,8443,8728,8729})}
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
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
        return {"ok":False,"error":"SSH check needs optional paramiko "
                "(pip install paramiko). MikroTik REST check works without it."}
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

def build_report(devices, answers, extra=None):
    pct, grade, missing = score(answers)
    gw, dns = gateway_dns()
    return {"tool":"Local Network Auditor","version":VERSION,
      "generated":datetime.now(timezone.utc).isoformat(),
      "this_host":local_ip(),"gateway":gw,"dns":dns,
      "devices":devices,"score_percent":pct,"grade":grade,
      "missing_controls":missing,"answers":answers,"extra":extra or {}}

def report_html(rep):
    dev_rows = "".join(
      f"<tr><td>{html.escape(d['ip'])}</td><td>{html.escape(d['type'])}</td>"
      f"<td>{html.escape(d.get('mac',''))}</td>"
      f"<td>{', '.join(str(p) for p in d['open_ports'])}</td>"
      f"<td>{html.escape('; '.join(d.get('risks',[])))}</td></tr>"
      for d in rep["devices"]) or "<tr><td colspan=5>No devices found</td></tr>"
    miss = "".join(f"<li><b>{html.escape(m['title'])}</b> ({m['status']}) — "
                   f"{html.escape(m['fix'])} <i>[{html.escape(m['ref'])}]</i></li>"
                   for m in rep["missing_controls"])
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>Local Network Audit</title><style>body{{font-family:system-ui;margin:2rem}}
table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:.4rem}}</style></head>
<body><h1>Local Network Audit — {rep['score_percent']}% (Grade {rep['grade']})</h1>
<p>Generated {html.escape(rep['generated'])} · Gateway {html.escape(str(rep['gateway']))}
· DNS {html.escape(', '.join(rep['dns']))}</p>
<h2>Devices discovered ({len(rep['devices'])})</h2>
<table><tr><th>IP</th><th>Type</th><th>MAC</th><th>Open ports</th><th>Risks</th></tr>{dev_rows}</table>
<h2>What is missing (CISA-aligned)</h2><ul>{miss}</ul></body></html>"""

# ---------------- Web UI with live progress ----------------
JOBS = {}
PAGE = """<!doctype html><html><head><meta charset=utf-8>
<title>Local Network Auditor</title>
<style>body{font-family:system-ui;margin:2rem;max-width:900px}
.bar{height:22px;background:#eee;border-radius:6px;overflow:hidden}
.fill{height:100%;width:0;background:#16794c;transition:width .3s}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:.4rem}
input,select,button{padding:.45rem;margin:.2rem} .risk{color:#b00020}</style></head>
<body><h1>Local Network Auditor v__V__</h1>
<p>Authorized audit of <b>your own</b> network only. Credentials you type
are used once in memory for read-only checks — never stored or logged.</p>
<label>Subnet <input id=cidr value="__CIDR__" size=18></label>
<button onclick=start()>1. Scan network</button>
<div class=bar><div class=fill id=fill></div></div><p id=msg></p>
<div id=devices></div>
<h2>2. Things that cannot be scanned</h2><div id=quiz></div>
<button onclick=report()>3. Build report</button><div id=out></div>
<script>
let devices=[];
const CONTROLS=__CONTROLS__;
document.getElementById('quiz').innerHTML=CONTROLS.map(c=>
 `<p>${c[1]} <select id=q_${c[0]}><option>no</option><option>partial</option>
  <option>yes</option><option>na</option></select></p>`).join('');
async function start(){
 const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({cidr:document.getElementById('cidr').value})});
 const {job}=await r.json();
 const t=setInterval(async()=>{
  const s=await (await fetch('/api/progress?job='+job)).json();
  document.getElementById('fill').style.width=s.percent+'%';
  document.getElementById('msg').textContent=s.percent+'% — '+s.message;
  if(s.done){clearInterval(t);devices=s.devices||[];show();}
 },400);
}
function show(){
 document.getElementById('devices').innerHTML='<h2>Devices ('+devices.length+')</h2>'+
 '<table><tr><th>IP</th><th>Type</th><th>Ports</th><th>Risks</th><th>Login check (read-only)</th></tr>'+
 devices.map((d,i)=>`<tr><td>${d.ip}</td><td>${d.type}</td><td>${d.open_ports.join(', ')}</td>
 <td class=risk>${(d.risks||[]).join('; ')}</td>
 <td>${d.login_candidate?`<input id=u${i} placeholder=username size=10>
 <input id=p${i} type=password placeholder=password size=10>
 <button onclick=login(${i})>Check</button><div id=lr${i}></div>`:'—'}</td></tr>`).join('')+'</table>';
}
async function login(i){
 const d=devices[i];
 const r=await fetch('/api/login-check',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({ip:d.ip,type:d.type,
   username:document.getElementById('u'+i).value,
   password:document.getElementById('p'+i).value})});
 document.getElementById('p'+i).value='';
 const s=await r.json();
 document.getElementById('lr'+i).innerHTML=s.ok?s.findings.join('<br>'):('<span class=risk>'+s.error+'</span>');
}
async function report(){
 const answers={};CONTROLS.forEach(c=>answers[c[0]]=document.getElementById('q_'+c[0]).value);
 const r=await fetch('/api/report',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({devices,answers})});
 document.getElementById('out').innerHTML=await r.text();
}
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass  # never log requests (may carry credentials)
    def _send(self, body, ctype="application/json", code=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def _json(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
    def do_GET(self):
        if self.path == "/":
            ip = local_ip(); cidr = ip.rsplit(".",1)[0] + ".0/24"
            page = (PAGE.replace("__V__", VERSION).replace("__CIDR__", cidr)
                    .replace("__CONTROLS__", json.dumps([[c[0],c[1]] for c in CONTROLS])))
            self._send(page, "text/html; charset=utf-8")
        elif self.path.startswith("/api/progress"):
            job = self.path.split("job=")[-1]
            self._send(json.dumps(JOBS.get(job, {"percent":0,"message":"unknown job","done":True})))
        else:
            self._send('{"error":"not found"}', code=404)
    def do_POST(self):
        try:
            body = self._json()
            if self.path == "/api/scan":
                cidr = body.get("cidr","")
                net = ipaddress.ip_network(cidr, strict=False)
                if not (net.is_private or net.is_loopback):
                    return self._send(json.dumps({"error":"private networks only"}), code=400)
                job = str(int(time.time()*1000))
                JOBS[job] = {"percent":0,"message":"starting","done":False,"devices":[]}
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
            elif self.path == "/api/login-check":
                ip = body.get("ip","")
                if not is_private(ip):
                    return self._send(json.dumps({"ok":False,"error":"private IPs only"}), code=400)
                user, pw = body.get("username",""), body.get("password","")
                if "MikroTik" in body.get("type",""):
                    result = mikrotik_rest_check(ip, user, pw)
                    if not result["ok"]:
                        alt = ssh_check(ip, user, pw)
                        if alt["ok"]: result = alt
                else:
                    result = ssh_check(ip, user, pw)
                pw = None; body = None  # drop credential references
                self._send(json.dumps(result))
            elif self.path == "/api/report":
                rep = build_report(body.get("devices",[]), body.get("answers",{}))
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
        if name == "serve":
            p.add_argument("--bind", default="127.0.0.1"); p.add_argument("--port", type=int, default=8765)
        if name == "audit":
            p.add_argument("--answers", default=""); p.add_argument("--html", default="")
            p.add_argument("--json", default="")
    sub.add_parser("demo")
    a = ap.parse_args(argv)
    if a.cmd == "demo":
        print(report_html(build_report([], {}))); return 0
    if not a.authorized:
        print("Refusing: pass --authorized only for networks you own / may assess.")
        return 2
    cidr = a.cidr or (local_ip().rsplit(".",1)[0] + ".0/24")
    if a.cmd == "serve":
        if a.bind not in ("127.0.0.1","localhost"):
            print("WARNING: binding beyond localhost exposes the login form on your LAN.")
        print(f"Open http://{a.bind}:{a.port}/  (Ctrl+C to stop)")
        ThreadingHTTPServer((a.bind, a.port), Handler).serve_forever()
    elif a.cmd == "discover":
        devices = discover(cidr, progress=lambda d,t,m: print(f"\r{round(100*d/t)}% {m}", end=""))
        print("\n" + json.dumps(devices, indent=2))
    elif a.cmd == "audit":
        answers = json.load(open(a.answers)) if a.answers else {}
        devices = discover(cidr, progress=lambda d,t,m: print(f"\r{round(100*d/t)}% {m}", end=""))
        rep = build_report(devices, answers)
        print(f"\nScore {rep['score_percent']}% grade {rep['grade']}, "
              f"{len(devices)} devices, {len(rep['missing_controls'])} missing controls")
        if a.html: open(a.html,"w").write(report_html(rep))
        if a.json: open(a.json,"w").write(json.dumps(rep, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
