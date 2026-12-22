"""Live visibility add-ons for Local Network Auditor v6.

Packet table, NetWatch, OSINT enrichment and a consent-gated honeypot.
Metadata only: payload/message/call content is never stored. The honeypot
records connection metadata only and discards anything a visitor sends.
"""
import ipaddress, json, socket, threading, time, urllib.request
from datetime import datetime, timezone

SERVICE_BY_PORT = {21:"FTP",22:"SSH",23:"Telnet",53:"DNS",80:"HTTP",
 161:"SNMP",443:"HTTPS",445:"SMB",554:"RTSP",1723:"PPTP",3306:"MySQL",
 3389:"RDP",3478:"STUN/TURN",5060:"SIP",5432:"PostgreSQL",5900:"VNC",
 6379:"Redis",8080:"HTTP-alt",8291:"WinBox",8443:"HTTPS-alt",
 8728:"MikroTik API",8729:"MikroTik API-SSL",9100:"Printer",
 27017:"MongoDB",5985:"WinRM",5986:"WinRM-HTTPS"}

def _num(v, default=0):
    try: return float(v or default)
    except Exception: return default

def _iso(ts):
    try: return datetime.fromtimestamp(float(ts), timezone.utc).isoformat()
    except Exception: return ""

def packet_rows(flows, limit=1000, classify_fn=None):
    """Wireshark-style packet/flow rows from header metadata only.

    Each row: no, time, src, dst, proto, src_port, dst_port, len, app, info.
    Works with tshark/scapy per-packet rows, NetFlow/conntrack flows and
    netstat snapshots (len may be 0 when byte counts are unavailable).
    """
    rows = []
    items = sorted(flows or [], key=lambda f: _num(f.get("start", f.get("ts"))))
    t0 = _num(items[0].get("start", items[0].get("ts"))) if items else 0
    for i, f in enumerate(items[:max(1, int(limit or 1000))], 1):
        src = str(f.get("src") or f.get("src_ip") or "")
        dst = str(f.get("dst") or f.get("dst_ip") or "")
        sport = int(_num(f.get("src_port"))); dport = int(_num(f.get("dst_port")))
        proto = str(f.get("proto") or f.get("protocol") or "TCP").upper()
        host = str(f.get("host") or f.get("sni") or f.get("dns_name") or "")
        app = str(f.get("app") or (classify_fn(host, dst, dport, proto) if classify_fn else ""))
        length = int(_num(f.get("bytes", f.get("len", f.get("frame_len")))))
        packets = int(_num(f.get("packets", f.get("packet_count")), 1)) or 1
        service = SERVICE_BY_PORT.get(dport) or SERVICE_BY_PORT.get(sport) or ""
        info_bits = []
        if service: info_bits.append(service)
        if host: info_bits.append(host)
        elif app and app != "Other/unknown": info_bits.append(app)
        if f.get("dns_query"): info_bits.append("query " + str(f["dns_query"]))
        if f.get("tcp_flags"): info_bits.append("flags " + str(f["tcp_flags"]))
        if packets > 1: info_bits.append(f"{packets} packets aggregated")
        if not length: info_bits.append("length unavailable (netstat snapshot)")
        start = _num(f.get("start", f.get("ts")))
        rows.append({"no": i, "time": _iso(start) if start else "",
          "rel_s": round(start - t0, 3) if start else 0,
          "src": src, "dst": dst, "proto": proto,
          "src_port": sport, "dst_port": dport, "len": length,
          "packets": packets, "app": app, "host": host,
          "info": " · ".join(info_bits) or proto})
    return rows

def netwatch_snapshot(devices, state=None, probe_fn=None, arp=None, now=None):
    """NetWatch-style up/down monitor over already-discovered devices.

    state is a caller-owned dict kept between polls; transitions become
    events. probe_fn(ip, port)->latency_ms|None. ARP presence also counts
    as up (device may firewall TCP). No traffic content is read.
    """
    state = state if state is not None else {}
    now = time.time() if now is None else now
    arp = arp or {}
    nodes, events = [], []
    for d in devices or []:
        ip = str(d.get("ip", ""))
        if not ip: continue
        lat = None
        for port in (d.get("open_ports") or [80])[:4]:
            try: lat = probe_fn(ip, port) if probe_fn else None
            except Exception: lat = None
            if lat is not None: break
        online = lat is not None or ip in arp
        prev = state.get(ip)
        if prev is None:
            prev = {"ip": ip, "online": online, "since": now, "checks": 0,
                    "up_checks": 0, "transitions": 0, "last_change": now,
                    "first_seen": now}
            events.append({"time": _iso(now), "ip": ip,
              "event": "up" if online else "down", "detail": "first NetWatch check"})
        elif prev["online"] != online:
            prev["online"] = online; prev["since"] = now
            prev["last_change"] = now; prev["transitions"] += 1
            events.append({"time": _iso(now), "ip": ip,
              "event": "up" if online else "down",
              "detail": "device came back" if online else "device stopped responding"})
        prev["checks"] += 1
        if online: prev["up_checks"] += 1
        prev["latency_ms"] = lat; prev["last_check"] = now
        state[ip] = prev
        node = dict(d)
        node.update({"online": online, "latency_ms": lat,
          "status": "UP" if online else "DOWN",
          "since": _iso(prev["since"]), "checks": prev["checks"],
          "transitions": prev["transitions"],
          "uptime_pct": round(100 * prev["up_checks"] / max(1, prev["checks"]), 1),
          "in_arp": ip in arp})
        nodes.append(node)
    log = state.setdefault("_events", [])
    log.extend(events); del log[:-200]
    return {"generated": _iso(now), "nodes": nodes, "events": events,
      "event_log": list(reversed(log[-50:])),
      "online": sum(1 for n in nodes if n["online"]), "total": len(nodes),
      "note": "NetWatch: TCP response + ARP presence, polled from the audit PC. "
              "DOWN means not responding to the audit PC, not proof the device is off."}

def _is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local
                    or a.is_multicast or a.is_reserved or a.is_unspecified)
    except ValueError:
        return False

def _default_fetch(ip, timeout=5):
    req = urllib.request.Request(f"https://ipapi.co/{ip}/json/",
        headers={"User-Agent": "LocalNetworkAuditor/6.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))

def osint_enrich(targets, online=False, reverse_fn=None, resolve_fn=None,
                 fetch_fn=None, cache=None):
    """OSINT enrichment: reverse DNS always; ASN/org/country only when
    online=True (the public IP is sent to ipapi.co — opt-in in the UI).
    Private IPs are never sent anywhere."""
    reverse_fn = reverse_fn or (lambda ip: socket.gethostbyaddr(ip)[0])
    resolve_fn = resolve_fn or (lambda h: socket.gethostbyname(h))
    fetch_fn = fetch_fn or _default_fetch
    cache = cache if cache is not None else {}
    if isinstance(targets, str):
        targets = [t.strip() for t in targets.replace(",", " ").split() if t.strip()]
    out = []
    for target in list(targets or [])[:100]:
        row = {"target": str(target), "ip": "", "reverse_dns": "",
               "asn": "", "org": "", "isp": "", "country": "", "city": "",
               "scope": "", "source": "reverse-dns"}
        ip = str(target)
        try: ipaddress.ip_address(ip)
        except ValueError:
            try: ip = resolve_fn(ip)
            except Exception as e:
                row["error"] = f"DNS resolve failed ({type(e).__name__})"
                out.append(row); continue
        row["ip"] = ip
        row["scope"] = "public" if _is_public(ip) else "private/local"
        try: row["reverse_dns"] = reverse_fn(ip) or ""
        except Exception: row["reverse_dns"] = ""
        if online and _is_public(ip):
            if ip in cache:
                data = cache[ip]
            else:
                try: data = fetch_fn(ip) or {}
                except Exception as e:
                    data = {}; row["error"] = f"online lookup failed ({type(e).__name__})"
                cache[ip] = data
            row["asn"] = str(data.get("asn") or "")
            row["org"] = str(data.get("org") or "")
            row["isp"] = str(data.get("isp") or data.get("org") or "")
            row["country"] = str(data.get("country_name") or data.get("country") or "")
            row["city"] = str(data.get("city") or "")
            row["source"] = "reverse-dns + ipapi.co"
        elif online:
            row["note"] = "private IP — not sent to any public lookup"
        out.append(row)
    return {"results": out, "online": bool(online),
      "note": "Reverse DNS is local. ASN/org lookup is opt-in and sends only "
              "the public IP to ipapi.co; private IPs are never sent."}

HONEYPOT_SERVICES = {2222: ("SSH-like", b"SSH-2.0-OpenSSH_8.9\r\n"),
 2323: ("Telnet-like", b"\xff\xfb\x01login: "),
 8081: ("HTTP-like", b"HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\n"
                     b"Content-Length: 0\r\n\r\n"),
 33890: ("RDP-like", b""), 2121: ("FTP-like", b"220 FTP ready\r\n"),
 5901: ("VNC-like", b"RFB 003.008\n")}

class HoneypotManager:
    """Low-interaction honeypot on the audit PC itself (consent required).

    Listens on decoy ports, records who connected (IP/port/time/service),
    sends a small banner and closes. Anything sent by the visitor is
    discarded unread — no credentials or payload are stored.
    """
    def __init__(self):
        self._lock = threading.Lock(); self._sockets = []
        self.alerts = []; self.running = False; self.ports = []
        self.consent_owner = ""; self.started = ""; self.errors = []

    def start(self, ports=None, consent_owner="", bind="0.0.0.0"):
        if not consent_owner:
            return {"ok": False, "error": "consent required: name the owner "
                    "authorizing a honeypot on this PC"}
        ports = ports or [2222, 2323, 8081, 33890]
        try: ports = sorted({int(p) for p in ports})
        except Exception:
            return {"ok": False, "error": "ports must be numbers"}
        if not ports or len(ports) > 10 or any(p < 1024 or p > 65535 for p in ports):
            return {"ok": False, "error": "use 1-10 decoy ports between 1024 and 65535"}
        with self._lock:
            if self.running:
                return {"ok": True, "already_running": True, **self.status()}
            self.errors = []; opened = []
            for port in ports:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind((bind, port)); s.listen(16); s.settimeout(0.5)
                    opened.append((port, s))
                except OSError as e:
                    self.errors.append(f"port {port}: {e.strerror or e}")
            if not opened:
                return {"ok": False, "error": "no honeypot port could be opened",
                        "errors": self.errors}
            self._sockets = opened; self.ports = [p for p, _ in opened]
            self.running = True; self.consent_owner = consent_owner
            self.started = _iso(time.time())
            for port, s in opened:
                threading.Thread(target=self._accept_loop, args=(port, s),
                                 daemon=True).start()
            return {"ok": True, **self.status()}

    def _accept_loop(self, port, sock):
        service, banner = HONEYPOT_SERVICES.get(port, ("decoy", b""))
        while self.running:
            try: conn, addr = sock.accept()
            except socket.timeout: continue
            except OSError: break
            alert = {"time": _iso(time.time()), "src_ip": addr[0],
              "src_port": addr[1], "dst_port": port, "service": service,
              "severity": "high",
              "detail": f"Connection to honeypot {service} port {port} from "
                        f"{addr[0]} — nothing legitimate should use this port; "
                        "investigate the source device (scan, worm or misconfig)."}
            with self._lock:
                self.alerts.append(alert); del self.alerts[:-500]
            try:
                if banner: conn.sendall(banner)
            except OSError: pass
            finally:
                try: conn.close()  # visitor input is never read or stored
                except OSError: pass

    def stop(self):
        with self._lock:
            self.running = False
            for _, s in self._sockets:
                try: s.close()
                except OSError: pass
            self._sockets = []; self.ports = []
            return {"ok": True, **self.status()}

    def status(self):
        return {"running": self.running, "ports": list(self.ports),
          "consent_owner": self.consent_owner, "started": self.started,
          "alerts": list(reversed(self.alerts[-100:])),
          "alert_count": len(self.alerts), "errors": list(self.errors),
          "note": "Honeypot on this audit PC only. Connection metadata only; "
                  "visitor input/credentials are never read or stored. "
                  "Allow the ports in the PC firewall or LAN devices cannot reach them."}

HONEYPOT = HoneypotManager()
