"""SIEM / central logging auto-check: syslog listener on this PC.

Asks for: consent owner + UDP port (default 5514). The wizard starts
the listener, tells the auditor exactly what to point at it (MikroTik,
firewall, servers), and the auto-check then reads what actually
arrived: sources, facilities/severities, volume. Message bodies are
never stored — only source/app/severity metadata.
"""
import re, socket, threading
from datetime import datetime, timezone
from .base import result

GROUP = {
    "id": "siem", "title": "Central logging / SIEM — syslog listener",
    "asks": "Start the listener, then point MikroTik (System > Logging > "
            "Actions > remote), firewall and servers' syslog to this PC "
            "IP : port (UDP). Wait a minute, then Run auto-check — it "
            "reports which sources actually send logs.",
    "fields": [
        {"key": "port", "label": "Syslog UDP port", "default": "5514"},
        {"key": "expected_sources",
         "label": "Expected log sources (IPs, comma separated)"},
    ],
    "unlocks": ["logging", "siem.log-sources", "siem.correlation",
                "siem.retention", "firewall.logging"],
}

SEVERITIES = ["emerg", "alert", "crit", "err", "warning", "notice",
              "info", "debug"]


def parse_syslog(data, src_ip):
    """Metadata only: PRI -> facility/severity, app tag if present."""
    text = data[:512].decode("utf-8", "replace")
    pri, facility, severity = None, None, None
    m = re.match(r"<(\d{1,3})>", text)
    if m:
        pri = int(m.group(1))
        facility, severity = pri // 8, SEVERITIES[pri % 8]
        text = text[m.end():]
    app = ""
    m = re.search(r"\b([A-Za-z][\w\-]{1,30})(?:\[\d+\])?:", text)
    if m:
        app = m.group(1)
    return {"time": datetime.now(timezone.utc).isoformat(),
            "src_ip": src_ip, "facility": facility, "severity": severity,
            "app": app, "bytes": len(data)}


class SyslogListener:
    def __init__(self):
        self.sock = None
        self.thread = None
        self.events = []
        self.port = None
        self.started = None
        self.error = ""
        self._stop = threading.Event()

    def start(self, port=5514, consent_owner=""):
        if not consent_owner:
            return {"ok": False, "error": "consent owner required"}
        if self.sock:
            return self.status()
        try:
            port = int(port)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))
            s.settimeout(1)
        except (OSError, ValueError) as e:
            self.error = f"cannot listen UDP {port}: {e} (allow in PC firewall / use port >1024)"
            return {"ok": False, "error": self.error}
        self.sock, self.port = s, port
        self.events, self.error = [], ""
        self.started = datetime.now(timezone.utc).isoformat()
        self._stop.clear()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        return self.status()

    def _loop(self):
        while not self._stop.is_set() and self.sock:
            try:
                data, addr = self.sock.recvfrom(8192)
            except (socket.timeout, OSError):
                continue
            self.events.append(parse_syslog(data, addr[0]))
            self.events = self.events[-2000:]

    def stop(self):
        self._stop.set()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None
        return self.status()

    def status(self):
        sources = {}
        for e in self.events:
            s = sources.setdefault(e["src_ip"],
                                   {"count": 0, "apps": set(),
                                    "severities": set(), "last": e["time"]})
            s["count"] += 1
            if e["app"]:
                s["apps"].add(e["app"])
            if e["severity"]:
                s["severities"].add(e["severity"])
            s["last"] = e["time"]
        return {"ok": True, "running": bool(self.sock), "port": self.port,
                "started": self.started, "error": self.error,
                "total_events": len(self.events),
                "sources": {ip: {"count": s["count"],
                                 "apps": sorted(s["apps"])[:10],
                                 "severities": sorted(s["severities"]),
                                 "last": s["last"]}
                            for ip, s in sources.items()},
                "note": "Syslog metadata only — message bodies never stored. "
                        "Point MikroTik/firewall/server syslog (UDP) at this PC IP:port."}


SYSLOG = SyslogListener()


def collect(inputs, devices=None, listener=None):
    listener = listener or SYSLOG
    st = listener.status()
    expected = [t.strip() for t in
                re.split(r"[,\s;]+", inputs.get("expected_sources") or "")
                if t.strip()]
    findings, needs, answers, sentinel = [], [], {}, {}
    if not st["running"] and not st["total_events"]:
        return result("siem", GROUP["title"], "not_verified",
                      needs=[f"Start the syslog listener (UDP {inputs.get('port') or 5514}), "
                             "point MikroTik System>Logging>remote + firewall/server syslog "
                             "at this PC, wait ~1 minute, then Run auto-check."],
                      detail=st)
    sources = st["sources"]
    findings.append(f"Syslog listener UDP {st['port']}: {st['total_events']} events "
                    f"from {len(sources)} source(s) since {st['started']}.")
    for ip, s in sorted(sources.items()):
        findings.append(f"{ip}: {s['count']} events · apps {', '.join(s['apps']) or '?'} · "
                        f"severities {', '.join(s['severities']) or '?'} · last {s['last']}")
    missing = [ip for ip in expected if ip not in sources]
    if missing:
        findings.append("Expected but silent (no logs received): " + ", ".join(missing))
        needs.append("Enable remote syslog on silent sources and allow UDP "
                     f"{st['port']} in this PC's firewall.")
    if sources and not missing:
        answers["logging"] = "yes" if len(sources) >= 2 else "partial"
    elif sources:
        answers["logging"] = "partial"
    else:
        answers["logging"] = "no"
        needs.append("No syslog received yet — check source config + PC firewall, wait, re-run.")
    sentinel["siem.log-sources"] = {"yes": "pass", "partial": "partial",
                                    "no": "fail"}[answers["logging"]]
    sentinel["firewall.logging"] = sentinel["siem.log-sources"]
    sentinel["siem.correlation"] = "partial" if sources else "fail"
    sentinel["siem.retention"] = "not_verified"
    status = "checked" if sources and not missing else "partial"
    return result("siem", GROUP["title"], status, findings,
                  ["syslog sources"], needs, answers, sentinel, st)
