import json, pathlib, threading, unittest, urllib.request
from http.server import ThreadingHTTPServer
import local_network_auditor as m

class T(unittest.TestCase):
    def test_private_only(self):
        self.assertTrue(m.is_private("192.168.13.1"))
        self.assertFalse(m.is_private("8.8.8.8"))
    def test_private_paste_tolerant(self):
        # v8.2 regression: trailing space / URL / port used to be refused
        for v in [" 192.168.13.1 ", "https://192.168.13.1:443/",
                  "192.168.13.1:8729", "192.168.13.1/24", "১৯২.১৬৮.১৩.১"]:
            self.assertTrue(m.is_private(v), v)
            self.assertEqual(m.normalize_target_ip(v), "192.168.13.1")
        self.assertFalse(m.is_private(" https://8.8.8.8:443/ "))
        sec, flows, _ = m.mikrotik_deep_audit(
            " https://192.168.13.1:443/ ", "admin", "x",
            fetch=lambda url, u, pw: {"version": "7.x"})
        self.assertNotIn("Refused", " ".join(sec["findings"]))
        self.assertIn("192.168.13.1", sec["title"])
        with self.assertRaises(ValueError):
            m.discover("8.8.8.0/24")
    def test_fingerprint_mikrotik(self):
        kind, vendor = m.fingerprint([80,8291,8728])
        self.assertIn("MikroTik", kind); self.assertEqual(vendor, "MikroTik")
        kind, _ = m.fingerprint([554], mac="c8:d3:a3:00:00:01")
        self.assertIn("CCTV", kind)
    def test_score_and_missing(self):
        pct, grade, missing = m.score({"firewall":"yes","vlan":"no","ups_power":"na"})
        self.assertTrue(0 < pct < 100)
        self.assertIn("vlan", [x["id"] for x in missing])
        self.assertNotIn("ups_power", [x["id"] for x in missing])
    def test_discover_loopback_progress(self):
        seen = []
        devs = m.discover("127.0.0.0/30", progress=lambda d,t,msg: seen.append(d))
        self.assertIsInstance(devs, list); self.assertTrue(seen)
    def test_ssh_allowlist_readonly(self):
        for cmd in m.SSH_ALLOWLIST:
            self.assertNotRegex(cmd, r"(?i)\b(set|add|remove|delete|enable|disable)\b")
    def test_web_ui_progress_and_login_guard(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        page = urllib.request.urlopen(base + "/", timeout=5).read().decode()
        self.assertIn("Scan network", page); self.assertIn("fill", page)
        req = urllib.request.Request(base + "/api/login-check",
            data=json.dumps({"ip":"8.8.8.8","username":"x","password":"y"}).encode(),
            headers={"Content-Type":"application/json"})
        try:
            urllib.request.urlopen(req, timeout=5); self.fail("public IP accepted")
        except urllib.error.HTTPError as e:
            # v10.1: login-check is Demo (local network); public IP refused
            self.assertEqual(e.code, 400)
            self.assertIn("private IPs only", e.read().decode())
        srv.shutdown()
    def test_report_html(self):
        rep = m.build_report([{"ip":"192.168.1.1","type":"MikroTik router/firewall",
            "mac":"","open_ports":[8291],"risks":["x"]}], {})
        self.assertIn("192.168.1.1", m.report_html(rep))

if __name__ == "__main__":
    unittest.main()

class V2Tests(unittest.TestCase):
    DEVS=[{"ip":"192.168.1.10","type":"Windows host/server","mac":"","open_ports":[445,3389,5985],"risks":[]},
          {"ip":"192.168.1.11","type":"Windows host/server","mac":"","open_ports":[445,23,161],"risks":[]},
          {"ip":"192.168.1.1","type":"MikroTik router/firewall","mac":"","open_ports":[80,443,8291],"risks":[]}]
    def test_lateral_and_worm_high_when_flat(self):
        lat=m.lateral_movement_risk(self.DEVS,{})
        self.assertGreaterEqual(lat["risk_score"],50); self.assertEqual(len(lat["exposed_hosts"]),2)
        self.assertEqual(lat["hop_pairs_upper_bound"],2)
        worm=m.worm_propagation_risk(self.DEVS,{})
        self.assertGreaterEqual(worm["risk_score"],75); self.assertEqual(len(worm["smb_hosts"]),2)
        good={c[0]:"yes" for c in m.CONTROLS}
        self.assertLess(m.worm_propagation_risk([],good)["risk_score"],25)
    def test_protocol_findings(self):
        f=m.protocol_findings(self.DEVS,{},tls_results={"192.168.1.1":["TLSv1","TLSv1.2"]},
                              snmp_results={"192.168.1.11":True})
        text=" ".join(x["protocol"] for x in f)
        self.assertIn("Telnet",text); self.assertIn("Legacy TLS",text)
        self.assertIn("SNMP v1/v2c",text); self.assertIn("802.1X",text)
    def test_tls_and_snmp_refuse_public(self):
        self.assertEqual(m.check_tls_versions("8.8.8.8"),[])
        self.assertFalse(m.snmp_v2c_probe("8.8.8.8"))
    def test_endpoint_and_license(self):
        ep=m.endpoint_protection_local(); self.assertIn("detected",ep); self.assertIn("note",ep)
        self.assertEqual(m.check_license("")["edition"],"Demo")
        self.assertEqual(m.check_license("wrong-code")["mode"],"demo")
    def test_branded_html_and_pdf(self):
        rep=m.build_report(self.DEVS,{})
        page=m.report_html(rep)
        for needle in ["Infrizo IT Solutions","Lateral movement","Worm propagation",
                       "protocol findings","Remediation roadmap"]:
            self.assertIn(needle.lower(),page.lower())
        pdf=m.report_pdf(rep)
        self.assertTrue(pdf.startswith(b"%PDF-1.4")); self.assertIn(b"Infrizo",pdf)
        self.assertIn(b"%%EOF",pdf)
    def test_new_controls_present(self):
        ids={c[0] for c in m.CONTROLS}
        for needed in ["nac_8021x","smb_hardening","autorun_usb","laps_credguard",
                       "tls_modern","snmpv3","dnssec_doh","endpoint_coverage",
                       "host_firewall","segmentation_test"]:
            self.assertIn(needed,ids)

class V21MikroTikFallbackTests(unittest.TestCase):
    def _audit(self, open_ports, rest=None, ssh=None):
        return m.mikrotik_fallback_audit(
            "192.168.13.1", "admin", "secret", open_ports=open_ports,
            probe_fn=lambda ip, p: p in open_ports,
            rest_fn=rest or (lambda ip,u,p: {"ok":False,"error":"MikroTik REST not reachable (enable www/www-ssl service or use SSH)"}),
            ssh_fn=ssh or (lambda ip,u,p: {"ok":False,"error":"SSH check needs optional paramiko"}),
            telnet_fn=lambda ip: "MikroTik Login:",
            web_fn=lambda ip,s,p: {"reachable":True,"status":200,"title":"WebFig","server":"","login_page":True,"mikrotik_hint":True},
            banner_fn=lambda ip,p: "SSH-2.0-ROSSSH")
    def test_rest_unreachable_still_partial_audit(self):
        r = self._audit([8291,8728,8729,22,23,80])
        self.assertTrue(r["ok"]); self.assertTrue(r["partial"])
        text = " ".join(r["findings"] + r["checked"] + r["needs_enabling"])
        for needle in ["WinBox","api-ssl","plain api","Telnet","WebFig","www-ssl"]:
            self.assertIn(needle, text)
        self.assertTrue(any("Partial audit" in f for f in r["findings"]))
        self.assertNotIn("secret", json.dumps(r))
    def test_nothing_reachable_still_ok(self):
        r = self._audit([])
        self.assertTrue(r["ok"]); self.assertTrue(r["partial"])
        self.assertTrue(r["needs_enabling"]); self.assertTrue(r["checked"])
    def test_rest_success_not_partial(self):
        r = self._audit([443,8291], rest=lambda ip,u,p: {"ok":True,"findings":["MikroTik RouterOS 7.x"]})
        self.assertTrue(r["ok"]); self.assertFalse(r["partial"])
        self.assertIn("RouterOS", " ".join(r["findings"]))
    def test_public_ip_refused_but_not_fatal(self):
        r = m.mikrotik_fallback_audit("8.8.8.8", open_ports=[8291])
        self.assertTrue(r["ok"]); self.assertIn("Refused", " ".join(r["findings"]))
    def test_report_includes_partial_login_check(self):
        lc = self._audit([8291,23])
        rep = m.build_report([], {}, extra={"login_checks":[lc]})
        page = m.report_html(rep)
        self.assertIn("partial audit", page); self.assertIn("Needs enabling", page)
        self.assertIn(b"partial audit", m.report_pdf(rep))
    def test_handler_mikrotik_loopback_never_fails(self):
        m.SESSION["unlocked"]=True
        self.addCleanup(lambda: m.SESSION.update(unlocked=False,attempts=0,locked_until=0))
        srv = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.server_address[1]}/api/login-check",
                data=json.dumps({"ip":"127.0.0.1","type":"MikroTik router/firewall",
                                 "username":"admin","password":"x","open_ports":[]}).encode(),
                headers={"Content-Type":"application/json"})
            r = json.loads(urllib.request.urlopen(req, timeout=10).read())
            self.assertTrue(r["ok"]); self.assertTrue(r["partial"])
            self.assertTrue(r["needs_enabling"])
        finally:
            srv.shutdown()

class V3Tests(unittest.TestCase):
    DEVS=[{"ip":"192.168.13.1","type":"MikroTik router/firewall","category":"firewall","open_ports":[8291,443],"risks":[]},
          {"ip":"192.168.13.10","type":"Windows host/server","category":"endpoint","open_ports":[445],"risks":[]}]
    def test_app_usage_injected(self):
        r=m.app_usage_test(resolver=lambda h:"1.2.3.4",connector=lambda ip,p:42.0)
        self.assertTrue(all(x["reachable"] for x in r["results"]))
        self.assertEqual(r["results"][0]["quality"],"excellent")
        self.assertIn("no packet capture",r["note"])
        bad=m.app_usage_test(resolver=lambda h:(_ for _ in ()).throw(OSError()))
        self.assertFalse(bad["results"][0]["reachable"])
    def test_live_snapshot(self):
        s=m.live_snapshot(self.DEVS,probe_fn=lambda ip,p:5.0,arp={"192.168.13.1":"aa:bb"})
        self.assertEqual(s["online"],2); self.assertIn("Not packet capture",s["note"])
        self.assertEqual(s["by_category"]["firewall"],1)
    def test_missing_infra(self):
        out={x["category"]:x for x in m.missing_infrastructure(self.DEVS,{})}
        self.assertTrue(out["firewall"]["present"]); self.assertFalse(out["nas"]["present"])
        self.assertIn("NOT detected",out["switch"]["finding"])
    def test_generic_login_cctv_nas_switch(self):
        for kind,ports in [("CCTV camera/NVR",[554,80]),("NAS storage",[5001,445]),("Managed switch / network device",[22,443])]:
            r=m.generic_login_check("192.168.13.20",kind,"admin","secret",open_ports=ports,
                ssh_fn=lambda ip,u,p:{"ok":True,"findings":["read-only ok"]},
                web_fn=lambda ip,s,p:{"reachable":True,"status":200,"title":"Login","server":"","login_page":True},
                banner_fn=lambda ip,p:"SSH-2.0-test")
            self.assertTrue(r["ok"]); self.assertNotIn("secret",json.dumps(r))
    def test_fingerprint_nas_switch(self):
        self.assertIn("NAS",m.fingerprint([5001,445])[0])
        self.assertEqual(m.device_category("Firewall appliance"),"firewall")
    def test_report_v3_sections(self):
        rep=m.build_report(self.DEVS,{},extra={"app_usage":m.app_usage_test(resolver=lambda h:"1.1.1.1",connector=lambda i,p:10)})
        page=m.report_html(rep)
        for n in ["Infrastructure present","App usage test","WhatsApp","NOT detected"]:
            self.assertIn(n,page)
    def test_web_live_and_app_endpoints_exist(self):
        srv=ThreadingHTTPServer(("127.0.0.1",0),m.Handler)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        try:
            base=f"http://127.0.0.1:{srv.server_address[1]}"
            page=urllib.request.urlopen(base+"/",timeout=5).read().decode()
            for n in ["Live network view","App usage test","auto-refresh","Dashboard"]:
                self.assertIn(n,page)
            req=urllib.request.Request(base+"/api/live",data=json.dumps({"devices":self.DEVS}).encode(),headers={"Content-Type":"application/json"})
            s=json.loads(urllib.request.urlopen(req,timeout=10).read()); self.assertEqual(s["total"],2)
        finally: srv.shutdown()

class V31Tests(unittest.TestCase):
    def test_whatsapp_endpoints_and_https_fallback(self):
        hosts=dict(m.APP_ENDPOINTS)["WhatsApp"]
        self.assertIn("web.whatsapp.com",hosts); self.assertIn("mmg.whatsapp.net",hosts)
        def conn(ip,p): raise OSError("tcp filtered")
        r=m.app_usage_test(endpoints=[("WhatsApp",hosts)],
            resolver=lambda h:"1.2.3.4",connector=conn,https_fn=lambda h:55.0)
        row=r["results"][0]
        self.assertTrue(row["reachable"]); self.assertEqual(row["method"],"https-fallback")
        self.assertEqual(row["quality"],"excellent"); self.assertTrue(r["auto_run"])
    def test_app_any_endpoint_wins(self):
        def res(h):
            if h=="web.whatsapp.com": raise OSError()
            return "1.2.3.4"
        r=m.app_usage_test(endpoints=[("WhatsApp",["web.whatsapp.com","mmg.whatsapp.net"])],
            resolver=res,connector=lambda i,p:30.0,https_fn=lambda h:99.0)
        self.assertTrue(r["results"][0]["reachable"])
        self.assertEqual(r["results"][0]["host"],"mmg.whatsapp.net")
    def test_report_auto_runs_app_and_roadmap_partial(self):
        rep=m.build_report([],{},extra={
            "app_resolver":lambda h:"1.2.3.4",
            "app_connector":lambda i,p:25.0})
        self.assertTrue(rep["app_usage"]["auto_run"])
        self.assertTrue(all(x["reachable"] for x in rep["app_usage"]["results"]))
        self.assertEqual(rep["app_usage"]["results"][0]["app"],"WhatsApp")
        rm=rep["remediation_roadmap"]
        for k in ("7_days","30_days","90_days"): self.assertTrue(rm[k],k)
        page=m.report_html(rep)
        self.assertIn("Remediation roadmap",page); self.assertIn("7 days",page)
        self.assertIn("web.whatsapp.com",page); self.assertNotIn("Not run",page)
        pdf=m.report_pdf(rep); self.assertTrue(pdf.startswith(b"%PDF"))
    def test_roadmap_even_when_all_yes_and_app_blocked(self):
        answers={c[0]:"yes" for c in m.CONTROLS}
        rep=m.build_report([],answers,extra={
            "app_resolver":lambda h:(_ for _ in ()).throw(OSError()),
            "app_https_fn":lambda h:(_ for _ in ()).throw(OSError())})
        self.assertFalse(rep["app_usage"]["results"][0]["reachable"])
        rm=rep["remediation_roadmap"]
        for k in ("7_days","30_days","90_days"): self.assertTrue(rm[k],k)
        self.assertIn("WhatsApp", " ".join(rm["7_days"]))

class V35FlowTests(unittest.TestCase):
    def test_whatsapp_call_vs_message(self):
        a=m.analyze_flows(m.demo_flows())
        pats=[s["pattern"] for s in a["whatsapp_sessions"]]
        self.assertIn("voice/video call pattern",pats); self.assertIn("messaging pattern",pats)
        self.assertTrue(a["per_device"]); self.assertTrue(a["per_app"])
        self.assertIn("no contact/content",a["whatsapp_sessions"][0]["summary"])
    def test_anomaly_beacon_dns_exfil_scan(self):
        flows=m.demo_flows()
        flows.append({"src":"192.168.13.60","dst":"198.51.100.7","dst_port":443,"proto":"TCP","bytes":30000000,"bytes_out":29000000,"bytes_in":1000000,"start":0,"end":300})
        for port in range(20,40):
            flows.append({"src":"192.168.13.70","dst":"192.168.13.10","dst_port":port,"proto":"TCP","bytes":100,"start":port,"end":port})
        dns=["aGVsbG8td29ybGQtdGhpcy1pcy1hLWxvbmctdHVubmVs.example.com"]*6
        types={h["type"] for h in m.analyze_flows(flows,dns_queries=dns)["anomaly_hints"]}
        self.assertIn("beaconing-like regularity",types); self.assertIn("DNS tunneling indicators",types)
        self.assertIn("data-exfiltration shape",types); self.assertIn("internal port-scan pattern",types)
    def test_collect_requires_consent_and_netstat_parse(self):
        self.assertFalse(m.collect_flows(1,"")["ok"])
        flows=m.parse_netstat("TCP 192.168.13.45:51000 157.240.1.60:443 ESTABLISHED 1234\nUDP 192.168.13.45:50000 8.8.8.8:53 * 99")
        self.assertEqual(len(flows),2); self.assertEqual(flows[0]["dst_port"],443)
    def test_collect_netstat_fallback_mocked(self):
        class R: stdout="TCP 192.168.13.45:51000 157.240.1.60:443 ESTABLISHED 1"
        res=m.collect_flows(1,"Mehedi (owner)",runner=lambda c,t:R(),which=lambda x:"/bin/"+x if x=="netstat" else None)
        self.assertTrue(res["ok"]); self.assertIn("netstat",res["method"]); self.assertEqual(res["analysis"]["flows"],1)
    def test_report_includes_flow(self):
        rep=m.build_report([],{},extra={"skip_app_test":True,"flows":m.demo_flows()})
        page=m.report_html(rep); self.assertIn("Flow metadata",page); self.assertIn("WhatsApp voice/video call pattern",page)
        self.assertIn(b"Flow metadata",m.report_pdf(rep))

class V4DeepAccessTests(unittest.TestCase):
    def test_mikrotik_deep_conntrack_whatsapp_per_device(self):
        def fetch(url,user,pw,method="GET",data=None):
            if url.endswith("/rest/system/resource"): return {"version":"7.16","board-name":"hAP","cpu-load":"5","uptime":"1d"}
            if url.endswith("/rest/interface"): return [{"name":"ether1","running":"true"}]
            if url.endswith("/rest/ip/dhcp-server/lease"): return [{"address":"192.168.13.45","host-name":"phone"}]
            if url.endswith("/rest/ip/firewall/connection"): return [
              {"src-address":"192.168.13.45:50000","dst-address":"157.240.1.60:3478","protocol":"udp","orig-bytes":"2000000","repl-bytes":"2000000","orig-packets":"5000","repl-packets":"5000"},
              {"src-address":"192.168.13.50:51000","dst-address":"142.250.1.1:443","protocol":"tcp","orig-bytes":"100000","repl-bytes":"9000000"}]
            if url.endswith("/rest/ip/dns/cache"): return [{"name":"mmg.whatsapp.net","address":"157.240.1.60"}]
            if url.endswith("/rest/tool/torch"): return [{"src-address":"192.168.13.45","dst-address":"157.240.1.60","protocol":"udp","tx":"1000","rx":"1000"}]
            return []
        sec,flows,_=m.mikrotik_deep_audit("192.168.13.1","admin","secret",fetch=fetch)
        self.assertTrue(any("DHCP leases" in x for x in sec["findings"]))
        self.assertTrue(any("Torch" in x for x in sec["findings"]))
        a=m.analyze_flows(flows)
        self.assertIn("192.168.13.45",[d["name"] for d in a["per_device"]])
        self.assertIn("192.168.13.50",[d["name"] for d in a["per_device"]])
        self.assertTrue(a["whatsapp_sessions"])
    def test_deep_requires_consent_and_strips_creds(self):
        self.assertFalse(m.deep_access_audit({"targets":[]})["ok"])
        prof={"consent_owner":"Mehedi","targets":[{"kind":"endpoint","ip":"192.168.13.45","username":"u","password":"topsecret","open_ports":[445,3389,5986]}]}
        r=m.deep_access_audit(prof)
        self.assertTrue(r["ok"]); self.assertNotIn("topsecret",json.dumps(r))
        self.assertEqual(prof["targets"][0]["password"],"")
    def test_netflow_v5_parse(self):
        import struct,socket
        hdr=struct.pack("!HHIIIIBBH",5,1,0,0,0,0,0,0,0)
        rec=bytearray(48); rec[0:4]=socket.inet_aton("192.168.13.45"); rec[4:8]=socket.inet_aton("8.8.8.8")
        struct.pack_into("!II",rec,16,10,5000); struct.pack_into("!HH",rec,32,51000,53); rec[38]=17; rec=bytes(rec)
        flows,_=m.parse_netflow_packet(hdr+rec)
        self.assertEqual(len(flows),1); self.assertEqual(flows[0]["dst_port"],53); self.assertEqual(flows[0]["bytes"],5000)
    def test_netflow_v9_template_parse(self):
        import struct,socket
        fields=[(8,4),(12,4),(7,2),(11,2),(4,1),(1,4),(2,4)]
        tmpl=struct.pack("!HH",256,len(fields))+b"".join(struct.pack("!HH",a,b) for a,b in fields)
        tset=struct.pack("!HH",0,len(tmpl)+4)+tmpl
        rec=socket.inet_aton("192.168.13.45")+socket.inet_aton("157.240.1.60")+struct.pack("!HHBI I",50000,3478,17,4000000,8000).replace(b" ",b"")
        dset=struct.pack("!HH",256,len(rec)+4)+rec
        hdr=struct.pack("!HHIIII",9,2,0,0,0,1)
        flows,_=m.parse_netflow_packet(hdr+tset+dset)
        self.assertEqual(len(flows),1); self.assertEqual(flows[0]["proto"],"UDP"); self.assertEqual(flows[0]["bytes"],4000000)
    def test_vendor_apis_mocked(self):
        sec,_=m.fortigate_deep_audit("192.168.13.1","a","b",fetch=lambda u,x,y,t="": {"results":[1,2]})
        self.assertTrue(sec["checked"])
        sec,_=m.pfsense_deep_audit("192.168.13.1","a","b",fetch=lambda u,x,y,t="": {"data":[]})
        self.assertTrue(sec["checked"])
        sec,flows=m.ubiquiti_deep_audit("192.168.13.2","a","b",fetch=lambda u,x,y: {"data":[{"ip":"192.168.13.45","tx_bytes":1000,"rx_bytes":2000}]})
        self.assertTrue(flows)
    def test_first_screen_and_report_deep(self):
        self.assertIn("STEP 1",m.PAGE); self.assertIn("Network access (MikroTik",m.PAGE)
        deep=m.deep_access_audit({"consent_owner":"Mehedi","targets":[{"kind":"endpoint","ip":"192.168.13.45","open_ports":[5986]}]})
        rep=m.build_report([],{},extra={"skip_app_test":True,"deep_access":deep})
        self.assertIn("Full-access deep audit",m.report_html(rep))
        self.assertIn(b"Full-access deep audit",m.report_pdf(rep))


class V41RouterOSAPITests(unittest.TestCase):
    def test_len_codec(self):
        for n in (0,5,127,128,300,16383,16384,100000):
            enc=m._ros_encode_len(n)
            class S:
                def __init__(s,d): s.d=d; s.i=0
                def recv(s,k):
                    r=s.d[s.i:s.i+k]; s.i+=len(r); return r
            self.assertEqual(m._ros_decode_len(S(enc)),n)
    def _fake(self, enabled):
        class FakeAPI:
            def __init__(s): s.sets=[]
            def login(s): return True
            def close(s): pass
            def command(s,cmd,attrs=None):
                if cmd=="/ip/service/set": s.sets.append(attrs); enabled.append(attrs); return []
                data={"/system/resource/print":[{"version":"7.16","board-name":"hAP","cpu-load":"3","uptime":"1d"}],
                 "/ip/service/print":[{"name":"www-ssl","disabled":"true",".id":"*5"},{"name":"api-ssl","disabled":"false",".id":"*6"}],
                 "/ip/firewall/connection/print":[{"src-address":"192.168.13.41:51000","dst-address":"142.250.1.1:443","protocol":"tcp","orig-bytes":"1000","repl-bytes":"5000","orig-packets":"10","repl-packets":"12"}],
                 "/ip/dhcp-server/lease/print":[{"address":"192.168.13.41","host-name":"phone"}],
                 "/ip/firewall/filter/print":[{"chain":"input"}]}
                return data.get(cmd,[])
        return lambda ip,u,p,port: FakeAPI()
    def test_api_audit_flows_and_no_write_without_confirm(self):
        enabled=[]; sec,flows,data=m.mikrotik_api_audit("192.168.13.1","admin","x",enable_wwwssl=False,api_factory=self._fake(enabled))
        self.assertTrue(flows); self.assertEqual(flows[0]["bytes"],6000); self.assertEqual(enabled,[])
        self.assertTrue(any("www-ssl is disabled" in x for x in sec["needs_enabling"]))
    def test_enable_wwwssl_only_when_confirmed(self):
        enabled=[]; sec,flows,data=m.mikrotik_api_audit("192.168.13.1","admin","x",enable_wwwssl=True,api_factory=self._fake(enabled))
        self.assertEqual(len(enabled),1); self.assertIn("=.id=*5",enabled[0])
    def test_deep_audit_rest_fail_falls_back_to_api(self):
        enabled=[]
        def fetch(url,u,p,**k): raise OSError("rest off")
        sec,flows,data=m.mikrotik_deep_audit("192.168.13.1","admin","x",fetch=fetch,api_factory=self._fake(enabled),
            ssh_fn=lambda ip,u,p: {"ok":False,"error":"no ssh"})
        self.assertTrue(flows); self.assertTrue(any("API-SSL" in x for x in sec["checked"]))

class SentinelModules(unittest.TestCase):
    def test_28_modules_separate_files(self):
        import auditor_modules, pathlib
        self.assertEqual(len(m.SENTINEL_MODULES), 28)
        files = [f for f in pathlib.Path(auditor_modules.__file__).parent.glob("*.py")
                 if f.name not in ("__init__.py", "base.py")]
        self.assertEqual(len(files), 28)
    def test_report_includes_sentinel(self):
        rep = m.build_report([], {}, extra={"skip_app_test": True,
            "sentinel_answers": {"cctv.cctv-vlan": "fail"}})
        sen = rep["sentinel"]
        self.assertEqual(len(sen["modules"]), 28)
        self.assertTrue(any(f["module"] == "cctv" and f["status"] == "FAIL"
                            for f in sen["findings"]))
        self.assertIn("Enterprise modules (Sentinel 2027)", m.report_html(rep))
        self.assertTrue(m.report_pdf(rep).startswith(b"%PDF"))
    def test_unverified_never_safe_and_analyst(self):
        sen = m.sentinel_section([], {}, {})
        self.assertEqual(sen["audit_coverage"], 0)
        self.assertIn("CCTV", m.analyst_ask("CCTV?", sen))

class V51Tests(unittest.TestCase):
    def test_no_ai_panel_professional_design_guide(self):
        srv=ThreadingHTTPServer(("127.0.0.1",0),m.Handler)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        try:
            base=f"http://127.0.0.1:{srv.server_address[1]}"
            page=urllib.request.urlopen(base+"/",timeout=5).read().decode()
            self.assertNotIn("<h2>AI Security Analyst",page); self.assertNotIn("askq",page)
            for n in ["scanbtn","Starting scan","Scan failed","WinBox","IP &gt; Services",
                      "Traffic Flow","Copy terminal commands","Install paramiko","Infrizo"]:
                self.assertIn(n,page)
            # scan API: plain IP auto /24 handled server-side validation path + invalid rejected
            req=urllib.request.Request(base+"/api/scan",data=json.dumps({"cidr":"not-a-subnet"}).encode(),
                headers={"Content-Type":"application/json"})
            try:
                urllib.request.urlopen(req,timeout=5); self.fail("invalid cidr accepted")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code,400); self.assertIn("invalid subnet",e.read().decode())
            req=urllib.request.Request(base+"/api/scan",data=json.dumps({"cidr":"127.0.0.0/30"}).encode(),
                headers={"Content-Type":"application/json"})
            job=json.loads(urllib.request.urlopen(req,timeout=5).read())["job"]
            import time as _t
            for _ in range(50):
                st=json.loads(urllib.request.urlopen(base+"/api/progress?job="+job,timeout=5).read())
                if st["done"]: break
                _t.sleep(0.2)
            self.assertTrue(st["done"]); self.assertEqual(st["percent"],100)
        finally: srv.shutdown()
    def test_mikrotik_guide_and_ssh_fallback(self):
        g=m.mikrotik_enable_guide("192.168.13.1","192.168.13.41")
        text=" ".join(g["steps"])
        for n in ["WinBox","www-ssl","api-ssl","192.168.13.41/32","Traffic Flow","2055"]:
            self.assertIn(n,text)
        sec,flows,_=m.mikrotik_deep_audit("192.168.13.1","admin","x",
            fetch=lambda *a,**k: (_ for _ in ()).throw(OSError()),
            api_factory=lambda *a,**k: (_ for _ in ()).throw(ConnectionRefusedError()),
            ssh_fn=lambda ip,u,p:{"ok":False,"error":"no ssh"})
        self.assertTrue(any("WinBox" in x for x in sec["needs_enabling"]))
        r=m._ssh_via_system("192.168.13.1","admin","x")
        self.assertIn("ok",r)  # plink/ssh/paramiko hint, never raises
        self.assertEqual(m.VERSION,"11.0.0")


class V6LiveTests(unittest.TestCase):
    def test_packet_rows_wireshark_style(self):
        rows=m.packet_rows(m.demo_flows(),classify_fn=m.classify_app)
        self.assertTrue(rows)
        r=rows[0]
        for k in ["no","time","src","dst","proto","src_port","dst_port","len","app","info"]:
            self.assertIn(k,r)
        self.assertTrue(any(x["app"]=="WhatsApp" for x in rows))
        a=m.analyze_flows(m.demo_flows())
        self.assertEqual(a["packet_count"],len(rows))
        self.assertIn("Packet table",m.report_html(m.build_report([],{},extra={"skip_app_test":True,"flows":m.demo_flows()})))
    def test_netwatch_transitions(self):
        state={}; devs=[{"ip":"192.168.13.45","type":"host","open_ports":[445]}]
        s1=m.netwatch_snapshot(devs,state=state,probe_fn=lambda ip,p:3.0,arp={},now=1000)
        self.assertEqual(s1["online"],1); self.assertEqual(s1["events"][0]["event"],"up")
        s2=m.netwatch_snapshot(devs,state=state,probe_fn=lambda ip,p:None,arp={},now=1010)
        self.assertEqual(s2["online"],0); self.assertEqual(s2["events"][0]["event"],"down")
        self.assertEqual(s2["nodes"][0]["transitions"],1)
        self.assertEqual(s2["nodes"][0]["uptime_pct"],50.0)
        s3=m.netwatch_snapshot(devs,state=state,probe_fn=lambda ip,p:None,
            arp={"192.168.13.45":"aa:bb"},now=1020)
        self.assertEqual(s3["online"],1)  # ARP presence counts as up
    def test_osint_offline_and_online_optin(self):
        r=m.osint_enrich(["192.168.13.1","8.8.8.8"],online=False,
            reverse_fn=lambda ip:"host.local")
        self.assertEqual(r["results"][0]["scope"],"private/local")
        self.assertEqual(r["results"][1]["asn"],"")  # no online lookup by default
        calls=[]
        def fetch(ip):
            calls.append(ip)
            return {"asn":"AS15169","org":"Google LLC","country_name":"United States","city":"Mountain View"}
        r2=m.osint_enrich(["192.168.13.1","8.8.8.8"],online=True,
            reverse_fn=lambda ip:"dns.google",fetch_fn=fetch)
        self.assertEqual(calls,["8.8.8.8"])  # private IP never sent
        self.assertEqual(r2["results"][1]["asn"],"AS15169")
        self.assertEqual(r2["results"][1]["org"],"Google LLC")
    def test_honeypot_alert_and_consent(self):
        from auditor_live import HoneypotManager
        hp=HoneypotManager()
        self.assertFalse(hp.start([2222],consent_owner="")["ok"])
        self.assertFalse(hp.start([80],consent_owner="Mehedi")["ok"])  # privileged port refused
        res=hp.start([0+22222],consent_owner="Mehedi",bind="127.0.0.1")
        self.assertTrue(res["ok"],res)
        try:
            import socket as _s, time as _t
            with _s.create_connection(("127.0.0.1",22222),timeout=3) as c:
                c.sendall(b"should-not-be-stored")
            for _ in range(30):
                if hp.status()["alert_count"]: break
                _t.sleep(0.1)
            st=hp.status()
            self.assertEqual(st["alert_count"],1)
            self.assertEqual(st["alerts"][0]["src_ip"],"127.0.0.1")
            self.assertNotIn("should-not-be-stored",str(st))
        finally:
            hp.stop()
        self.assertFalse(hp.status()["running"])
    def test_v6_ui_auto_live_packet_netwatch_osint_honeypot(self):
        m.SESSION["unlocked"]=True  # premium enterprise (secret-code gate)
        self.addCleanup(lambda: m.SESSION.update(unlocked=False,attempts=0,locked_until=0))
        srv=ThreadingHTTPServer(("127.0.0.1",0),m.Handler)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        try:
            base=f"http://127.0.0.1:{srv.server_address[1]}"
            page=urllib.request.urlopen(base+"/",timeout=5).read().decode()
            for n in ["Live network view + NetWatch","Packet table","Capture packets",
                      "OSINT enrichment","Honeypot","auto-refresh 10s","pktfilter",
                      "live();netwatch();liveTimer()","renderPackets","honeypotStart"]:
                self.assertIn(n,page)
            def post(path,obj):
                req=urllib.request.Request(base+path,data=json.dumps(obj).encode(),
                    headers={"Content-Type":"application/json"})
                return json.loads(urllib.request.urlopen(req,timeout=10).read())
            nw=post("/api/netwatch",{"devices":[{"ip":"127.0.0.1","type":"host","open_ports":[9]}],"reset":True})
            self.assertIn("event_log",nw)
            osi=post("/api/osint",{"targets":"127.0.0.1","online":False})
            self.assertEqual(osi["results"][0]["scope"],"private/local")
            demo=post("/api/flow-demo",{})
            self.assertTrue(demo["analysis"]["packet_table"])
            hp=post("/api/honeypot/status",{})
            self.assertIn("alert_count",hp)
        finally: srv.shutdown()


class V7WizardTests(unittest.TestCase):
    def test_step_wizard_one_by_one_report_last(self):
        page=m.PAGE
        for n in ["stepper","goStep","renderQuestion","answerQ","QUESTIONS","qone",
                  "STEP 1 — Network access","STEP 2 — Scan network",
                  "STEP 3 — Live network view","STEP 4 — Premium inputs for auto-check",
                  "STEP 5 — Final report","Skip rest","radar","stepIn","qIn",
                  "prefers-reduced-motion","All questions at once"]:
            self.assertIn(n,page)
        # order: access -> scan -> live -> questions -> report
        idx=[page.index(x) for x in ["id=step1","id=step2","id=step3","id=step4","id=step5"]]
        self.assertEqual(idx,sorted(idx))
        # all v6 features still present inside the wizard
        for n in ["Packet table","OSINT enrichment","Honeypot","App usage test",
                  "deepaudit()","flowcollect()","honeypotStart","report()"]:
            self.assertIn(n,page)
        self.assertEqual(m.VERSION,"11.0.0")


class V8AutoCheckTests(unittest.TestCase):
    def test_input_groups_ask_everything(self):
        self.assertEqual([g["id"] for g in m.INPUT_GROUPS],
                         ["endpoint","identity","siem","cctv","backup","wifi"])
        for g in m.INPUT_GROUPS:
            self.assertTrue(g["fields"] and g["unlocks"] and g["asks"])
        page=m.PAGE
        for n in ["STEP 4 — Premium inputs for auto-check","runAutoChecks","renderGate",
                  "Report locked","Skip this group","syslogStart","fillTargets",
                  "auto_checks","require_gate","Remaining questions"]:
            self.assertIn(n,page)
    def test_gate_skip_all_and_secret_stripping(self):
        r=m.run_auto_checks({"endpoint":{"password":"hunter2-secret"}},
                            [], skip=["endpoint","identity","siem","cctv","backup","wifi"])
        self.assertTrue(r["gate_complete"])
        self.assertNotIn("hunter2-secret", json.dumps(r))
        rep=m.build_report([], {"edr":"no"}, extra={
            "skip_app_test":True,
            "auto_checks":{"gate_complete":True,"groups":[],"groups_done":[],
                           "groups_total":6,"answers":{"edr":"yes"},
                           "sentinel_answers":{"endpoint.av":"pass"},
                           "auto_verified_controls":["edr"],
                           "auto_verified_sentinel":["endpoint.av"]},
            "password":"hunter2-secret"})
        self.assertEqual(rep["answers"]["edr"],"yes")  # auto evidence wins
        self.assertNotIn("hunter2-secret", json.dumps(rep))
        self.assertIn("Auto-check inputs", m.report_html(rep))
        self.assertTrue(m.report_pdf(rep).startswith(b"%PDF"))
    def test_endpoint_winrm_and_ssh_mocks(self):
        from auditor_collectors import endpoint
        def http_fn(url, method="GET", headers=None, data=None, timeout=8, insecure=False):
            body=(data or b"").decode()
            if "AntiVirusProduct" in body:
                return 200,{},"<x><displayName>Windows Defender</displayName></x>"
            if "Win32_OperatingSystem" in body:
                return 200,{},"<x><Caption>Windows 11 Pro</Caption></x>"
            if "MSFT_NetFirewallProfile" in body:
                return 200,{},"<x><Enabled>true</Enabled><Enabled>true</Enabled></x>"
            if "EncryptableVolume" in body:
                return 200,{},"<x><ProtectionStatus>1</ProtectionStatus></x>"
            return 404,{},""
        # force WinRM path without real sockets
        orig=endpoint.tcp_open; endpoint.tcp_open=lambda *a,**k: True
        try:
            r=endpoint.collect({"targets":"192.168.13.50","username":"admin",
                                "password":"x"}, http_fn=http_fn)
        finally: endpoint.tcp_open=orig
        self.assertEqual(r["answers"]["edr"],"yes")
        self.assertEqual(r["sentinel_answers"]["endpoint.av"],"pass")
        def ssh_fn(ip,u,p,cmds):
            return {cmds[0]:"PRETTY_NAME=Ubuntu 24.04",cmds[1]:"clamd running",
                    cmds[2]:"Status: active",cmds[3]:"sda crypt"}
        r2=endpoint.collect({"targets":"192.168.13.51","username":"admin",
                             "password":"x"}, ssh_fn=ssh_fn)
        # WinRM unreachable in sandbox -> SSH evidence used
        self.assertIn(r2["status"],("checked","partial"))
    def test_identity_email_m365_ad_mocks(self):
        from auditor_collectors import identity
        def http_fn(url, method="GET", headers=None, data=None, timeout=8, insecure=False):
            if "dns-query" in url:
                if "_dmarc" in url: txt="v=DMARC1; p=quarantine"
                elif "_domainkey" in url: txt="v=DKIM1; p=abc"
                else: txt="v=spf1 include:_spf.google.com ~all"
                return 200,{},json.dumps({"Answer":[{"type":16,"data":'"'+txt+'"'}]})
            if "oauth2" in url:
                return 200,{},json.dumps({"access_token":"t"})
            if "conditionalAccess" in url:
                return 200,{},json.dumps({"value":[{"state":"enabled",
                    "grantControls":{"builtInControls":["mfa"]}}]})
            if "userRegistrationDetails" in url:
                return 200,{},json.dumps({"value":[{"isMfaRegistered":True}]})
            if "/users" in url:
                return 200,{},json.dumps({"value":[{"accountEnabled":True}]})
            return 404,{},""
        r=identity.collect({"domain":"example.com","m365_tenant":"t",
                            "m365_client":"c","m365_secret":"s"}, http_fn=http_fn)
        self.assertEqual(r["answers"]["email_auth"],"yes")
        self.assertEqual(r["answers"]["mfa"],"yes")
        s=identity.ad_summary([
            {"name":"old","disabled":False,"inactive_days":200,"privileged":True},
            {"name":"ok","disabled":False,"inactive_days":1,"privileged":False}])
        self.assertEqual(s["inactive_90d"],["old"])
    def test_siem_syslog_listener_loopback(self):
        import socket, time
        from auditor_collectors.siem import SyslogListener, collect
        lis=SyslogListener()
        st=lis.start(0 if False else 15514, consent_owner="Mehedi")
        self.assertTrue(st["running"])
        try:
            try:
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                    s.sendto(b"<134>Jan  1 00:00:00 gw firewall: accepted",
                             ("127.0.0.1",15514))
            except OSError:
                # sandbox may block UDP send; feed the listener directly
                from auditor_collectors.siem import parse_syslog
                lis.events.append(parse_syslog(
                    b"<134>Jan  1 00:00:00 gw firewall: accepted","127.0.0.1"))
            for _ in range(20):
                if lis.status()["total_events"]: break
                time.sleep(0.1)
            r=collect({"port":"15514","expected_sources":"127.0.0.1"},
                      listener=lis)
            self.assertEqual(r["answers"]["logging"],"partial")
            self.assertIn("127.0.0.1", r["detail"]["sources"])
            self.assertNotIn("accepted", json.dumps(r))  # body never stored
        finally: lis.stop()
    def test_cctv_backup_wifi_mocks(self):
        from auditor_collectors import cctv, backup_nas, wifi
        def cctv_http(url, method="GET", headers=None, data=None, timeout=8, insecure=False):
            if not (headers or {}).get("Authorization"):
                return 401,{"WWW-Authenticate":'Digest realm="cam", nonce="abc", qop="auth"'},""
            return 200,{},"<DeviceInfo><deviceName>Gate</deviceName><model>DS-2CD</model><firmwareVersion>V5.7</firmwareVersion></DeviceInfo>"
        r=cctv.collect({"targets":"192.168.13.60","username":"admin",
                        "password":"Str0ng!","user_subnet":"192.168.13.0/24"},
                       http_fn=cctv_http)
        self.assertEqual(r["sentinel_answers"]["cctv.cctv-vlan"],"fail")
        self.assertTrue(any("V5.7" in f for f in r["findings"]))
        def nas_http(url, method="GET", headers=None, data=None, timeout=8, insecure=False):
            if "SYNO.API.Auth" in url and "login" in url:
                return 200,{},json.dumps({"data":{"sid":"x"}})
            if "SYNO.Core.System" in url:
                return 200,{},json.dumps({"data":{"model":"DS923+","firmware_ver":"DSM 7.2"}})
            if "SYNO.Core.Share" in url:
                return 200,{},json.dumps({"data":{"shares":[{"name":"backup"}]}})
            return 200,{},json.dumps({"data":{}})
        def ssh_fn(ip,u,p,cmds):
            return {c:"snapshot list ok Jan 2 backup" for c in cmds}
        r2=backup_nas.collect({"host":"192.168.13.70","username":"admin",
                               "password":"x","backup_path":"/volume1/backup"},
                              http_fn=nas_http, ssh_fn=ssh_fn)
        self.assertEqual(r2["sentinel_answers"]["backup-dr.immutable"],"pass")
        def wifi_http(url, method="GET", headers=None, data=None, timeout=8, insecure=False):
            if url.endswith("/api/login"): return 200,{},"{}"
            if "wlanconf" in url:
                return 200,{},json.dumps({"data":[
                    {"name":"Office","security":"wpapsk","wpa_mode":"wpa3","enabled":True},
                    {"name":"Guest","security":"wpapsk","wpa_mode":"wpa2","is_guest":True,"enabled":True}]})
            return 200,{},json.dumps({"data":[{"name":"AP1","model":"U6","version":"6.6","upgradeable":False}]})
        r3=wifi.collect({"host":"192.168.13.80","username":"admin","password":"x"},
                        http_fn=wifi_http)
        self.assertEqual(r3["answers"]["wifi"],"yes")
        self.assertEqual(r3["answers"]["guest_wifi"],"yes")
    def test_auto_check_api_and_report_gate(self):
        m.SESSION["unlocked"]=True
        self.addCleanup(lambda: m.SESSION.update(unlocked=False,attempts=0,locked_until=0))
        srv=ThreadingHTTPServer(("127.0.0.1",0),m.Handler)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        try:
            base=f"http://127.0.0.1:{srv.server_address[1]}"
            groups=json.loads(urllib.request.urlopen(base+"/api/input-groups",timeout=10).read())
            self.assertEqual(groups["count"],6)
            def post(path,obj):
                req=urllib.request.Request(base+path,method="POST",
                    data=json.dumps(obj).encode(),
                    headers={"Content-Type":"application/json"})
                try:
                    return 200,urllib.request.urlopen(req,timeout=15).read().decode()
                except urllib.error.HTTPError as e:
                    return e.code,e.read().decode()
            code,body=post("/api/report",{"devices":[],"answers":{},
                                          "require_gate":True,"auto_checks":None})
            self.assertEqual(code,400); self.assertIn("gate",body)
            code,body=post("/api/auto-check",{"inputs":{},"devices":[],
                "skip":["endpoint","identity","siem","cctv","backup","wifi"]})
            self.assertEqual(code,200)
            self.assertTrue(json.loads(body)["gate_complete"])
        finally: srv.shutdown()


class V81GuideTests(unittest.TestCase):
    def test_every_group_has_english_step_guide(self):
        self.assertEqual(m.GUIDE_ORDER,
            ["mikrotik","endpoint","identity","siem","cctv","backup","wifi"])
        for gid in m.GUIDE_ORDER:
            g=m.GUIDES[gid]
            for k in ["title","title_en","why","who","time","sections",
                      "fill","verify","trouble","safety"]:
                self.assertTrue(g[k], (gid,k))
            self.assertTrue(all(sec["steps"] for sec in g["sections"]))
            text=m.guide_text(gid)
            self.assertIn("Why:",text); self.assertIn("Verify:",text)
            self.assertIn("Troubleshooting:",text)
            self.assertFalse(any("\u0980"<=c<="\u09ff" for c in text), gid)
        for g in m.INPUT_GROUPS:
            self.assertEqual(g["guide"]["title_en"],
                             m.GUIDES[g["id"]]["title_en"])
    def test_guide_key_steps_present(self):
        ident=m.guide_text("identity")
        for n in ["entra.microsoft.com","App registrations","New client secret",
                  "Value","Secret ID","User.Read.All","Policy.Read.All",
                  "AuditLog.Read.All","Grant admin consent","OTP",
                  "audit-bind","pip install ldap3","selector1"]:
            self.assertIn(n,ident)
        self.assertIn("Enable-PSRemoting",m.guide_text("endpoint"))
        self.assertIn("TrustedHosts",m.guide_text("endpoint"))
        self.assertIn("/system logging action set remote",m.guide_text("siem"))
        self.assertIn("5514",m.guide_text("siem"))
        self.assertIn("ISAPI",m.guide_text("cctv"))
        self.assertIn("5001",m.guide_text("backup"))
        self.assertIn("local admin",m.guide_text("wifi"))
        self.assertIn("/ip service set www-ssl",m.guide_text("mikrotik"))
        self.assertEqual(m.guide_text("bogus"),"")
    def test_guides_in_wizard_page_and_cli(self):
        page=m.PAGE
        for n in ["guideHtml","guidebox","Step-by-step guide",
                  "Copy commands","What goes in each field"]:
            self.assertIn(n,page)
        self.assertEqual(m.main(["guides","identity"]),3)  # premium guide: secret code required
        self.assertEqual(m.main(["guides","mikrotik"]),0)  # demo: local-network guide free
        self.assertEqual(m.main(["guides"]),0)  # demo: MikroTik guide + premium note
        m.SESSION["unlocked"]=True
        try:
            self.assertEqual(m.main(["guides","identity"]),0)
            self.assertEqual(m.main(["guides","bogus"]),2)
        finally:
            m.SESSION.update(unlocked=False,attempts=0,locked_until=0)
        self.assertEqual(m.VERSION,"11.0.0")


class V9ApplyReverseTests(unittest.TestCase):
    def test_scripts_ready_to_run(self):
        import auditor_apply as ap
        fn,ct,winrm=ap.get_script("winrm-enable")
        self.assertEqual(fn,"winrm-enable.ps1")
        for n in ["RunAs","Set-NetConnectionProfile","Enable-PSRemoting",
                  "LocalSubnet","DONE"]:
            self.assertIn(n,winrm)
        _,_,mt=ap.get_script("mikrotik","192.168.13.41","192.168.13.1")
        for n in ["lna-ca","certificate=lna-local","192.168.13.41/32",
                  "traffic-flow target add","disable telnet,ftp,www,api"]:
            self.assertIn(n,mt)
        _,_,undo=ap.get_script("mikrotik-undo","192.168.13.41")
        self.assertIn("traffic-flow set enabled=no",undo)
        self.assertIn("disable www-ssl,api-ssl",undo)
        self.assertIsNone(ap.get_script("rm -rf"))
    def test_apply_allowlist_confirm_and_windows_gate(self):
        import auditor_apply as ap
        self.assertFalse(ap.apply_local("evil; rm",confirm=True)["ok"])
        self.assertTrue(ap.apply_local("firewall-allow")["needs_confirm"])
        r=ap.apply_local("firewall-allow",confirm=True,system="Linux")
        self.assertFalse(r["ok"]); self.assertIn("script",r)
        calls=[]
        r=ap.apply_local("firewall-allow",confirm=True,system="Windows",
                         runner=lambda a: calls.append(a))
        self.assertTrue(r["ok"]); self.assertEqual(calls[0][0],"powershell")
        self.assertIn("RunAs",calls[0][-1])
    def test_reverse_local_and_log(self):
        import auditor_apply as ap
        self.assertTrue(ap.reverse_local()["needs_confirm"])
        calls=[]
        r=ap.reverse_local(confirm=True,system="Windows",
                           runner=lambda a: calls.append(a))
        self.assertTrue(r["ok"]); self.assertIn("Disable-PSRemoting",calls[0][-1])
        self.assertTrue(any(e["event"]=="reverse-local" for e in r["log"]))
    def test_mikrotik_reverse_order_api_ssl_last(self):
        cmds=[]
        class FakeAPI:
            def __init__(s,*a): pass
            def login(s): return True
            def command(s,c,attrs=None):
                cmds.append(c)
                if c=="/ip/service/print":
                    return [{"name":"www-ssl",".id":"*1"},
                            {"name":"api-ssl",".id":"*2"}]
                return []
            def close(s): pass
        r=m.mikrotik_reverse("192.168.13.1","admin","pw",
                             api_factory=lambda *a: FakeAPI())
        self.assertTrue(r["ok"])
        self.assertEqual(cmds[0],"/ip/traffic-flow/set")
        self.assertTrue(any("api-ssl: disabled" in x for x in r["log"]))
        self.assertFalse(m.mikrotik_reverse("8.8.8.8","a","b")["ok"])
    def test_page_english_only_with_apply_and_reverse(self):
        page=m.PAGE
        self.assertFalse(any("\u0980"<=c<="\u09ff" for c in page))
        for n in ["One-click Apply","applyRun('firewall-allow')",
                  "Copy MikroTik setup script","Reverse all Apply changes",
                  "reverseAll()","applyButtons","entra.microsoft.com"]:
            self.assertIn(n,page)


class V10SecretCodeTests(unittest.TestCase):
    def setUp(self):
        m.SESSION.update(unlocked=False,attempts=0,locked_until=0)
    def tearDown(self):
        m.SESSION.update(unlocked=False,attempts=0,locked_until=0)
    def test_hash_verify_and_no_plaintext(self):
        import hashlib
        # known test code hashed with the module salt: verifies, wrong fails
        orig=m._SECRET_HASH_HEX
        m._SECRET_HASH_HEX=hashlib.pbkdf2_hmac(
            "sha256",b"INFRIZO-TEST-CODE-0000",
            bytes.fromhex(m._SECRET_SALT_HEX),m._SECRET_ITERATIONS).hex()
        try:
            self.assertTrue(m.verify_secret_code(" infrizo-test-code-0000 "))
            self.assertFalse(m.verify_secret_code("INFRIZO-TEST-CODE-9999"))
            self.assertFalse(m.verify_secret_code(""))
            self.assertEqual(m.check_license("INFRIZO-TEST-CODE-0000")["edition"],
                             "Premium Enterprise")
        finally:
            m._SECRET_HASH_HEX=orig
        src=pathlib.Path(m.__file__).read_text()
        self.assertIn("_SECRET_HASH_HEX",src)
        self.assertNotIn("INFRIZO-TEST-CODE",src)
    def test_gate_page_demo_and_contact(self):
        page=m.PAGE
        for n in ["Do you have a secret code?","unlockCode()","startDemo()",
                  "info@infrizo.com","Continue in Demo (complete local network)",
                  "full-only","demo-only","complete local network",
                  "MikroTik/router/firewall access","packet table",
                  "premium enterprise extra","free on request",
                  "what your network is missing"]:
            self.assertIn(n,page)
        # local-network cards are NOT premium-hidden in demo
        for n in ['<section class=card>\n<h2>STEP 1 — Network access',
                  "Packet table — Wireshark-style","OSINT enrichment",
                  "Honeypot — decoy ports","Reverse / Undo"]:
            self.assertIn(n,page)
    def test_demo_api_gate_and_unlock(self):
        srv=ThreadingHTTPServer(("127.0.0.1",0),m.Handler)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        try:
            base=f"http://127.0.0.1:{srv.server_address[1]}"
            mode=json.loads(urllib.request.urlopen(base+"/api/mode",timeout=5).read())
            self.assertEqual(mode["mode"],"demo")
            def post(path,obj):
                req=urllib.request.Request(base+path,data=json.dumps(obj).encode(),
                    headers={"Content-Type":"application/json"})
                try:
                    return 200,json.loads(urllib.request.urlopen(req,timeout=10).read())
                except urllib.error.HTTPError as e:
                    return e.code,json.loads(e.read())
            # v10.1 demo = ALL local network: MikroTik deep access allowed
            code,j=post("/api/deep-audit",{"consent_owner":"x","targets":[]})
            self.assertEqual(code,200); self.assertIn("sections",j)
            code,j=post("/api/login-check",{"ip":"8.8.8.8","username":"x","password":"y"})
            self.assertEqual(code,400)  # demo allowed, public IP refused
            code,j=post("/api/flow-demo",{})
            self.assertEqual(code,200); self.assertTrue(j["analysis"]["packet_table"])
            code,j=post("/api/honeypot/status",{})
            self.assertEqual(code,200)
            # premium enterprise extra still gated
            code,j=post("/api/auto-check",{"inputs":{},"skip":[]})
            self.assertEqual(code,403); self.assertIn("info@infrizo.com",j["error"])
            self.assertIn("free on request",j["error"])
            code,j=post("/api/unlock",{"code":"wrong"})
            self.assertEqual(code,401); self.assertFalse(j["unlocked"])
            code,j=post("/api/app-test",{})  # demo allowed
            self.assertEqual(code,200); self.assertIn("results",j)
            # demo report: LOCAL evidence kept (MikroTik deep access),
            # premium evidence stripped, recommendations present
            req=urllib.request.Request(base+"/api/report",
                data=json.dumps({"devices":[],"answers":{},
                    "deep_access":{"consent_owner":"x","sources":["MikroTik"],
                      "sections":[{"title":"MikroTik full-access audit 192.168.13.1",
                        "findings":["RouterOS 7.x"],"needs_enabling":[]}],
                      "flow_analysis":{}},
                    "auto_checks":{"groups_done":["identity"]},
                    "sentinel_answers":{"a":"pass"}}).encode(),
                headers={"Content-Type":"application/json"})
            html=urllib.request.urlopen(req,timeout=15).read().decode()
            self.assertIn("Demo mode",html)
            self.assertIn("complete local-network audit",html)
            self.assertIn("MikroTik full-access audit 192.168.13.1",html)
            self.assertIn("what your network is missing",html)
            self.assertIn("info@infrizo.com",html)
            self.assertIn("free on request",html)
            self.assertNotIn("Enterprise modules (Sentinel",html)
            self.assertNotIn("Auto-check inputs",html)
        finally: srv.shutdown()
    def test_demo_report_recommendations(self):
        deep={"consent_owner":"x","sources":["MikroTik"],"sections":[],
              "flow_analysis":{}}
        rep=m.build_report([],{},extra={"mode":"demo","skip_app_test":True,
            "deep_access":deep,"login_checks":[{"ip":"192.168.13.1"}],
            "osint":{"results":[]},"honeypot":{"alert_count":0},
            "flows":m.demo_flows(),
            "auto_checks":{"groups_done":["identity"]},
            "sentinel_answers":{"a":"pass"}})
        self.assertEqual(rep["mode"],"demo")
        # local evidence kept in demo report
        self.assertEqual(rep["deep_access"],deep)
        self.assertTrue(rep["login_checks"]); self.assertIsNotNone(rep["osint"])
        self.assertIsNotNone(rep["honeypot"])
        self.assertTrue(rep["flow_analysis"]["packet_table"])
        # premium evidence stripped
        self.assertIsNone(rep["sentinel"]); self.assertIsNone(rep["auto_checks"])
        self.assertTrue(rep["recommendations"])
        self.assertTrue(any("info@infrizo.com" in r for r in rep["recommendations"]))
        self.assertTrue(any("free on request" in r for r in rep["recommendations"]))
        self.assertTrue(any("complete local network" in r for r in rep["recommendations"]))
        pdf=m.report_pdf(rep)
        self.assertIn(b"DEMO mode",pdf); self.assertIn(b"info@infrizo.com",pdf)
        self.assertIn(b"complete local-network audit",pdf)
    def test_demo_cli_local_commands_no_code(self):
        # local-network CLI needs no secret code; premium does
        self.assertEqual(m.main(["osint","127.0.0.1"]),0)
        self.assertEqual(m.main(["modules"]),3)
        self.assertEqual(m.main(["inputs"]),3)
        self.assertEqual(m.main(["ask","CCTV?"]),3)
        for path in ("/api/deep-audit","/api/login-check","/api/apply/run",
                     "/api/honeypot/start","/api/osint","/api/flow-collect",
                     "/api/netflow-collect","/api/install-paramiko"):
            self.assertFalse(path.startswith(m.PREMIUM_ONLY_PATHS),path)
        for path in ("/api/auto-check","/api/syslog/start","/api/ask",
                     "/api/input-groups","/api/modules"):
            self.assertTrue(path.startswith(m.PREMIUM_ONLY_PATHS),path)

class V11Tests(unittest.TestCase):
    def test_pc_is_not_managed_edr(self):
        devs=[{"ip":"192.168.13.22","type":"Windows host","category":"endpoint","open_ports":[],"mac":"","risks":[]}]
        ep=[x for x in m.missing_infrastructure(devs) if x["category"]=="endpoint"][0]
        self.assertFalse(ep["present"]); self.assertIn("NOT verified",ep["finding"])
        self.assertIn("personal antivirus is not counted",ep["finding"])
    def test_report_table_print_branding(self):
        devs=[{"ip":"192.168.13.22","type":"Windows host","category":"endpoint","open_ports":[],"mac":"","risks":[]}]
        h=m.report_html(m.build_report(devs,{}))
        self.assertIn("<th>Control</th>",h); self.assertIn("window.print()",h)
        self.assertIn("@page",h); self.assertIn("counter(page)",h)
        self.assertIn("print-head",h); self.assertIn("Infrizo IT Solutions",h)
    def test_live_progress_indicator(self):
        self.assertIn("liveProgress",m.PAGE); self.assertIn("livebar",m.PAGE)
        self.assertIn("NetWatch checking",m.PAGE)
