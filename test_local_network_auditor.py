import json, threading, unittest, urllib.request
from http.server import ThreadingHTTPServer
import local_network_auditor as m

class T(unittest.TestCase):
    def test_private_only(self):
        self.assertTrue(m.is_private("192.168.13.1"))
        self.assertFalse(m.is_private("8.8.8.8"))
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
            self.assertEqual(e.code, 400)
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
        self.assertEqual(m.check_license("LNA-PRO-ABCD-1234-EFGH")["edition"],"Pro")
        self.assertEqual(m.check_license("")["edition"],"Community")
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
