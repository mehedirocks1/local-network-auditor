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
