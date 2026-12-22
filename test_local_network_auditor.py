import json
import socket
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

import local_network_auditor as lna


class ScoringTests(unittest.TestCase):
    def test_all_yes_is_100_A(self):
        rows, pct = lna.score_controls({c[0]: "yes" for c in lna.CONTROLS})
        self.assertEqual(pct, 100.0)
        self.assertEqual(lna.grade(pct), "A")

    def test_all_no_is_0_F_and_missing_listed(self):
        report = lna.run_audit({}, scan=False)
        self.assertEqual(report["score_percent"], 0.0)
        self.assertEqual(report["grade"], "F")
        self.assertIn("Dedicated firewall at the edge", report["missing_controls"])
        self.assertIn("VLAN segmentation", report["missing_controls"])

    def test_partial_half_and_na_excluded(self):
        answers = {c[0]: "na" for c in lna.CONTROLS}
        answers["firewall"] = "partial"
        rows, pct = lna.score_controls(answers)
        self.assertEqual(pct, 50.0)

    def test_controls_cover_cisa_basics(self):
        ids = {c[0] for c in lna.CONTROLS}
        for needed in ["asset-inventory", "mfa", "patching", "backups-321",
                       "logging", "vlan-segmentation", "firewall",
                       "least-privilege", "encryption", "edr",
                       "vuln-scanning", "incident-response"]:
            self.assertIn(needed, ids)


class ScanTests(unittest.TestCase):
    def test_check_port_open_and_closed(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            self.assertTrue(lna.check_port("127.0.0.1", port, timeout=1))
        finally:
            srv.close()
        self.assertFalse(lna.check_port("127.0.0.1", port, timeout=0.3))

    def test_public_extra_host_never_scanned(self):
        report = lna.run_audit({}, scan=True, extra_hosts=["8.8.8.8"])
        self.assertNotIn("8.8.8.8", report["host_scans"])

    def test_findings_flag_telnet_critical(self):
        findings = lna.build_findings(
            {"default_gateway": None, "dns_servers": [], "dhcp_hint": ""},
            {"192.168.1.1": [{"port": 23, "service": "Telnet", "risk": "critical", "note": "x"}]},
            [])
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertIn("Telnet", findings[0]["title"])


class ReportAndWebTests(unittest.TestCase):
    def test_html_report_escapes_and_shows_score(self):
        report = lna.run_audit({"firewall": "yes"}, scan=False)
        page = lna.render_html(report)
        self.assertIn("Grade", page)
        self.assertIn("Missing: VLAN segmentation", page)
        json.dumps(report)  # must be JSON-serializable

    def test_web_ui_questionnaire_and_audit(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), lna.Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                body = r.read().decode()
            self.assertIn("Local Network Auditor", body)
            self.assertIn("VLAN", body)
            data = b"firewall=yes&vlan-segmentation=no&format=json"
            req = urllib.request.Request(f"http://127.0.0.1:{port}/audit", data=data)
            with urllib.request.urlopen(req, timeout=10) as r:
                report = json.loads(r.read())
            self.assertIn("score_percent", report)
            self.assertIn("VLAN segmentation", report["missing_controls"])
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
