import json
import re
import socket
import subprocess
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path

import honeypot
import report


# Each test starts a real server on a free local port and sends real requests to it.
class HoneypotTest(unittest.TestCase):
    # Runs before every test. addCleanup undoes each step afterwards.
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.log = Path(folder.name) / "requests.jsonl"
        handler = honeypot.setup_log(self.log)
        self.addCleanup(handler.close)
        self.addCleanup(honeypot.log.removeHandler, handler)
        self.server = honeypot.Server(("127.0.0.1", 0), honeypot.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, body=None):
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        connection.request(method, path, body)
        response = connection.getresponse()
        result = response.status, response.read()
        connection.close()
        return result

    def entries(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_bait_and_unknown_paths(self):
        self.assertEqual(self.request("GET", "/.env?x=1")[0], 200)
        self.assertEqual(self.request("PROPFIND", "/nothing")[0], 404)
        self.assertEqual([e["method"] for e in self.entries()], ["GET", "PROPFIND"])

    def test_body_is_logged_and_capped(self):
        self.request("POST", "/wp-login.php", "a" * (honeypot.MAX_BODY * 2))
        self.assertEqual(len(self.entries()[0]["body"]), honeypot.MAX_BODY)

    def test_malformed_request_is_logged(self):
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5) as raw:
            raw.sendall(b"\x16\x03\x01 garbage here now\r\n\r\n")
            raw.recv(1024)
        self.assertIn("garbage", self.entries()[0]["path"])

    def test_report_classifies_and_hides_private_data(self):
        self.request("POST", "/wp-login.php", "username=a&password=hunter2")
        self.request("GET", "/?id=1+UNION+SELECT+1")
        self.request("GET", "/x?password=s3cret&h=203.0.113.77")
        text = report.build(self.log.read_text().splitlines() + ["broken"])
        for expected in ("Login attempt (T1110)", "SQL injection", "127.0.0.0/24", "Unreadable lines: 1"):
            self.assertIn(expected, text)
        for secret in ("hunter2", "s3cret", "203.0.113.77", "127.0.0.1"):
            self.assertNotIn(secret, text)

    def test_bait_chain(self):
        self.assertIn(honeypot.BAIT_PASSWORD.encode(), self.request("GET", "/.env")[1])
        wrong = self.request("POST", "/admin", "username=admin&password=guess")[1]
        self.assertNotIn(b"Dashboard", wrong)
        right = f"username=admin&password={honeypot.BAIT_PASSWORD}"
        self.assertIn(b"Dashboard", self.request("POST", "/admin", right)[1])
        text = report.build(self.log.read_text().splitlines())
        self.assertIn("Used the bait password (T1078)", text)
        self.assertIn("sent the bait password: 1 (127.0.0.0/24)", text)

    def test_live_report_excludes_owner_and_lists_newest(self):
        entry = {"method": "GET", "headers": {}, "body": "hidden-body"}
        lines = [
            json.dumps(entry | {"time": f"2026-01-0{day}T00:00:00+00:00", "ip": ip, "path": path})
            for day, ip, path in [
                (3, "198.51.100.7", "/new"), (1, "198.51.100.7", "/old"),
                (2, "198.51.100.7", "/mid|x"), (4, "203.0.113.5", "/mine"),
            ]
        ]
        text = report.build(lines, exclude={"203.0.113.5"}, recent=2)
        latest = text.split("## Latest requests")[1].split("## ")[0]
        self.assertLess(latest.index("/new"), latest.index("/mid?x"))
        for absent in ("/old", "/mine", "198.51.100.7", "hidden-body"):
            self.assertNotIn(absent, latest)
        self.assertNotIn("/mine", text)

    def test_owner_ip_cannot_be_forged_in_the_ssh_log(self):
        script = (Path(__file__).parent / "deploy" / "publish.sh").read_text()
        expression = re.search(r"sed -n '(.*)'", script).group(1)
        journal = (
            "Accepted publickey for root from 198.51.100.7 port 50000 ssh2: ED25519 SHA256:abc\n"
            "Received disconnect from 203.0.113.5 port 4:11: Accepted publickey for x from 192.0.2.1 port 1 ssh2\n"
            "Invalid user Accepted publickey for x from 192.0.2.2 port 1 ssh2 from 203.0.113.5 port 4\n"
        )
        found = subprocess.run(["sed", "-n", expression], input=journal, capture_output=True, text=True)
        self.assertEqual(found.stdout.split(), ["198.51.100.7"])

    def test_fallback_categories(self):
        def category(method, path, body="", agent="Mozilla/5.0"):
            headers = {"User-Agent": agent}
            return report.classify({"method": method, "path": path, "body": body, "headers": headers})[0]

        for expected, request in [
            ("MCP server probe", ("POST", "/api/mcp")),
            ("TLS on the HTTP port", ("", "\x16\x03\x01")),
            ("RDP probe", ("", "\x03\x00\x00+ Cookie: mstshash=x")),
            ("Other protocol probe", ("", "OPTIONS sip:nm SIP/2.0")),
            ("Open proxy check", ("CONNECT", "icanhazip.com:443")),
            ("Product fingerprinting", ("GET", "/geoserver/web/")),
            ("Self-identified scanner", ("GET", "/", "", "Mozilla/5.0 zgrab/0.x")),
            ("Home page visit", ("GET", "/?a=1")),
            ("Other scan", ("GET", "/mcpx")),
            ("Log4Shell", ("POST", "/mcp", "${jndi:x}")),
        ]:
            self.assertEqual(category(*request), expected, request)

    def test_ipv6_is_masked(self):
        self.assertEqual(report.mask_ip("2001:db8:1:2::3"), "2001:db8:1::/48")


if __name__ == "__main__":
    unittest.main()
