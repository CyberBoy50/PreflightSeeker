import io, json, threading, unittest, urllib.request, urllib.error
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from preflightseeker.scanner import scan, redact, report
from preflightseeker.rules import iban_valid, luhn_valid, RULES
from preflightseeker.cli import main
from preflightseeker.proxy import make_handler

class TestScan(unittest.TestCase):
    def ids(self, text): return [f.rule_id for f in scan(text)]
    def test_openai(self): self.assertIn("PF-001", self.ids("key sk-proj-FAKEFAKEFAKEFAKEFAKE1234"))
    def test_anthropic_not_openai(self):
        ids = self.ids("sk-ant-FAKEFAKEFAKEFAKEFAKE1234")
        self.assertIn("PF-002", ids)
    def test_github(self): self.assertIn("PF-003", self.ids("ghp_" + "A"*36))
    def test_aws(self): self.assertIn("PF-004", self.ids("AKIAIOSFODNN7EXAMPLE"))
    def test_google(self): self.assertIn("PF-005", self.ids("AIza" + "A"*35))
    def test_slack(self): self.assertIn("PF-006", self.ids("xoxb-1234567890-abcdefghij"))
    def test_jwt(self): self.assertIn("PF-007", self.ids("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"))
    def test_bearer(self): self.assertIn("PF-008", self.ids("Authorization: Bearer abcdefghijklmnop1234"))
    def test_private_key(self): self.assertIn("PF-009", self.ids("-----BEGIN RSA PRIVATE KEY-----"))
    def test_password(self): self.assertIn("PF-010", self.ids("password = hunter2fake"))
    def test_generic_secret(self): self.assertIn("PF-011", self.ids('api_key = "abcdefgh12345678"'))
    def test_cnic(self): self.assertIn("PF-012", self.ids("35202-1234567-1"))
    def test_pk_mobile(self): self.assertIn("PF-013", self.ids("0300-1234567"))
    def test_pk_iban_valid(self):
        self.assertTrue(iban_valid("PK56MEZN0001234567890123"))
        self.assertIn("PF-014", self.ids("PK56MEZN0001234567890123"))
    def test_pk_iban_invalid_rejected(self):
        self.assertFalse(iban_valid("PK00MEZN0001234567890123"))
        self.assertNotIn("PF-014", self.ids("PK00MEZN0001234567890123"))
    def test_card_luhn(self):
        self.assertTrue(luhn_valid("4111 1111 1111 1111"))
        self.assertIn("PF-015", self.ids("4111 1111 1111 1111"))
    def test_card_bad_luhn_rejected(self):
        self.assertNotIn("PF-015", self.ids("4111 1111 1111 1112"))
    def test_clean_text(self): self.assertEqual(scan("Hello, fix my CSS please."), [])
    def test_redact_placeholder_and_secret_gone(self):
        text = "key sk-proj-FAKEFAKEFAKEFAKEFAKE1234 end"
        out = redact(text)
        self.assertIn("[REDACTED:PF-001]", out)
        self.assertNotIn("FAKEFAKE", out)
    def test_report_never_contains_secret(self):
        text = "password = hunter2fake"
        self.assertNotIn("hunter2fake", report(scan(text)))
    def test_rules_numbered(self):
        self.assertEqual(len(RULES), 16)
        self.assertEqual(RULES[0].id, "PF-001")

class TestCLI(unittest.TestCase):
    def test_rules_command(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["rules"]), 0)
        self.assertIn("PF-001", buf.getvalue())
    def test_scan_example_exit2(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["scan", "examples/prompt.txt"])
        self.assertEqual(code, 2)
        self.assertNotIn("hunter2fake", buf.getvalue())

class _Upstream(BaseHTTPRequestHandler):
    received = None
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        _Upstream.received = self.rfile.read(n)
        body = b'{"ok":true}'
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

class TestProxy(unittest.TestCase):
    def _start(self, mode):
        up = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        proxy = ThreadingHTTPServer(("127.0.0.1", 0),
            make_handler(f"http://127.0.0.1:{up.server_address[1]}", mode))
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.addCleanup(up.shutdown); self.addCleanup(proxy.shutdown)
        return proxy.server_address[1]
    def _post(self, port, payload):
        req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/chat/completions",
            data=json.dumps(payload).encode(), headers={"Content-Type":"application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
    def test_proxy_redacts_before_forward(self):
        port = self._start("redact")
        code, _ = self._post(port, {"messages":[{"role":"user","content":"key sk-proj-FAKEFAKEFAKEFAKEFAKE1234"}]})
        self.assertEqual(code, 200)
        self.assertIn(b"[REDACTED:PF-001]", _Upstream.received)
        self.assertNotIn(b"FAKEFAKE", _Upstream.received)
    def test_proxy_block_409(self):
        port = self._start("block")
        _Upstream.received = None
        code, body = self._post(port, {"messages":[{"role":"user","content":"password = hunter2fake"}]})
        self.assertEqual(code, 409)
        self.assertIsNone(_Upstream.received)
        self.assertNotIn(b"hunter2fake", body)

if __name__ == "__main__":
    unittest.main()
