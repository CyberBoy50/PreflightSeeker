"""Tiny localhost OpenAI-compatible forwarding proxy (stdlib only).

Inspects the request body before forwarding: mode=redact replaces secrets
with [REDACTED:PF-xxx]; mode=block answers HTTP 409 and forwards nothing.
Binds 127.0.0.1 by default. Logs never contain secret values.
"""
import json
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .scanner import scan, redact

def make_handler(upstream, mode):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # quiet; no bodies logged ever
            pass

        def _send_json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/health", "/"):
                self._send_json(200, {"ok": True, "tool": "PreflightSeeker", "mode": mode})
            else:
                self._forward(b"")

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            text = raw.decode("utf-8", "replace")
            findings = scan(text)
            if findings and mode == "block":
                self._send_json(409, {
                    "error": "blocked_by_preflightseeker",
                    "message": "Secrets detected; request was NOT forwarded.",
                    "findings": [{"rule": f.rule_id, "name": f.name,
                                  "severity": f.severity} for f in findings],
                })
                return
            if findings:
                raw = redact(text, findings).encode()
            self._forward(raw)

        def _forward(self, raw):
            url = upstream.rstrip("/") + self.path
            req = urllib.request.Request(url, data=raw if self.command == "POST" else None,
                                         method=self.command)
            for k, v in self.headers.items():
                if k.lower() not in ("host", "content-length"):
                    req.add_header(k, v)
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    body = resp.read()
                    self.send_response(resp.status)
                    for k, v in resp.headers.items():
                        if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                            self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            except urllib.error.HTTPError as e:
                body = e.read()
                self.send_response(e.code)
                self.send_header("Content-Type", e.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception as e:  # upstream unreachable etc.
                self._send_json(502, {"error": "upstream_unreachable", "message": str(e)})
    return Handler

def serve(upstream, host="127.0.0.1", port=8787, mode="redact"):
    server = ThreadingHTTPServer((host, port), make_handler(upstream, mode))
    print(f"PreflightSeeker proxy on http://{host}:{port} -> {upstream} (mode={mode})")
    print("Point your AI tool's base URL here. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
