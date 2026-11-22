"""Small local servers that stand in for a customer's tools: a webhook receiver / OpenTelemetry
collector, and an SMTP relay."""
from __future__ import annotations

import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Receiver:
    """Records every POST. `fail_next` makes the next N requests answer 503."""

    def __init__(self):
        self.requests: list[dict] = []
        self.fail_next = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if outer.fail_next > 0:
                    outer.fail_next -= 1
                    self.send_response(503)
                    self.end_headers()
                    return
                outer.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                       "raw": body, "json": json.loads(body or b"null")})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def on(self, path: str) -> list[dict]:
        return [r for r in self.requests if r["path"] == path]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Smtp:
    """Just enough SMTP to accept a message: HELO/EHLO, MAIL, RCPT, DATA, QUIT."""

    def __init__(self):
        self.messages: list[dict] = []
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                def say(line):
                    self.wfile.write((line + "\r\n").encode())

                say("220 test smtp")
                mail = {"from": None, "to": [], "data": ""}
                while True:
                    line = self.rfile.readline().decode(errors="replace").rstrip("\r\n")
                    if not line:
                        return
                    cmd = line.split(" ", 1)[0].upper()
                    if cmd in ("HELO", "EHLO"):
                        say("250 ok")
                    elif cmd == "MAIL":
                        mail["from"] = line.split(":", 1)[1].strip(" <>")
                        say("250 ok")
                    elif cmd == "RCPT":
                        mail["to"].append(line.split(":", 1)[1].strip(" <>"))
                        say("250 ok")
                    elif cmd == "DATA":
                        say("354 end with .")
                        lines = []
                        while True:
                            d = self.rfile.readline().decode(errors="replace")
                            if d.rstrip("\r\n") == ".":
                                break
                            lines.append(d)
                        mail["data"] = "".join(lines)
                        outer.messages.append(dict(mail))
                        mail = {"from": None, "to": [], "data": ""}
                        say("250 queued")
                    elif cmd == "QUIT":
                        say("221 bye")
                        return
                    else:
                        say("250 ok")

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
