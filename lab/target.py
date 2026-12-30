import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"admin": "admin123", "root": "toor", "deploy": "Summer2026!"}
TOKEN = "lab-token"


def write_event(stream, record):
    stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    stream.flush()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def record(self, event, extra=None):
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "event": event,
            "source_ip": self.client_address[0],
            "source_port": self.client_address[1],
            "method": self.command,
            "path": self.path,
            "user_agent": self.headers.get("User-Agent", ""),
        }
        if extra:
            entry.update(extra)
        write_event(self.server.stream, entry)

    def send(self, status, body=b"ok", content_type="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.record("http_request")
        self.send(200, b"lab target\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = self.rfile.read(length) if length else b""
        text = payload.decode("utf-8", "replace")
        if self.path.startswith("/login"):
            data = {}
            for pair in text.split("&"):
                if "=" in pair:
                    key, value = pair.split("=", 1)
                    data[key] = value
            user = data.get("user", "")
            password = data.get("pass", "")
            success = USERS.get(user) == password
            self.record("login_attempt", {"user": user, "success": success})
            self.send(200 if success else 401, b"welcome\n" if success else b"denied\n")
            return
        if self.path.startswith("/upload"):
            self.record("upload", {"bytes": len(payload)})
            self.send(200, b"stored\n")
            return
        if self.path.startswith("/shell"):
            self.record("shell_command", {"command": text[:200]})
            self.send(200, b"command recorded\n")
            return
        self.record("http_request")
        self.send(200, b"ok\n")


def main():
    parser = argparse.ArgumentParser(
        epilog='Mohamed Abu Al-Saud Izzat - Telegram @A_Y_TR - © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.',
    )
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--log", default="logs/lab-target.jsonl")
    args = parser.parse_args()
    stream = open(args.log, "a", encoding="utf-8")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.stream = stream
    print("target listening on 127.0.0.1:{} logging to {}".format(args.port, args.log), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
