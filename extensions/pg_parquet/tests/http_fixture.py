"""Fixture-only HTTP object endpoint. No external network, credentials or persistent object."""
import argparse
import hashlib
import json
import re
import time
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock

MAX_BYTES = 1024 * 1024
OBJECT = "/fixture.parquet"


class FixtureServer(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.timeout = .25
        self.data = b""
        self.modified = None
        self.mutex = Lock()
        self.metrics = dict(put=0, get=0, head=0, range=0, rejected=0)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(5)
        return sock, addr

    def facts(self):
        with self.mutex:
            data = self.data
            return dict(self.metrics, objectBytes=len(data),
                        objectSha256=hashlib.sha256(data).hexdigest(),
                        parquetMagic=(data[:4] == b"PAR1" and data[-4:] == b"PAR1"))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def finish_response(self, status, length=0, headers=(), body=b""):
        self.send_response(status)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(length))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def refuse(self, status, headers=()):
        with self.server.mutex:
            self.server.metrics["rejected"] += 1
        self.finish_response(status, headers=headers)

    def valid(self):
        if (self.path != OBJECT or
                self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}" or
                any(self.headers.get(k) is not None
                    for k in ("Authorization", "Proxy-Authorization", "Cookie"))):
            self.refuse(403)
            return False
        return True

    def do_PUT(self):
        if not self.valid():
            return
        lengths = self.headers.get_all("Content-Length") or []
        if (len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,7}", lengths[0])
                or self.headers.get("Transfer-Encoding") is not None):
            self.refuse(400)
            return
        size = int(lengths[0])
        if not 12 <= size <= MAX_BYTES:
            self.refuse(413)
            return
        data = self.rfile.read(size)
        if len(data) != size or data[:4] != b"PAR1" or data[-4:] != b"PAR1":
            self.refuse(400)
            return
        with self.server.mutex:
            self.server.data = data
            self.server.modified = formatdate(time.time(), usegmt=True)
            self.server.metrics["put"] += 1
        self.finish_response(201, headers=(("ETag", self.etag(data)),))

    @staticmethod
    def etag(data):
        return '"' + hashlib.sha256(data).hexdigest() + '"'

    def do_HEAD(self):
        self.read_object()

    def do_GET(self):
        self.read_object()

    def read_object(self):
        if not self.valid():
            return
        with self.server.mutex:
            data, modified = self.server.data, self.server.modified
        if not data:
            self.finish_response(404)
            return
        etag = self.etag(data)
        headers = [("ETag", etag), ("Last-Modified", modified),
                   ("Content-Type", "application/octet-stream"), ("Accept-Ranges", "bytes")]
        if self.headers.get("If-Match") not in (None, "*", etag):
            self.refuse(412)
            return
        if self.headers.get("If-None-Match") in ("*", etag):
            self.finish_response(304, headers=headers)
            return
        value = self.headers.get("Range")
        if value is None or self.command == "HEAD":
            with self.server.mutex:
                self.server.metrics[self.command.lower()] += 1
            self.finish_response(200, len(data), headers, data)
            return
        match = re.fullmatch(r"bytes=([0-9]{0,10})-([0-9]{0,10})", value)
        if not match or not any(match.groups()):
            self.refuse(416, (("Content-Range", f"bytes */{len(data)}"),))
            return
        a, b = match.groups()
        if a:
            start, end = int(a), min(int(b), len(data)-1) if b else len(data)-1
        else:
            start, end = max(0, len(data)-int(b)), len(data)-1
        if not (0 <= start <= end < len(data)):
            self.refuse(416, (("Content-Range", f"bytes */{len(data)}"),))
            return
        body = data[start:end+1]
        headers.append(("Content-Range", f"bytes {start}-{end}/{len(data)}"))
        with self.server.mutex:
            self.server.metrics["get"] += 1
            self.server.metrics["range"] += 1
        self.finish_response(206, len(body), headers, body)


def main():
    parser = argparse.ArgumentParser()
    for key in ("ready", "stop", "metrics"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    with FixtureServer() as server:
        # Write atomically so the runner never reads a truncated readiness record.
        temporary = args.ready.with_suffix(".tmp")
        temporary.write_text(json.dumps({"port": server.server_port}), encoding="utf-8")
        temporary.replace(args.ready)
        while not args.stop.exists():
            server.handle_request()
    args.metrics.write_text(json.dumps(server.facts()), encoding="utf-8")


if __name__ == "__main__":
    main()
