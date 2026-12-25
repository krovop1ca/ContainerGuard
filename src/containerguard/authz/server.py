"""Local Docker AuthZ transport. Never log the HTTP payload or headers."""
import json
import os
import socket
import socketserver
import struct
import sys
from http.server import BaseHTTPRequestHandler

LIMIT = 2 * 1024 * 1024
FAILURE = {"Allow": False, "Err": "ContainerGuard: invalid or unavailable check"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def decode(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("object required")
    return obj


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def address_string(self):
        return "local"

    def do_POST(self):
        try:
            peer = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            if struct.unpack("3i", peer)[1] != 0:
                raise PermissionError
            size = int(self.headers.get("Content-Length", 0))
            if "Transfer-Encoding" in self.headers or not 0 <= size <= LIMIT:
                raise ValueError("framing")
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("truncated")
            if self.path == "/Plugin.Activate":
                result = {"Implements": ["authz"]}
            elif self.path in ("/AuthZPlugin.AuthZReq", "/AuthZPlugin.AuthZRes"):
                result = self.server.callback(self.path.endswith("Res"), decode(raw))
            else:
                result = FAILURE
        except Exception as error:
            print("authz failure", type(error).__name__, file=sys.stderr, flush=True)
            result = FAILURE
        body = json.dumps(result, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.docker.plugins.v1+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(socketserver.ThreadingUnixStreamServer):
    request_queue_size = 32
    daemon_threads = True

    def get_request(self):
        connection, addr = super().get_request()
        connection.settimeout(4)
        return connection, addr

    def handle_error(self, *_):
        print("authz transport failure", file=sys.stderr, flush=True)


def serve(path, callback):
    os.umask(0o077)
    with Server(path, Handler) as server:
        server.callback = callback
        server.serve_forever()
