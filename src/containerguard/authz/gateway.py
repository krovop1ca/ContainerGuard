"""Private, one-exchange Unix gateway for trusted Docker clients on the lab host."""
import base64
from contextlib import contextmanager
import hashlib
import os
import secrets
import selectors
import socket
import socketserver
import sqlite3
import struct
import sys
import threading

import h11

from containerguard.authz.server import LIMIT

HEADER = b"x-containerguard-request"
ENGINE = "/run/cg10-engine/docker.sock"


class Exchanges:
    def __init__(self):
        self.lock = threading.Lock()
        self.pending = {}

    @contextmanager
    def open(self, uid, method, uri, data, snapshot=None):
        tag = secrets.token_hex(24)
        current = {"snapshot": snapshot, "uid": uid, "method": method, "uri": uri,
                   "digest": hashlib.sha256(data).digest(), "key": None}
        with self.lock:
            self.pending[tag] = current
        try:
            yield tag, current
        finally:
            with self.lock:
                self.pending.pop(tag, None)

    def verify(self, event, key):
        headers = event.get("RequestHeaders", {})
        tags = [v for k, v in headers.items() if k.lower() == HEADER.decode()]
        if len(tags) != 1:
            raise PermissionError
        tag = tags[0]
        if isinstance(tag, list) and len(tag) == 1:
            tag = tag[0]
        data = base64.b64decode(event.get("RequestBody") or "", validate=True)
        with self.lock:
            current = self.pending.get(tag)
            if not current or current["method"] != event["RequestMethod"]:
                raise PermissionError
            if current["uri"] != event.get("RequestUri", event.get("RequestURI")):
                raise PermissionError
            if current["digest"] != hashlib.sha256(data).digest():
                raise PermissionError
            if key is not None:
                if current["key"] is not None:
                    raise PermissionError
                current["key"] = key
            elif current["key"] is None:
                raise PermissionError
            return current["uid"], current["key"], current["snapshot"]


def receive(stream, protocol):
    while True:
        event = protocol.next_event()
        if event is not h11.NEED_DATA:
            return event
        protocol.receive_data(stream.recv(65536))


def tunnel(client, upstream):
    with selectors.DefaultSelector() as selector:
        selector.register(client, selectors.EVENT_READ, upstream)
        selector.register(upstream, selectors.EVENT_READ, client)
        while selector.get_map():
            ready = selector.select(60)
            if not ready:
                return
            for key, _ in ready:
                chunk = key.fileobj.recv(65536)
                if chunk:
                    key.data.sendall(chunk)
                else:
                    selector.unregister(key.fileobj)
                    key.data.shutdown(socket.SHUT_WR)


def relay(client, upstream, incoming, outgoing, current, journal):
    while True:
        event = receive(upstream, outgoing)
        if isinstance(event, h11.Response):
            if current["key"]:
                try:
                    journal.confirm(current["key"], event.status_code)
                except sqlite3.Error as exc:
                    print("outcome unavailable", current["key"], type(exc).__name__,
                          file=sys.stderr, flush=True)
        elif isinstance(event, h11.ConnectionClosed):
            return
        client.sendall(incoming.send(event))
        if isinstance(event, h11.EndOfMessage):
            return
        if isinstance(event, h11.InformationalResponse) and event.status_code == 101:
            client.sendall(outgoing.trailing_data[0])
            upstream.sendall(incoming.trailing_data[0])
            tunnel(client, upstream)
            return


def forward(client, uid, exchanges, journal):
    incoming = h11.Connection(h11.SERVER)
    outgoing = h11.Connection(h11.CLIENT)
    req = receive(client, incoming)
    if not isinstance(req, h11.Request):
        return
    if not req.target.startswith(b"/") or req.method == b"CONNECT":
        raise ValueError("unsupported target")
    if incoming.they_are_waiting_for_100_continue:
        client.sendall(incoming.send(h11.InformationalResponse(status_code=100, headers=[])))
    body = bytearray()
    while True:
        part = receive(client, incoming)
        if isinstance(part, h11.EndOfMessage):
            if part.headers:
                raise ValueError("unsupported trailers")
            break
        if not isinstance(part, h11.Data) or len(body) + len(part.data) > LIMIT:
            raise ValueError("invalid or oversized request")
        body.extend(part.data)
    headers = [(k, v) for k, v in req.headers
               if not k.startswith(b"x-containerguard-") and k not in (
                   b"content-length", b"transfer-encoding", b"expect", b"connection",
                   b"proxy-connection", b"trailer", b"keep-alive")]
    upgrade = any(k == b"upgrade" for k, _ in headers)
    headers.append((b"connection", b"Upgrade" if upgrade else b"close"))
    headers.append((b"content-length", str(len(body)).encode()))
    from containerguard.adapters.docker import operation
    from containerguard.monitoring.docker import inspect

    target = req.target.decode()
    op, ref = operation({"RequestMethod": req.method.decode(), "RequestUri": target})
    snapshot = None
    if op in ("start", "restart"):
        try:
            resolved, snapshot = inspect(ref, resolve=True)
            path, mark, query = target.partition("?")
            prefix = path.partition("/containers/")[0]
            target = f"{prefix}/containers/{resolved}/{op}{mark}{query}"
        except (OSError, LookupError, ValueError, TypeError):
            snapshot = None
    with exchanges.open(uid, req.method.decode(), target, body, snapshot) as (tag, current):
        headers.append((HEADER, tag.encode()))
        with socket.socket(socket.AF_UNIX) as upstream:
            upstream.settimeout(45)
            upstream.connect(ENGINE)
            outgoing_req = h11.Request(method=req.method, target=target.encode(), headers=headers)
            upstream.sendall(outgoing.send(outgoing_req))
            upstream.sendall(outgoing.send(h11.Data(data=bytes(body))))
            upstream.sendall(outgoing.send(h11.EndOfMessage()))
            relay(client, upstream, incoming, outgoing, current, journal)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        uid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        self.request.settimeout(45)
        if uid not in self.server.operators:
            return
        forward(self.request, uid, self.server.exchanges, self.server.journal)


class Gateway(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 32

    def handle_error(self, *_):
        print("gateway", sys.exc_info()[0].__name__, file=sys.stderr, flush=True)


def start(exchanges, journal, path):
    server = Gateway(path, Handler)
    server.exchanges = exchanges
    server.journal = journal
    server.operators = frozenset([os.getuid()])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
