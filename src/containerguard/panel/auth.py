"""Одноразовый вход от имени локального пользователя. Только память процесса."""
import os
import secrets
import socket
import socketserver
import struct
import threading
import time

from containerguard.cli.roles import roles

LOGIN = "/run/cg10-panel/login.sock"


class Sessions:
    def __init__(self, path=".state/roles.json", clock=time.monotonic):
        self.path, self.clock = path, clock
        self.lock = threading.Lock()
        self.codes, self.sessions = {}, {}

    def role(self, uid):
        try:
            role = roles(self.path).get(uid)
        except (OSError, ValueError):
            role = None
        if role not in ("admin", "operator", "reviewer"):
            raise PermissionError
        return role

    def prune(self, cache):
        now = self.clock()
        for key, (_, deadline) in list(cache.items()):
            if now >= deadline:
                del cache[key]

    def issue(self, uid):
        self.role(uid)
        with self.lock:
            self.prune(self.codes)
            for k, (user, _) in list(self.codes.items()):
                if user == uid:
                    del self.codes[k]
            code = secrets.token_hex(6)
            self.codes[code] = uid, self.clock() + 60
            return code

    def redeem(self, code):
        with self.lock:
            self.prune(self.codes)
            if not isinstance(code, str) or code not in self.codes:
                raise PermissionError
            uid, _ = self.codes.pop(code)
            self.role(uid)
            self.prune(self.sessions)
            if len(self.sessions) >= 128:
                del self.sessions[next(iter(self.sessions))]
            token = secrets.token_urlsafe(32)
            self.sessions[token] = uid, self.clock() + 3600
            return token

    def who(self, token):
        uid, role, _ = self.context(token)
        return uid, role

    def context(self, token):
        with self.lock:
            self.prune(self.sessions)
            if token not in self.sessions:
                raise PermissionError
            uid, deadline = self.sessions[token]
            return uid, self.role(uid), deadline

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token, None)


def peer(sock):
    return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


class LoginHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            code = self.server.sessions.issue(peer(self.request))
            self.request.sendall(code.encode())
        except (OSError, PermissionError):
            pass


def login_listener(sessions, address=LOGIN):
    server = socketserver.UnixStreamServer(address, LoginHandler)
    server.sessions = sessions
    # Каталог 0711. Разрешение выдаёт только SO_PEERCRED + конфигурация ролей.
    os.chmod(address, 0o666)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
