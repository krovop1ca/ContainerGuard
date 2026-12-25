"""HTTP только на loopback. У панели нет доступа к произвольным командам."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading

from containerguard.authz.server import decode
from .auth import LOGIN, Sessions, login_listener
from .backend import Backend, Problem

PORT = 8765
HOST = "127.0.0.1"
STATIC = Path(__file__).parent / "static"
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8"),
         "/mask.png": ("mask.png", "image/png")}


class Handler(BaseHTTPRequestHandler):
    server_version = "ContainerGuard"
    sys_version = ""

    def log_message(self, *_):
        pass

    def send(self, code, payload, kind="application/json; charset=utf-8", cookie=None):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
                         "form-action 'none'; base-uri 'none'")
        if cookie is not None:
            self.send_header("Set-Cookie", "cg10=" + cookie + "; Path=/; HttpOnly; SameSite=Strict"
                             + ("" if cookie else "; Max-Age=0"))
        self.end_headers()
        self.wfile.write(payload)

    def serve(self):
        host = f"{HOST}:{self.server.server_port}"
        headers = self.headers
        if (headers.get_all("Host") != [host] or "Transfer-Encoding" in headers
                or headers.get_all("Origin", []) not in ([], ["http://" + host])
                or headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none")):
            raise Problem(403, "Требуется локальный адрес панели.")
        if self.command == "GET" and self.path in FILES:
            name, mime = FILES[self.path]
            return self.send(200, (STATIC / name).read_bytes(), mime)

        sessions = self.server.sessions
        if self.command == "POST":
            if (headers.get_all("Origin") != ["http://" + host]
                    or headers.get_all("X-CG-Panel") != ["1"]
                    or headers.get_all("Content-Type") != ["application/json"]):
                raise Problem(403, "Недопустимый источник запроса.")
            if len(headers.get_all("Content-Length", [])) != 1:
                raise ValueError
            size = int(headers["Content-Length"])
            if not 1 <= size <= 2048:
                raise ValueError
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError
            data = decode(raw)
            if self.path == "/api/login" and data.keys() == {"code"}:
                try:
                    token = sessions.redeem(data["code"])
                except PermissionError:
                    raise Problem(401, "Код неверен или истёк. Получите новый код в терминале.")
                return self.send(200, {"ok": True}, cookie=token)
        keys = re.findall(r"(?:^|; *)cg10=([a-zA-Z0-9_-]{43})(?=;|$)", headers.get("Cookie", ""))
        key = keys[0] if len(keys) == 1 else None
        if self.command == "POST" and self.path == "/api/logout":
            sessions.logout(key)
            return self.send(200, {"ok": True}, cookie="")
        try:
            uid, role = sessions.who(key)
        except PermissionError:
            raise Problem(401, "Войдите в панель.")
        if self.command == "GET" and self.path == "/api/state":
            return self.send(200, self.server.backend.state(uid, role))
        if self.command == "POST" and self.path == "/api/action":
            self.server.backend.action(uid, role, data)
            return self.send(200, {"ok": True})
        raise Problem(404, "Страница не найдена.")

    def do_GET(self):
        try:
            self.serve()
        except Problem as ex:
            self.send(ex.status, {"error": ex.message})
        except (ValueError, RecursionError):
            self.send(400, {"error": "Проверьте параметры запроса."})
        except Exception:
            self.send(503, {"error": "Панель временно недоступна."})

    do_POST = do_GET


class Server(ThreadingHTTPServer):
    def __init__(self, *args):
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(*args)

    def process_request(self, sock, address):
        if not self.slots.acquire(False):
            return self.shutdown_request(sock)
        sock.settimeout(4)
        super().process_request(sock, address)

    def process_request_thread(self, *args):
        try:
            super().process_request_thread(*args)
        finally:
            self.slots.release()

    def handle_error(self, *_):
        pass


def make_server(backend, sessions, port=PORT):
    server = Server((HOST, port), Handler)
    server.backend, server.sessions = backend, sessions
    return server


def login():
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(LOGIN)
        # Не принимать код от посторонней службы.
        code = sock.makefile("rb").read(13).decode("ascii")
        if not re.fullmatch("[0-9a-f]{12}", code):
            raise PermissionError
        return code


def check():
    conn = http.client.HTTPConnection(HOST, PORT, timeout=12)
    try:
        conn.request("POST", "/api/login", json.dumps({"code": login()}),
                     {"Content-Type": "application/json", "Origin": f"http://{HOST}:{PORT}",
                      "X-CG-Panel": "1"})
        response = conn.getresponse()
        response.read()
        if response.status != 200:
            raise ValueError
        cookie = response.getheader("Set-Cookie").split(";")[0]
        conn.request("GET", "/api/state", headers={"Cookie": cookie})
        data = json.loads(conn.getresponse().read())
        conn.request("POST", "/api/logout", "{}", {"Cookie": cookie, "X-CG-Panel": "1",
                     "Origin": f"http://{HOST}:{PORT}", "Content-Type": "application/json"})
        if (conn.getresponse().status != 200 or data["service"] != "on"
                or not all(data[k] for k in ("authz", "sqlite", "monitor"))
                or len(data["enabled"]) != 8):
            raise ValueError
        print("ContainerGuard", data["release"], data["mode"], data["version"],
              "rules", sum(data["enabled"].values()), "events", len(data["events"]), data["timezone"])
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["login", "serve", "check"])
    args = parser.parse_args()
    try:
        if args.command == "login":
            if not sys.stdout.isatty():
                raise PermissionError
            print(f"http://{HOST}:{PORT}/\nОдноразовый код на 60 секунд:", login())
        elif args.command == "check":
            check()
        else:
            os.umask(0o077)
            sessions = Sessions()
            with make_server(Backend(), sessions) as server, login_listener(sessions):
                server.serve_forever()
    except Exception:
        print("Проверьте доступ, состояние панели и службы ContainerGuard.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
