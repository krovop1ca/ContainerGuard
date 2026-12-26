"""HTTP и Unix-вход в изоляции. Никаких запросов к рабочим службам."""
import http.client
import json
import os
from pathlib import Path
import socket
import threading
from unittest.mock import Mock

import pytest

from containerguard.panel.auth import Sessions, login_listener
from containerguard.panel.main import make_server
from containerguard.panel.backend import Backend, Problem
from containerguard.panel import supervisor

UID = os.getuid()
pytestmark = pytest.mark.simulation


def test_login_peer_revocation_expiration(tmp_path):
    roles = tmp_path / "roles"
    roles.write_text(json.dumps({str(UID + 1): "reviewer"}))
    roles.chmod(0o600)
    now = [12]
    sessions = Sessions(roles, lambda: now[0])
    with pytest.raises(PermissionError):
        sessions.issue(UID + 2)
    with login_listener(sessions, str(tmp_path / "socket")) as listener:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(str(tmp_path / "socket"))
            code = sock.recv(32).decode()
        listener.shutdown()
    token = sessions.redeem(code)
    assert sessions.who(token) == (UID, "admin")
    expired = sessions.issue(UID)
    now[0] += 60
    with pytest.raises(PermissionError):
        sessions.redeem(expired)
    viewer = sessions.redeem(sessions.issue(UID + 1))
    roles.unlink()
    with pytest.raises(PermissionError):
        sessions.who(viewer)
    now[0] += 3600
    with pytest.raises(PermissionError):
        sessions.who(token)


def test_http(tmp_path):
    roles = tmp_path / "roles"
    roles.write_text(json.dumps({str(UID + 1): "operator"}))
    roles.chmod(0o600)
    sessions = Sessions(roles)
    fake = Mock(return_value={"service": "off"})
    api = Backend(tmp_path / "none", Mock(), fake)
    with make_server(api, sessions, 0) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host, port = server.server_address
        assert host == "127.0.0.1"
        origin = f"http://{host}:{port}"

        def http_call(path, code, payload=None, cookie="", **headers):
            with_conn = http.client.HTTPConnection(host, port, timeout=3)
            try:
                opts = {"Cookie": cookie}
                if payload is not None:
                    opts.update({"X-CG-Panel": "1", "Origin": origin, "Content-Type": "application/json"})
                if isinstance(payload, dict):
                    payload = json.dumps(payload)
                opts.update(headers)
                with_conn.request("POST" if payload is not None else "GET", path, payload, headers=opts)
                response = with_conn.getresponse()
                body = response.read()
                assert response.status == code
                assert b"Traceback" not in body
                return dict(response.getheaders()), body
            finally:
                with_conn.close()

        for path in ("/", "/style.css", "/app.js", "/mask.png"):
            headers, body = http_call(path, 200)
            assert body and headers["Cache-Control"] == "no-store"
            assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        http_call("/api/state", 401)
        http_call("/api/explain", 401, {})
        http_call("/.state/guard.sqlite3", 401)
        http_call("/api/state", 403, Host="example.org")
        http_call("/api/login", 403, {}, Origin="http://example.org")
        http_call("/api/login", 403, {}, **{"X-CG-Panel": ""})
        http_call("/api/login", 400, '{"code":1,"code":2}')
        http_call("/api/login", 400, " " * 2049)
        for other in (0, 1):
            login = {"code": sessions.issue(UID + other)}
            headers, body = http_call("/api/login", 200, login)
            assert "HttpOnly" in headers["Set-Cookie"] and "SameSite=Strict" in headers["Set-Cookie"]
            assert json.loads(body) == {"ok": True}
            key = headers["Set-Cookie"].split(";")[0]
            http_call("/api/login", 401, login)
            query = {"stage": "local", "id": "a" * 32}
            http_call("/api/explain", 403, query, key, Origin="null")
            http_call("/api/explain", 400, dict(query, viewer=UID), key)
            _, body = http_call("/api/state", 200, cookie=key)
            assert json.loads(body)["role"] == ("operator" if other else "admin")
            http_call("/api/action", 403, {"action": "stop", "confirm": True}, key, Origin="null")
            http_call("/api/action", 403 if other else 400, {"action": "stop"}, key)
            http_call("/api/action", 403 if other else 400, {"action": "exec"}, key)
            http_call("/api/action", 403 if other else 400, {"action": "start", "unit": "other"}, key)
            http_call("/api/action", 403 if other else 400, {"action": "set-rules", "enabled": {}}, key)
            http_call("/api/logout", 200, {}, key)
            http_call("/api/state", 401, cookie=key)
        assert all(call.args == ("status",) for call in fake.call_args_list)
        assert not api.control.called
        server.shutdown()


def test_repeat_and_timeout(tmp_path):
    api = Backend(tmp_path / "none", Mock(), Mock(side_effect=TimeoutError))
    with api.lock, pytest.raises(Problem) as ex:
        api.action(UID, "admin", {"action": "start"})
    assert ex.value.status == 409
    with pytest.raises(Problem) as ex:
        api.action(UID, "admin", {"action": "start"})
    assert ex.value.status == 503
    assert not api.lock.locked()


def test_no_stop_if_busy(monkeypatch):
    worker = supervisor.Worker()
    worker.phase = "on"
    worker.child = Mock()
    worker.child.poll.return_value = None
    monkeypatch.setattr(supervisor, "load", lambda _: Mock(version="old"))
    monkeypatch.setattr(supervisor, "request", lambda _: {"data": {"version": "old"}})
    monkeypatch.setattr(supervisor, "idle", lambda: False)
    for action in ("stop", "restart", "remove", "start"):
        with pytest.raises(ValueError):
            worker.execute(action)
    worker.child.terminate.assert_not_called()
    assert worker.status()["service"] == "on"
