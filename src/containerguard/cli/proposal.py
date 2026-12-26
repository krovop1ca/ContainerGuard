"""Разовый транспорт учебного опыта R04. Не запускается вместе с панелью."""
import json
import os
from pathlib import Path
import re
import socket
import struct
import time

from containerguard.authz.server import decode
from . import model

ADDRESS = Path("/run/cg10-adviser/proposal.sock")


def peer_uid(conn):
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def receive(conn):
    with conn.makefile("rb") as stream:
        return decode(stream.readline(2048))


def send(conn, data):
    conn.sendall(json.dumps(data).encode() + b"\n")


def exchange(key, payload):
    """Плагин соединяется только с выделенной локальной учётной записью."""
    import pwd
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(model.LIMIT)
        conn.connect(str(ADDRESS))
        if peer_uid(conn) != pwd.getpwnam("cg10-adviser").pw_uid:
            raise PermissionError
        send(conn, dict(id=key, card=json.loads(payload)))
        return receive(conn)["result"]


def authorize(request, key):
    card = request.get("card")
    if (request.keys() != {"id", "card"} or request["id"] != key or not isinstance(card, dict)
            or card.get("retention") not in ("temporary", "persistent")
            or card != dict(engine="docker", mode="enforce", codes=["R04"], gaps=[],
                            retention=card["retention"])):
        raise PermissionError
    return json.dumps(card, separators=(",", ":"))


def once():
    """Запуск только отдельной службой с собственными каталогами и LoadCredential."""
    import pwd
    uid = int(os.environ["CG10_PLUGIN_UID"])
    key = os.environ["CG10_PANEL_EXAMPLE"]
    folder = os.environ["CG10_AI_FOLDER"]
    if (uid <= 0 or uid == os.getuid() or os.getuid() != pwd.getpwnam("cg10-adviser").pw_uid
            or not re.fullmatch("[0-9a-f]{32}", key) or not re.fullmatch("[a-z0-9-]{5,64}", folder)):
        raise ValueError
    credential = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "yandex"
    provider = model.yandex(f"gpt://{folder}/yandexgpt-5.1", credential.read_text().strip())
    marker = Path("/var/lib/cg10-adviser") / key
    if marker.exists():
        return
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(ADDRESS))
        try:
            ADDRESS.chmod(0o660)
            server.listen(1)
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                server.settimeout(max(.01, deadline - time.monotonic()))
                conn, _ = server.accept()
                with conn:
                    if peer_uid(conn) != uid:
                        continue
                    conn.settimeout(3)
                    payload = authorize(receive(conn), key)
                    # Занимаем попытку до обращения к провайдеру, включая тайм-аут.
                    marker.touch(mode=0o600, exist_ok=False)
                    send(conn, {"result": provider(payload)})
                    return
        finally:
            ADDRESS.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        once()
    except Exception:
        raise SystemExit("Транспорт модели недоступен.") from None
