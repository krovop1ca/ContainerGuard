"""guard client. No access to files, Docker or SQLite is needed."""
import argparse
import json
import socket
import sys

from .control import ADDRESS, COMMANDS


def request(data, address=ADDRESS):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(26 if "model_uri" in data or data.get("stage") == "proposal" else 8)
        sock.connect(address)
        sock.sendall(json.dumps(data, ensure_ascii=False).encode() + b"\n")
        with sock.makefile("rb") as stream:
            return json.loads(stream.readline(2**21))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="guard", description="Контроль параметров контейнеров")
    subs = parser.add_subparsers(dest="command", required=True)
    for cmd in COMMANDS:
        sub = subs.add_parser(cmd)
        if cmd == "reload":
            sub.add_argument("--confirm-disable", dest="confirm", action="store_true",
                             help="Подтвердить отключение правил, указанных в YAML")
        if cmd in ("logs", "violations", "stats"):
            sub.add_argument("--op", choices=("create", "start", "restart", "snapshot"))
            sub.add_argument("--since", type=int, help="С начала интервала, наносекунды Unix")
            sub.add_argument("--until", type=int, help="До конца интервала, наносекунды Unix")
        if cmd in ("logs", "violations", "inspect", "explain"):
            sub.add_argument("id", nargs="?")
        if cmd == "inspect":
            sub.add_argument("--source", choices=("docker", "podman", "containerd"))
        if cmd == "explain":
            sub.add_argument("--retention", choices=("temporary", "persistent"))
            sub.add_argument("--days", type=int)
            sub.add_argument("--model-uri", help="Согласованный платный запрос к Yandex AI Studio")
    data = {k: v for k, v in vars(parser.parse_args(argv)).items() if v is not None}
    try:
        if data.get("model_uri"):
            if not (sys.stdin.isatty() and data.get("id")):
                parser.error("Нужны терминал и ID решения")
            import getpass
            data["credential"] = getpass.getpass("Ключ API для одного запроса: ")
        response = request(data)
    except (OSError, ValueError):
        print("Нет подключения к службе ContainerGuard или недостаточно прав", file=sys.stderr)
        return 2
    if not response["ok"]:
        print(response["error"], file=sys.stderr)
        return 1
    print(json.dumps(response["data"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
