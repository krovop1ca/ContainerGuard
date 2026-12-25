"""One interactive request on the owner's VM. Never put credentials in argv."""
from getpass import getpass
import json
import os
from pathlib import Path
import re
import sys

from containerguard.cli.main import request
from containerguard.cli.model import yandex

if not (sys.stdin.isatty() and sys.stderr.isatty()):
    raise SystemExit("Требуется интерактивный терминал")
key = sys.argv[1]
if not re.fullmatch("[a-f0-9]{32}", key):
    raise SystemExit("Неверный ID")
row, = request({"command":"logs", "id":key})["data"]
assert row["mode"]=="enforce" and row["action"]=="deny" and row["source"]=="docker"
assert [r["code"] for r in row["rules"] if r["violated"]] == ["R04"]
marker = Path(".state")/("requested-"+key)
if marker.exists():
    raise SystemExit("Попытка уже зарегистрирована")
folder = input("Идентификатор каталога Yandex Cloud: ").strip()
uri = "gpt://" + folder + "/yandexgpt-5.1"
secret = getpass("Секрет API (ввод скрыт): ")
try:
    yandex(uri, secret)
except ValueError:
    raise SystemExit("Проверьте каталог и секрет API, запрос не отправлен") from None
os.umask(0o077)
with marker.open("x") as stream:
    stream.write("pending")
try:
    reply = request(dict(command="explain", id=key, retention="temporary",
                         model_uri=uri, credential=secret))
finally:
    del secret
if not reply["ok"]:
    raise SystemExit("Проверить журнал обращения, повторно не отправлять")
answer = reply["data"]
marker.write_text(str(answer["request_id"]))
print(json.dumps(answer, ensure_ascii=False, indent=2))
