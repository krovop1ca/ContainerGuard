"""Transport process. The credential enters over stdin and stays in this process."""
import ctypes
import json
import re
import sys

from containerguard.authz.server import decode
from containerguard.cli import model

MODEL = "yandexgpt-5.1"


def protect_memory():
    if sys.platform == "linux":
        # PR_SET_DUMPABLE blocks core dumps and inspection by sibling processes of this UID.
        if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "Cannot disable process dumps")


def main():
    protect_memory()
    initial = decode(sys.stdin.buffer.readline(2048))
    folder, credential, kind = (initial[k] for k in ("folder", "credential", "kind"))
    if not re.fullmatch(r"[a-z0-9-]{5,64}", folder):
        raise ValueError
    status = model.list_models(folder, credential, kind)
    print(json.dumps(status), flush=True)
    if status != "available":
        return
    provider = model.yandex(f"gpt://{folder}/{MODEL}", credential, kind, explain=True)
    while True:
        raw = sys.stdin.buffer.readline(4096)
        if not raw:
            return
        card = decode(raw)
        if not model.valid_card(card):
            raise PermissionError
        try:
            answer = provider(json.dumps(card, separators=(",", ":")))
        except TimeoutError:
            answer = "timeout"
        except Exception:
            answer = "unavailable"
        # Return only recognized results. Never return the raw provider payload.
        result = model.checked_answer(card, answer)
        print(json.dumps(result), flush=True)
        if not isinstance(result, dict) and result not in model.CONTENT_ERRORS:
            return


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
