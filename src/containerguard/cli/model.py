"""Bounded model call with a small, verifiable vocabulary. No command execution."""
import http.client
import json
import queue
import re
import threading

from containerguard.authz.server import decode

LIMIT = 20.0
SLOTS = threading.BoundedSemaphore(2)
FIX = {"R01": "disable_privileged", "R02": "private_network", "R03": "private_pid",
       "R05": "numeric_uid", "R06": "no_new_privileges", "R07": "drop_all",
       "R08": "default_seccomp"}


def select(card, provider, limit=LIMIT, *, selected=None):
    result = queue.Queue(maxsize=1)
    if not SLOTS.acquire(False):
        return "busy"

    def run():
        try:
            result.put(provider(json.dumps(card, separators=(",", ":"))))
        except TimeoutError:
            result.put("timeout")
        except Exception:
            result.put("unavailable")
        finally:
            SLOTS.release()

    threading.Thread(target=run, daemon=True).start()
    try:
        answer = result.get(timeout=limit)
    except queue.Empty:
        return "timeout"
    if answer in ("timeout", "unavailable", "unauthenticated", "forbidden",
                  "invalid_request", "limited", "invalid_response", "incomplete_response"):
        return answer
    expected = {code: FIX.get(code, "tmpfs" if card["retention"] == "temporary"
                              else "named_volume") for code in card["codes"]}
    # Only verified choices can select a local render template.
    if answer != {"engine":card["engine"], "mode":card["mode"], "fix":expected}:
        return "rejected"
    if selected is not None:
        selected.update(answer["fix"])
    return "verified"


def yandex(uri, credential):
    if not re.fullmatch(r"gpt://[a-z0-9-]{5,64}/[a-z0-9.-]{1,80}(/[a-z0-9.-]{1,40})?", uri):
        raise ValueError
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{30,512}", credential):
        raise ValueError

    def send(payload):
        codes = decode(payload.encode())["codes"]
        fields = {
            "engine": {"type": "string", "description": "Скопируй engine без изменения регистра."},
            "mode": {"type": "string", "description": "Скопируй mode без изменения регистра."},
        }
        for code in codes:
            options = ["tmpfs", "named_volume"] if code == "R04" else [FIX[code]]
            fields[code] = {"type": "string", "enum": options,
                            "description": "Идентификатор безопасного исправления " + code}
        schema = {"type": "object", "properties": fields, "required": list(fields)}
        instruction = (
            "Проанализируй данные о проверке настроек контейнера. Выбери безопасную правку "
            "для каждого кода из codes. Для R04 выбери tmpfs или named_volume с учётом "
            "срока хранения retention. Сохрани значения engine и mode без изменений. "
            "Не добавляй коды из gaps. Верни JSON по схеме. Данные " + payload
        )
        body = json.dumps({
            "model": uri, "messages": [{"role": "user", "content": instruction}],
            "max_tokens": 300, "temperature": 0, "stream": False,
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "container_fix", "schema": schema}},
        })
        client = http.client.HTTPSConnection("ai.api.cloud.yandex.net", timeout=LIMIT)
        try:
            client.request("POST", "/v1/chat/completions", body, {
                "Content-Type": "application/json", "OpenAI-Project": uri.split("/")[2],
                "Authorization": "Api-Key " + credential})
            resp = client.getresponse()
            if resp.status != 200:
                return {401: "unauthenticated", 403: "forbidden",
                        400: "invalid_request", 429: "limited"}.get(resp.status, "unavailable")
            try:
                data = decode(resp.read(65536))
                choice, = data["choices"]
                if choice["finish_reason"] != "stop" or choice["message"]["role"] != "assistant":
                    return "incomplete_response"
                content = choice["message"]["content"]
                if not isinstance(content, str):
                    return "invalid_response"
                fields = decode(content.encode())
                return {"engine": fields.pop("engine"), "mode": fields.pop("mode"), "fix": fields}
            except (TypeError, ValueError, KeyError, AttributeError):
                return "invalid_response"
        finally:
            client.close()

    return send
