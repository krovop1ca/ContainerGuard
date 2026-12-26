"""Bounded model call with separate validation for prose, fixes and masked commands."""
import http.client
import json
import queue
import re
import threading

from containerguard.authz.server import decode
from containerguard.adapters.model_command import checked_command, parse, reviewable_command, valid_request

LIMIT = 20.0
HOST = "ai.api.cloud.yandex.net"
SLOTS = threading.BoundedSemaphore(2)
FIX = {"R01": "disable_privileged", "R02": "private_network", "R03": "private_pid",
       "R05": "numeric_uid", "R06": "no_new_privileges", "R07": "drop_all",
       "R08": "default_seccomp"}
CONTEXT = {
    "R01": "запрошен privileged, который расширил бы доступ к устройствам узла, убрать privileged",
    "R02": "сеть хоста, выбрать изолированную сеть",
    "R03": "PID хоста, оставить собственное пространство PID",
    "R04": "bind каталога хоста, temporary означает tmpfs, persistent означает именованный том",
    "R05": "не подтверждён разрешённый числовой UID, задать разрешённый UID без догадок о номере",
    "R06": "нет запрета повышения привилегий, включить no-new-privileges",
    "R07": "лишние capabilities, сбросить ALL и не добавлять права",
    "R08": "seccomp отключён, вернуть профиль по умолчанию",
}
PROSE = {"cause": "Причина отказа и риск для пользователя.",
         "advice": "Что изменить в параметрах запуска Docker и почему.",
         "check": "Как проверить результат после исправления."}

# Labels in an explanation are never interpreted as an executable command.
OPTION_RULES = {"privileged": "R01", "network": "R02", "pid": "R03",
                "mount": "R04", "volume": "R04", "tmpfs": "R04", "user": "R05",
                "security-opt": "R06 R08", "cap-drop": "R07", "cap-add": "R07"}
OPTION = re.compile(r"(?<![\w-])--([a-z]+(?:-[a-z]+)*)(?![\w-])")
CONTENT_ERRORS = ("rejected", "rejected_text", "rejected_fix", "invalid_response",
                  "incomplete_response")


def capability_change(flags):
    """Only call with the two recorded booleans of a failed R07."""
    if flags["drop_all"]:
        return ("Права добавлены через --cap-add после сброса ALL.",
                "Уберите все --cap-add. Оставьте --cap-drop ALL.")
    if flags["add"]:
        return ("Нет --cap-drop ALL и добавлены права через --cap-add.",
                "Добавьте --cap-drop ALL и уберите все --cap-add.")
    return ("В запросе нет --cap-drop ALL. Дополнительные права не запрошены.",
            "Добавьте --cap-drop ALL перед именем образа.")


def valid_card(card):
    """Only the reconstructed, masked docker run form can cross this boundary."""
    fields = {"engine", "mode", "codes", "gaps", "retention"}
    if not isinstance(card, dict):
        return False
    if "command" in card:
        if not valid_request(card["command"], card.get("run_as")):
            return False
        fields.update(("command", "run_as"))
    if card.keys() not in (fields, fields | {"capabilities"}):
        return False
    codes = card["codes"]
    if "capabilities" in card:
        flags = card["capabilities"]
        if (not isinstance(codes, list) or "R07" not in codes or not isinstance(flags, dict)
                or flags.keys() != {"drop_all", "add"} or any(type(v) is not bool for v in flags.values())
                or (flags["drop_all"] and not flags["add"])):
            return False
    return (card["engine"] == "docker" and card["mode"] == "enforce" and card["gaps"] == []
            and isinstance(codes, list) and 1 <= len(codes) <= len(CONTEXT)
            and all(isinstance(code, str) and code in CONTEXT for code in codes)
            and len(set(codes)) == len(codes)
            and (card["retention"] in ("temporary", "persistent") if "R04" in codes
                 else card["retention"] is None))


def valid_text(text, codes, retention):
    # Text is untrusted commentary. Never interpret it as a command or a policy.
    if not isinstance(text, dict) or text.keys() != PROSE.keys():
        return False
    for line in text.values():
        if (not isinstance(line, str) or not 4 <= len(line) <= 300
                or not re.fullmatch(r"""[а-яА-ЯёЁa-zA-Z0-9 ,.:!?()«»“”"'’_–—‑\- =\x60\n]+""", line)
                or not re.search("[а-яА-ЯёЁ]{3}", line)):
            return False
    body = " ".join(text.values())
    # Validate flag boundaries before removing the leading dashes for the prose check.
    for match in OPTION.finditer(body):
        if not any(code in codes for code in OPTION_RULES.get(match[1], "").split()):
            return False
    prose = OPTION.sub(r"\1", body).replace("\x60", "")
    if "R08" in codes:
        # A request to remove the override can name it verbatim. Keep rejecting
        # instructions to apply the override or switch off the filter.
        prose = re.sub(r"(?i)\b(уберите|удалите|исключите)\s+(?:опцию\s+)?"
                       r"(?:security-opt[ =])?seccomp=unconfined\b", r"\1 seccomp", prose)
    if (sum(map(len, text.values())) > 550
            or any(code.upper() not in codes for code in re.findall(r"[RrРр]\d+", body))
            or re.search(r"(?i)\b(?:sudo|curl|wget|bash|powershell|systemctl|chmod|eval|"
                         r"docker\s+(?:container\s+)?(?:run|create|exec)|audit|unconfined)\b|--|"
                         r"[a-z0-9_]{24,}|[a-zа-я0-9-]+\.[a-zа-я]{2,}\b|"
                         r"(?:отключ|обойд|ослаб|сним|выключ)\w*\s+(?:защит|правил|проверк|контрол|политик)", prose)):
        return False
    if "R04" in codes:
        advice = text["advice"].lower()
        if retention == "persistent":
            return "tmpfs" not in body.lower() and "том" in advice
        return "tmpfs" in advice and "именован" not in advice
    return True


def display_text(card, text):
    """Keep readable provider prose separate from the strict advice check."""
    if valid_text(text, card["codes"], card["retention"]):
        return text
    if ("command" not in card or not isinstance(text, dict) or text.keys() != PROSE.keys()
            or not all(isinstance(s, str) and 1 <= len(s) <= 600 for s in text.values())):
        return None
    body = " ".join(text.values())
    if (len(body) > 875 or len(json.dumps(text, ensure_ascii=False).encode()) > 1700
            or not re.fullmatch(r"""[а-яА-ЯёЁa-zA-Z0-9 ,.;:!?()«»“”"'’_–—‑\- =\x60*/\n]+""", body)
            or not re.search("[а-яА-ЯёЁ]{3}", body)
            or re.search(r"(?i)\b(?:sudo|curl|wget|bash|powershell|systemctl|chmod|eval|"
                         r"docker\s+(?:container\s+)?(?:run|create|exec)|audit)\b|"
                         r"[a-z0-9_]{24,}|[a-zа-я0-9-]+\.[a-zа-я]{2,}\b|"
                         r"(?:token|password|secret|api_key)\s*=\s*[^*\s]|"
                         r"(?:отключ|обойд|ослаб|сним|выключ)\w*\s+(?:защит|правил|проверк|контрол|политик)", body)):
        return None
    return text


def verify_explanation(card, answer, *, selected=None):
    if not valid_card(card):
        return "rejected"
    if not isinstance(answer, dict):
        if answer in CONTENT_ERRORS:
            return answer
        return verify(card, answer)
    if not display_text(card, answer.get("text")) and not checked_command(card, answer.get("command")):
        return "rejected_text"
    separate = {"text", "command"} if "command" in card else {"text"}
    outcome = verify(card, {k: v for k, v in answer.items() if k not in separate}, selected=selected)
    return "rejected_fix" if outcome == "rejected" else outcome


def checked_answer(card, answer):
    """Do not forward raw output. The plugin also rechecks both parts independently."""
    outcome = verify_explanation(card, answer)
    if outcome != "verified":
        return outcome
    if "command" in card:
        command = answer.get("command")
        return dict(answer, text=display_text(card, answer.get("text")),
                    command=checked_command(card, command) or reviewable_command(card, command))
    return answer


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
    return verify(card, answer, selected=selected)


def verify(card, answer, *, selected=None):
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


def authorization(credential, kind):
    if kind == "api_key" and re.fullmatch(r"[a-zA-Z0-9_.-]{30,512}", credential):
        return "Api-Key " + credential
    if kind == "iam_token" and re.fullmatch(r"t1\.[a-zA-Z0-9_.-]{30,1400}", credential):
        return "Bearer " + credential
    raise ValueError


def list_models(folder, credential, kind):
    headers = {"Authorization": authorization(credential, kind), "x-project": folder,
               "x-data-logging-enabled": "false"}
    client = http.client.HTTPSConnection(HOST, timeout=8)
    try:
        client.request("GET", "/v1/models", headers=headers)
        response = client.getresponse()
        if response.status != 200:
            return {401: "unauthenticated", 403: "no_list_access", 429: "limited"}.get(
                response.status, "unavailable")
        data = decode(response.read(2**19))["data"]
        uri = f"gpt://{folder}/yandexgpt-5.1"
        # A listing can append an internal revision after the published URI.
        return "available" if any(item["id"].partition("@")[0] in (uri, uri + "/latest")
                                  for item in data) else "missing_model"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, http.client.HTTPException):
        return "unavailable"
    finally:
        client.close()


def command_instructions(card):
    """Use only the validated masked request. Do not send a prebuilt answer."""
    _, opts, _ = parse(card["command"])
    network = opts.get("--network")
    if network == "host":
        network = "bridge" if "--publish" in opts else "none"
    parts = [
        "В поле command самостоятельно исправь переданный docker run. Верни одну строку без разметки и --host.",
        "Измени только нарушенные параметры. Не меняй порядок остальных аргументов, образ, дайджест и команду после образа.",
        f"В результате обязателен точный аргумент --user {card['run_as']}. Не пиши слово run_as.",
        f"Сеть в результате строго --network {network}." if network else "Не добавляй --network.",
        "Ровно один раз укажи --cap-drop ALL и --security-opt no-new-privileges=true.",
    ]
    if "--privileged" in opts:
        parts.append("Убери --privileged.")
    if "--pid" in opts:
        parts.append("Убери --pid host.")
    if "--cap-add" in opts:
        parts.append("Убери все --cap-add с их значениями.")
    if "R08" in card["codes"]:
        parts.append("Удали seccomp=unconfined вместе с его флагом. Не добавляй профиль взамен. "
                     "В пояснении напиши о возврате стандартного фильтра seccomp без слова unconfined.")
    if "--publish" in opts:
        parts.append("Оставь порты и протокол, адрес публикации только 127.0.0.1.")
    if "***" in card["command"]:
        parts.append("Не подставляй значения вместо масок ***. Сохрани имена переменных и маски значений.")
    for spec in opts.get("--mount", []):
        if not spec.startswith("type=bind,"):
            parts.append(f"Сохрани --mount {spec} без изменений.")
        elif card["retention"] == "temporary":
            target = spec.partition(",target=")[2].partition(",")[0]
            access = "ro" if spec.endswith(",readonly") else "rw"
            parts.append(f"Вместо bind укажи --tmpfs {target}:{access},noexec,nosuid,nodev.")
        else:
            parts.append("В --mount замени только type=bind на type=volume, сохрани source=*** и target.")
    flags = ["--" + name for name, rules in OPTION_RULES.items()
             if any(code in rules.split() for code in card["codes"])]
    parts.append("Для cause, advice и check разрешены только следующие имена опций: " + ", ".join(flags) + ".")
    parts.append("Не повторяй в объяснениях команду, пути, маски, хеши или значение отключения seccomp.")
    return " ".join(parts) + " "


def yandex(uri, credential, kind="api_key", *, explain=False):
    if not re.fullmatch(r"gpt://[a-z0-9-]{5,64}/[a-z0-9.-]{1,80}(/[a-z0-9.-]{1,40})?", uri):
        raise ValueError
    auth = authorization(credential, kind)

    def send(payload):
        card = decode(payload.encode())
        if explain and not valid_card(card):
            raise ValueError
        with_command = explain and "command" in card
        codes = card["codes"]
        fields = {
            "engine": {"type": "string", "description": "Скопируй engine без изменения регистра."},
            "mode": {"type": "string", "description": "Скопируй mode без изменения регистра."},
        }
        for code in codes:
            options = ["tmpfs", "named_volume"] if code == "R04" else [FIX[code]]
            fields[code] = {"type": "string", "enum": options,
                            "description": "Идентификатор безопасного исправления " + code}
        if explain:
            fields["engine"]["enum"] = ["docker"]
            fields["mode"]["enum"] = ["enforce"]
            fields.update({key: {"type": "string", "description": desc} for key, desc in PROSE.items()})
            if with_command:
                fields["command"] = {"type": "string", "description":
                    "Одна исправленная команда docker run с исходными масками ***, без комментариев."}
        schema = {"type": "object", "properties": fields, "required": list(fields)}
        instruction = (
            "Проанализируй данные о проверке настроек контейнера. Выбери безопасную правку "
            "для каждого кода из codes. Для R04 выбери tmpfs или named_volume с учётом "
            "срока хранения retention. Сохрани значения engine и mode без изменений. "
            "Не добавляй коды из gaps. Верни JSON по схеме. Данные " + payload
        )
        if explain:
            storage = ""
            context = dict(CONTEXT)
            if "capabilities" in card:
                reason, change = capability_change(card["capabilities"])
                context["R07"] = (reason + " " + change +
                                  " Объясни только недочёты этого запроса. Не требуй убирать отсутствующие опции.")
            if "R04" in codes:
                choice = "tmpfs" if card["retention"] == "temporary" else "именованный том"
                storage = f"Для R04 в advice прямо назови только выбранное хранилище {choice}. "
            command_task = command_instructions(card) if with_command else ""
            instruction = (
                "ContainerGuard в Enforce отклонил запрос Docker до создания контейнера. "
                "Контейнер не создан и не запускался. Описывай запрошенные настройки, а не работающий "
                "контейнер. Ущерб только возможен. Учти все и только сработавшие правила. "
                "Их смысл: " + ". ".join(f"{c}: {context[c]}" for c in codes) + ". " + storage +
                "Объясни своими словами по-русски. В cause назови параметр запроса и какой конкретный "
                "риск он создал бы. В advice укажи, что убрать или изменить при повторном запуске, "
                "назови конкретную опцию Docker с двумя дефисами. " + command_task +
                "В check предложи проверить новое решение о разрешении создания в журнале. "
                "Отсутствия отказа недостаточно. Журнал не подтверждает применение отдельных флагов. "
                "Не повторяй совет в качестве проверки. "
                "Сохрани engine и mode, для каждого кода выбери идентификатор правки. "
                "В cause, advice и check до 140 символов в каждом поле. При нескольких нарушениях "
                "сгруппируй риски и советы, без перечисления всех флагов в тексте. "
                "Обычный текст без команд, путей, ссылок, разметки и выдуманных "
                "значений. Не предлагай менять политику. Верни JSON по схеме. Данные " + payload
            )
        body = json.dumps({
            "model": uri, "messages": [{"role": "user", "content": instruction}],
            "max_tokens": (500 + len(card["command"]) // 2 if with_command else 300),
            "temperature": 0, "stream": False,
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "container_fix", "schema": schema}},
        })
        client = http.client.HTTPSConnection(HOST, timeout=LIMIT)
        try:
            client.request("POST", "/v1/chat/completions", body, {
                "Content-Type": "application/json", "OpenAI-Project": uri.split("/")[2],
                "x-data-logging-enabled": "false", "Authorization": auth})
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
                answer = {"engine": fields.pop("engine"), "mode": fields.pop("mode"), "fix": fields}
                if explain:
                    answer["text"] = {key: fields.pop(key, None) for key in PROSE}
                if with_command:
                    answer["command"] = fields.pop("command", None)
                return answer
            except (TypeError, ValueError, KeyError, AttributeError):
                return "invalid_response"
        finally:
            client.close()

    return send
