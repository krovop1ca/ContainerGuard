"""Выборка для панели из одного снимка SQLite без миграций и записи в журнал."""
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import time


LIMIT = 10_000
MS = 1_000_000  # метки SQLite хранятся в наносекундах Unix
RULES = {f"R0{i}": i for i in range(1, 9)}
OUTCOMES = {"allow": "allow", "deny": "deny", "error": "err", "warn": "warn",
            "observed": "observed"}
OPERATIONS = {"startup": "Загрузка политики при запуске", "reload": "Загрузка политики",
              "set-rules": "Изменение правил", "cli": "Запрос CLI", "snapshot": "Снимок"}
RESULTS = {"ok": "выполнено", "denied": "доступ запрещён", "invalid": "ошибка проверки",
           "conflict": "конфликт версий", "confirmation": "требуется подтверждение"}

# Для create показываем первый наблюдаемый запуск созданного объекта. Для start и
# restart ищем событие строго между решением и ответом, чтобы не приписать
# запросу более поздний перезапуск. HTTP 204 сам по себе факт запуска не доказывает.
CHECKS = """
WITH recent AS (
    SELECT c.id, c.rowid AS seq, c.ts, c.source, c.scope, c.op, c.version, c.effective,
           c.action, c.error, e.status, e.ts AS answered, COALESCE(e.object_id, c.ref) AS ref
    FROM checks c LEFT JOIN engine_results e ON e.check_id=c.id
    WHERE :subject IS NULL OR c.subject=:subject
    ORDER BY c.ts DESC,c.rowid DESC LIMIT :limit
), observed AS (
    SELECT c.*,
        (SELECT group_concat(r.code) FROM rule_results r
            LEFT JOIN gaps g USING(check_id,code)
            WHERE r.check_id=c.id AND r.violated=1 AND g.code IS NULL) AS hits,
        (SELECT group_concat(code) FROM gaps WHERE check_id=c.id) AS missing,
        CASE WHEN c.source='docker' AND c.action IN ('allow','warn')
            AND ((c.op='create' AND c.status=201) OR
                 (c.op IN ('start','restart') AND c.status=204))
            AND (:subject IS NULL OR EXISTS (
                SELECT 1 FROM objects o JOIN checks owner ON owner.id=o.origin
                WHERE o.id=c.ref AND owner.subject=:subject
                    AND owner.source=c.source AND owner.scope=c.scope))
        THEN (SELECT r.ts FROM runtime_events r
            WHERE r.source=c.source AND r.scope=c.scope AND r.object_id=c.ref
                AND r.ts>=c.ts AND r.action='start' AND (c.op='create' OR r.ts<=c.answered)
            ORDER BY r.ts LIMIT 1) END AS started
    FROM recent c
)
SELECT c.*, (SELECT CASE WHEN r.action='die' THEN r.exit_code END
             FROM runtime_events r
             WHERE r.source=c.source AND r.scope=c.scope AND r.object_id=c.ref
                 AND r.ts>c.started AND r.action IN ('die','start','destroy')
             ORDER BY r.ts LIMIT 1) AS exit_code
FROM observed c ORDER BY c.ts DESC,c.seq DESC
"""


def _flags(raw):
    try:
        flags = json.loads(raw)
        if (type(flags) is dict and flags.keys() == RULES.keys()
                and all(type(value) is bool for value in flags.values())):
            return [n for code, n in RULES.items() if flags[code]]
    except (ValueError, TypeError):
        pass
    return None


def _codes(codes):
    return sorted(RULES[code] for code in (codes or "").split(",") if code in RULES)


def _result(op, out, status, started):
    if out == "err":
        return "Технический отказ"
    if out == "deny":
        return "Не создан" if op == "create" else "Запрос отклонён"
    if op == "snapshot":
        return "Снимок"
    if started is not None:
        return "Запуск подтверждён"
    if status is None:
        return "Нет данных"
    if status >= 400:
        return f"Ошибка {status}"
    if op == "create" and status == 201:
        return "Создан"
    return f"HTTP {status}"


def _event(row, policies):
    key, version = row["id"], row["version"]
    op, source, mode = row["op"], row["source"], row["effective"]
    out = OUTCOMES.get(row["action"])
    if not (re.fullmatch("[a-f0-9]{32}", key) and out
            and op in ("create", "start", "restart", "unknown", "snapshot")
            and source in ("docker", "podman", "containerd")
            and mode in ("audit", "enforce")):
        raise sqlite3.DataError("invalid check")
    ref = row["ref"]
    name = ref[:12] if ref and re.fullmatch("[a-f0-9]{64}", ref) else "Запрос " + key[:8]
    status = row["status"] if op != "snapshot" and out in ("allow", "warn") else None
    if type(status) is not int or not 100 <= status <= 599:
        status = None
    started = row["started"] // MS if row["started"] is not None else None
    # До введения переключателей действовал полный профиль, кроме прототипа R04.
    enabled = policies.get(version, [4] if version == "r04-v1" else list(RULES.values()))
    if not re.fullmatch("[a-zA-Z0-9_.-]{1,64}", version):
        version, enabled = "Нет данных", None
    return dict(id=key, ts=row["ts"] // MS, name=name, source=source, op=op, out=out,
                version=version, mode=mode, enabled=enabled,
                rs=_codes(row["hits"]), gaps=_codes(row["missing"]), status=status,
                started=started, exitCode=row["exit_code"] if type(row["exit_code"]) is int else None,
                result=_result(op, out, status, started),
                error="incomplete" if row["error"] == "incomplete" else None, log=None)


def _logs(admin, events):
    logs = []
    for ts, op, outcome in admin:
        if op in OPERATIONS and outcome in RESULTS:
            logs.append(dict(ts=ts // MS, level="INFO" if outcome == "ok" else "WARN",
                             msg=f"{OPERATIONS[op]} · {RESULTS[outcome]}"))
    for event in events:
        if event["out"] == "err":
            logs.append(dict(ts=event["ts"], level="ERROR",
                             msg=f"Технический отказ · {event['op']} · {event['id'][:8]}"))
    return sorted(logs, key=lambda row: row["ts"], reverse=True)[:50]


def _gaps(intervals):
    """При повторном обрыве монитор может снова указать ту же последнюю метку."""
    result = []
    for since, resumed in intervals:
        if since is None or (resumed is not None and resumed <= since):
            continue
        start = since // MS
        end = (resumed + MS - 1) // MS if resumed is not None else None
        if result and start <= result[-1]["to"]:
            result[-1]["to"] = max(result[-1]["to"], end) if end is not None else None
        else:
            result.append({"from": start, "to": end})
        if end is None:
            break
    return result


def read_events(db_path, uid, role):
    """Направлять сюда только проверенную сервером пару UID и роли."""
    if role not in ("admin", "reviewer", "operator") or type(uid) is not int or not 0 <= uid < 2**31:
        raise PermissionError
    subject = uid if role == "operator" else None
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as con:
        # Ограничиваем время удержания блокировки чтения на пути записи решений.
        deadline = time.monotonic() + 0.5
        con.set_progress_handler(lambda: time.monotonic() > deadline, 5000)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("BEGIN")
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        rows = con.execute(CHECKS, {"subject": subject, "limit": LIMIT + 1}).fetchall()
        attempts = dict(con.execute("""SELECT check_id,
                CASE WHEN MAX(source='yandex' AND outcome='verified') THEN 'saved' ELSE 'attempted' END
                FROM explanations WHERE check_id IS NOT NULL AND
                (source='yandex' OR outcome GLOB 'yandex_*') GROUP BY check_id""")) \
            if "explanations" in tables else {}
        flags = con.execute("SELECT version,enabled FROM policy_rule_state").fetchall() \
            if "policy_rule_state" in tables else []
        gaps = con.execute("SELECT since,resumed FROM stream_gaps ORDER BY since").fetchall() \
            if "stream_gaps" in tables else []
        startup, = con.execute("""SELECT MIN(ts) FROM admin_events
                                 WHERE operation='startup' AND outcome='ok'""").fetchone()
        admin = con.execute("""SELECT ts,operation,outcome FROM admin_events
                               ORDER BY ts DESC,id DESC LIMIT 50""").fetchall() if subject is None else []

    policies = {version: _flags(raw) for version, raw in flags}
    events = [_event(row, policies) for row in rows[:LIMIT]]
    for event, row in zip(events, rows):
        if event["rs"]:
            event["ai"] = attempts.get(event["id"]) or (
                "eligible" if row["scope"] == "cg10" and row["source"] == "docker"
                and row["effective"] == "enforce" and row["op"] == "create"
                and row["action"] == "deny" and not row["error"] and not row["missing"]
                else "unsupported")
    since = startup // MS if startup is not None else None
    if len(rows) > LIMIT:
        since = rows[-1]["ts"] // MS + 1
    elif events:
        since = min(since, events[-1]["ts"]) if since is not None else events[-1]["ts"]
    return {"events": events, "since": since, "logs": _logs(admin, events), "gaps": _gaps(gaps)}
