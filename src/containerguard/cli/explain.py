"""Local explanations only. No raw fields or external model calls."""
ADVICE = {
    "R01": "Отключите privileged и проверьте работу с минимальными правами.",
    "R02": "Отключите сеть хоста. Для probe достаточно network_mode=none.",
    "R03": "Используйте собственное пространство PID контейнера.",
    "R05": "Укажите разрешённый числовой UID и проверьте запись от его имени.",
    "R06": "Включите no-new-privileges=true.",
    "R07": "Укажите cap_drop ALL и уберите cap_add.",
    "R08": "Верните штатный профиль seccomp.",
}


def advice(code, retention=None):
    if code != "R04":
        return ADVICE[code]
    if retention == "persistent":
        return "Выберите именованный том и проверьте сохранность на тестовой копии после пересоздания."
    if retention == "temporary":
        return "Используйте tmpfs в /work с правом записи для указанного UID."
    return ("Нужны ли данные после удаления контейнера? Для временных данных подходит tmpfs, "
            "для постоянных - именованный том с проверкой сохранности.")


def explain(check, retention):
    result = {"source": "local", "id": check["id"], "engine": check["source"],
              "mode": check["effective"], "action": check["action"]}
    issues = [{"code": r["code"], "reason": r["reason"],
               "advice": advice(r["code"], retention)}
              for r in check["rules"] if r["violated"]]
    result["issues"] = issues
    if check["error"]:
        result["note"] = "Техническая ошибка проверки, вывод по правилам недоступен."
    elif not issues:
        result["note"] = "Подтверждённых нарушений нет."
    return result
