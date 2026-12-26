"""Выбор проверенного Docker для владельца установки. Выполняется без sudo."""
import json
import os
from pathlib import Path
import subprocess
import sys


NAME = "containerguard"
HOST = "unix:///run/cg10-control/client.sock"
INFO = "{{.DockerRootDir}} {{json .Plugins.Authorization}}"
EXPECTED = '/var/lib/cg10-engine/data ["cg10"]'


class ContextError(Exception):
    pass


def docker(*args):
    try:
        result = subprocess.run(["docker", *args], check=True, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, timeout=10)
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise ContextError("Ошибка Docker CLI при настройке контекста.") from exc
    return result.stdout.strip()


def validate_profile(directory):
    config = directory / "config.json"
    for path in (directory, config, directory / "contexts"):
        if path.is_symlink() or (path.exists() and path.stat().st_uid != os.getuid()):
            raise ContextError("Проверьте владельца и ссылки в профиле Docker CLI.")
    if config.exists():
        if not config.is_file():
            raise ContextError("Нет обычного файла настроек Docker CLI.")
        # Docker CLI can ignore invalid JSON and overwrite it on context use.
        if not isinstance(json.loads(config.read_bytes()), dict):
            raise ContextError("Неверный формат профиля Docker CLI.")


def check_endpoint():
    if docker("context", "inspect", NAME, "--format", "{{.Endpoints.docker.Host}}") != HOST:
        raise ContextError("Имя containerguard занято другим подключением. "
                           "Сохраните его под другим именем и повторите установку.")


def configure(activate):
    exists = NAME in docker("context", "ls", "--format", "{{.Name}}").splitlines()
    if exists:
        check_endpoint()
    if not activate:
        return
    previous = docker("context", "show")
    if not previous or previous.startswith("-") or "\n" in previous:
        raise ContextError("Не удалось определить прежний контекст Docker.")
    # Never contact a foreign endpoint found under the expected context name.
    if docker("--host=" + HOST, "info", "--format", INFO) != EXPECTED:
        raise ContextError("Не подтверждены корень данных и AuthZ учебного Docker.")
    created = switching = False
    try:
        if not exists:
            docker("context", "create", NAME, "--description", "ContainerGuard",
                   "--docker", "host=" + HOST)
            created = True
        check_endpoint()
        if docker("--context", NAME, "info", "--format", INFO) != EXPECTED:
            raise ContextError("Контекст не подтвердил учебный Docker с AuthZ.")
        if previous != NAME:
            switching = True
            docker("context", "use", NAME)
        if (docker("context", "show") != NAME or
                docker("info", "--format", INFO) != EXPECTED):
            raise ContextError("Не удалось подтвердить выбор Docker по умолчанию.")
    except (ContextError, KeyboardInterrupt):
        try:
            if switching and docker("context", "show") == NAME:
                docker("context", "use", previous)
            if created and docker("context", "show") != NAME:
                check_endpoint()
                docker("context", "rm", NAME)
        except ContextError as exc:
            raise ContextError("Проверьте состояние Docker CLI через docker context ls. "
                               "Возврат к прежним настройкам не подтверждён.") from exc
        raise
    print("Контекст containerguard выбран. Проверены Docker и плагин cg10.")


def main(action, profile):
    # lab-client.sh sets a private DOCKER_CONFIG and DOCKER_HOST for service checks.
    # Select the caller's profile instead and verify it without shell overrides.
    directory = Path(profile).absolute()
    if directory.resolve() == (Path.cwd() / ".state/docker-client").resolve():
        directory = Path.home() / ".docker"
    validate_profile(directory)
    os.environ["DOCKER_CONFIG"] = str(directory)
    for key in ("DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_API_VERSION",
                "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        os.environ.pop(key, None)
    configure(action == "activate")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("preflight", "activate") or os.getuid() == 0:
        sys.exit("Запустите deploy/install.sh от владельца установки.")
    try:
        main(*sys.argv[1:])
    except ContextError as error:
        sys.exit("ContainerGuard: " + str(error))
    except (OSError, ValueError):
        sys.exit("ContainerGuard: проверьте доступ и формат конфигурации Docker CLI.")
