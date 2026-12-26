# ContainerGuard

ContainerGuard проверяет настройки контейнеров в отдельном учебном Docker Engine. Восемь правил R01–R08 охватывают привилегии, сеть и PID хоста, подключения каталогов, UID, запрет повышения привилегий, capabilities и seccomp. Docker CLI и Compose работают через один учебный сокет. Для Podman и containerd с nerdctl доступен аудит снимков.

```mermaid
flowchart LR
    Client["Docker CLI / Compose"] --> Socket["Учебный Unix-сокет"]
    Socket --> Engine["Docker Engine"]
    Engine -->|Запрос AuthZ| Guard["ContainerGuard · R01–R08"]
    Guard -->|Решение| Engine
    Guard --> Journal[("Журнал SQLite")]
    Journal --> Panel["CLI и локальная панель"]
```

## Установка

Нужна выделенная Debian x86-64 с systemd, Bash, Git, sudo, curl, tar, flock, Python 3, Docker Engine с AuthZ и Docker Compose V2. Подготовьте `uv` 0.14.0 для Linux x86-64 в `PATH`. Установщик сверяет его SHA-256 и использует Python 3.12.16 и зависимости из `uv.lock`. Для первой сборки нужен доступ к источникам зависимостей.

Работайте от обычного пользователя с правом sudo и собственной основной группой. Выберите каталог без пробелов и кириллицы. Клонирование по HTTPS доступно без входа в GitHub. Для установки используйте клон Git. В ZIP-архиве нет истории Git, которая нужна установщику.

Для OS Login при отсутствии владельца в общем списке NSS нужны совпадающие UID и GID, одноимённая личная группа и владелец как её единственный явно указанный участник. Если системная шина недоступна с обычными правами, установщик читает состояние служб через `sudo -n`.

```bash
git clone --branch main --single-branch https://github.com/krovop1ca/ContainerGuard.git
cd ContainerGuard
bash deploy/install.sh check
bash deploy/install.sh install
```

`check` собирает выпуск из `git archive HEAD`, выполняет тесты компонентов и проверяет юниты systemd. `install` устанавливает службы `cg10-plugin`, `cg10-engine` и `cg10-panel`.

### Контекст Docker после установки

После успешной установки или обновления клиент Docker владельца автоматически выбирает контекст `containerguard` с адресом `unix:///run/cg10-control/client.sock`. Обычные `docker run`, `docker ps` и `docker compose` работают через ContainerGuard. В новом терминале проверьте `docker context show` и `docker info --format '{{json .Plugins.Authorization}}'`. Ожидаются `containerguard` и `["cg10"]`.

При повторном `install` подходящий контекст используется снова. Если имя занято другим подключением, установка прерывается до смены служб. Команды `check` и `rollback` не переключают контекст. Для ручного возврата выполните `docker context use default` или укажите прежнее имя из `docker context ls`. Для повторного выбора используйте `docker context use containerguard`. Явные параметры, переменные `DOCKER_HOST` и `DOCKER_CONTEXT` могут переопределять выбор. Настройка относится к профилю владельца. Службы штатного Docker и профили других пользователей не меняются.

## Политика и CLI

Исходный профиль в [configs/policy.yaml](configs/policy.yaml) включает все восемь правил. В `enforce` нарушение блокирует операцию, в `audit` ContainerGuard записывает предупреждение и разрешает операцию. Для смены режима администратор правит `.state/policy.yaml`, затем выполняет `.venv/bin/guard reload`. Отключение отдельных правил через YAML требует `reload --confirm-disable`.

```bash
.venv/bin/guard status
.venv/bin/guard rules
.venv/bin/guard logs
.venv/bin/guard-panel check
.venv/bin/guard-panel login
```

## Локальная панель

Откройте [http://127.0.0.1:8765/](http://127.0.0.1:8765/) в браузере этой ВМ и введите одноразовый код в течение 60 секунд. В панели доступны обзор, графики, политика, журнал, состояние службы и вкладка «Проверка правил».

Во вкладке восемь пар «отказ и исправление». Кнопка копирует одну команду, а при отказе браузера панель предлагает выделенный текст. Для ручного прогона проверьте Enforce и восемь включённых правил. В терминале из корня клона проверьте контекст и плагин по инструкции выше. Если нужен демонстрационный образ, загрузите его в этот учебный Docker командой `docker pull --platform linux/amd64 "$(awk '/^    image:/ {print $2}' examples/compose.yaml)"`. Затем по одной вставляйте команды в тот же терминал и сверяйте результат с журналом.

Вкладка с 16 командами проверена в браузере на VMware с Debian 12.

Для доступа к панели удалённой ВМ откройте с локального компьютера SSH-туннель.

```bash
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:8765:127.0.0.1:8765 user@vm
```

В корне установленного клона на ВМ выполните `.venv/bin/guard-panel login`. Откройте [http://127.0.0.1:8765/](http://127.0.0.1:8765/) в браузере локального компьютера и введите код. Панель доступна через туннель, внешний порт для неё открывать не нужно.
