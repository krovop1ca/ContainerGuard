"""Разрешённые параметры отказа Docker без исходных команд, путей хоста и значений Env."""
import re
import shlex

MASK = "***"
BUSYBOX = "docker.io/library/busybox:1.36.1@sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f"
PUBLIC = re.compile(
    r"(?:docker\.io/(?:library/)?)?(?:nginx|busybox|alpine|debian|ubuntu|redis|postgres|"
    r"mysql|mariadb|httpd|node|python|hello-world|memcached|caddy|traefik|rabbitmq|golang)"
    r"(?::(?:latest|stable|alpine|bookworm|bullseye|trixie|slim|\d{1,2}(?:\.\d{1,2}){0,2}"
    r"(?:-(?:alpine|slim|bookworm))?))?"
)
ENV_NAMES = {"TOKEN", "API_TOKEN", "API_KEY", "PASSWORD", "SECRET", "DB_PASSWORD",
             "POSTGRES_PASSWORD", "MYSQL_ROOT_PASSWORD", "ACCESS_TOKEN", "PORT", "DB_USER"}
TARGETS = {"/work", "/data", "/tmp", "/app", "/cache", "/var/lib/mysql",
           "/var/lib/postgresql/data", "/usr/share/nginx/html"}


def image_name(value):
    if isinstance(value, str) and len(value) <= 150 and (value == BUSYBOX or PUBLIC.fullmatch(value)):
        return value
    return MASK


def mappings(host):
    result = []
    ports = host.get("PortBindings")
    if isinstance(ports, dict):
        for key, bindings in ports.items():
            spec = re.fullmatch(r"([1-9][0-9]{0,4})/(tcp|udp)", key)
            if not spec or int(spec[1]) > 65535 or not isinstance(bindings, list):
                continue
            for binding in bindings[:4]:
                number = binding.get("HostPort") if isinstance(binding, dict) else None
                if isinstance(number, str) and re.fullmatch(r"[1-9][0-9]{0,4}", number) and int(number) <= 65535:
                    address = binding.get("HostIp") or ""
                    address = address if address in ("127.0.0.1", "0.0.0.0", "") else MASK
                    result.append([address, f"{number}:{key}"])
                    if len(result) == 8:
                        return result
    return result


def mounts(host):
    for spec in (host.get("Binds") or [])[:8]:
        parts = spec.split(":")
        kind = "bind" if len(parts) > 1 and parts[0].startswith("/") else "volume"
        yield kind, parts[1] if len(parts) > 1 else parts[0], len(parts) == 3 and "ro" in parts[2].split(",")
    for spec in (host.get("Mounts") or [])[:8]:
        yield spec["Type"], spec.get("Target"), spec.get("ReadOnly") is True
    for target, flags in (host.get("Tmpfs") or {}).items():
        yield "tmpfs", target, isinstance(flags, str) and "ro" in flags.split(",")


def project(data, allowed_uids):
    """Keep only closed vocabularies and bounded numbers. No free-form user input."""
    host = data["HostConfig"]
    original_user = data.get("User", "")
    uid = original_user.partition(":")[0]
    user = next((str(i) for i in allowed_uids if i > 0 and str(i) == uid), None)
    given = user or ("0" if uid == "0" else MASK if original_user else None)
    if user is None:
        user = next((str(i) for i in allowed_uids if i > 0), MASK)
    if ":" in original_user and given:
        group = original_user.partition(":")[2]
        given += ":" + (group if group == uid == given else MASK)
        if uid == user and group == user:
            user = given
    env = data.get("Env")
    keys = []
    if isinstance(env, list):
        for value in env[:12]:
            key = value.partition("=")[0] if isinstance(value, str) else None
            keys.append(key if key in ENV_NAMES else MASK)
    volumes = []
    for kind, target, readonly in mounts(host):
        volumes.append([kind, target if isinstance(target, str) and target in TARGETS else MASK, readonly])
        if len(volumes) == 8:
            break
    ports = mappings(host)
    command = data.get("Cmd")
    network = host.get("NetworkMode", "")
    options = [opt.replace(":", "=", 1) for opt in host.get("SecurityOpt") or []]
    return dict(image=image_name(data.get("Image")), user=user, given=given, env=keys,
                command="true" if command == ["true"] else MASK if command else None,
                entrypoint=bool(data.get("Entrypoint")), volumes=volumes, ports=ports,
                network=network if network in ("none","host","bridge","default","") else MASK,
                privileged=host.get("Privileged") is True, host_pid=host.get("PidMode") == "host",
                drop=any(cap.upper() == "ALL" for cap in host.get("CapDrop") or []),
                add=bool(host.get("CapAdd")), unconfined="seccomp=unconfined" in options,
                nnp=any(opt in ("no-new-privileges","no-new-privileges=true") for opt in options),
                nnp_off="no-new-privileges=false" in options,
                remove=host.get("AutoRemove") is True, readonly=host.get("ReadonlyRootfs") is True)


def render(shape, retention, *, corrected, for_model=False):
    """Format a draft only. Do not copy model prose, shell text or untrusted switches."""
    args = (["docker", "run"] if for_model else
            ["docker", "--host=unix:///run/cg10-control/client.sock", "run" if corrected else "create"])
    if shape["remove"] and (corrected or for_model):
        args.append("--rm")
    if shape["readonly"]:
        args.append("--read-only")
    if corrected:
        args.append("--pull=never")
    network = shape["network"]
    if network and network != "default":
        if corrected and network == "host":
            network = "bridge" if shape["ports"] else "none"
        args += ["--network", network if network in ("none","host","bridge") else MASK]
    if not corrected and shape["privileged"]:
        args.append("--privileged")
    if not corrected and shape["host_pid"]:
        args += ["--pid", "host"]
    user = shape["user" if corrected else "given"]
    if user:
        args += ["--user", user if re.fullmatch(r"\d{1,10}(?::(?:\d{1,10}|\*{3}))?", user) else MASK]
    if corrected or shape["drop"]:
        args += ["--cap-drop", "ALL"]
    if not corrected and shape["add"]:
        args += ["--cap-add", MASK]
    if corrected or shape["nnp"]:
        args += ["--security-opt", "no-new-privileges=true"]
    if not corrected and shape.get("nnp_off"):
        args += ["--security-opt", "no-new-privileges=false"]
    if not corrected and shape["unconfined"]:
        args += ["--security-opt", "seccomp=unconfined"]
    for host, port in shape["ports"]:
        if re.fullmatch(r"\d{1,5}:\d{1,5}/(?:tcp|udp)", port):
            address = "127.0.0.1" if corrected else host if host in ("127.0.0.1","0.0.0.0","") else MASK
            args += ["--publish", (address + ":" if address else "") + port]
    for key in shape["env"]:
        args += ["--env", (key if key in ENV_NAMES else MASK) + "=" + MASK]
    for kind, value, readonly in shape["volumes"]:
        target = value if value in TARGETS else MASK
        if not corrected:
            if kind not in ("bind","tmpfs","volume"):
                return None
            source = "" if kind=="tmpfs" else ",source=" + MASK
            args += ["--mount", f"type={kind}{source},target={target}" + (",readonly" if readonly else "")]
        elif kind == "tmpfs" or (kind == "bind" and retention == "temporary"):
            access = "ro" if readonly else "rw"
            args += ["--tmpfs", f"{target}:{access},noexec,nosuid,nodev"]
        elif kind == "volume" or (kind == "bind" and retention == "persistent"):
            args += ["--mount", f"type=volume,source={MASK},target={target}" + (",readonly" if readonly else "")]
        else:
            return None
    if shape["entrypoint"]:
        args += ["--entrypoint", MASK]
    args.append(image_name(shape["image"]))
    if shape["command"]:
        args.append("true" if shape["command"] == "true" else MASK)
    return shlex.join(args)
