"""Операции администрирования VPS по SSH.

Модуль не зависит от Qt. В нём только построение безопасных удалённых команд
и разбор их вывода; сетевой транспорт остаётся в Core/SSHClient.
"""

from __future__ import annotations

import json
import posixpath
import re

# Файловый браузер ограничен конфигурацией и журналами. Для произвольных
# операций с файлами вне этих каталогов остаётся SSH-консоль.
SERVER_FILE_ROOTS = (
    "/etc/web-proxy-panel",
    "/etc/systemd/system",
    "/etc/caddy",
    "/opt/tproxy-panel",
    "/var/lib/tproxy-panel",
    "/srv/tproxy-site",
    "/var/log",
)

FILE_LIST_LIMIT = 1500
FILE_READ_LIMIT = 5 * 1024 * 1024
FILE_WRITE_LIMIT = 5 * 1024 * 1024

SERVICE_ACTION_COMMAND = "LC_ALL=C systemctl --no-ask-password {action} -- {unit}"
SERVICE_STATUS_COMMAND = "LC_ALL=C systemctl is-active -- {unit} 2>/dev/null || true"
SERVICE_LIST_COMMAND = (
    "LC_ALL=C systemctl list-units --type=service --all --no-legend --plain --no-pager 2>/dev/null || true"
)


class AdminArgumentError(ValueError):
    pass


def normalize_server_path(path: str, roots: tuple[str, ...] = SERVER_FILE_ROOTS) -> str:
    value = str(path or "").strip()
    if not value:
        raise AdminArgumentError("Укажите путь к файлу или каталогу")
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise AdminArgumentError("Недопустимые символы в пути")
    value = posixpath.normpath(value)
    if not value.startswith("/") or value == "/":
        raise AdminArgumentError("Укажите абсолютный путь")
    if ".." in value.split("/"):
        raise AdminArgumentError("Переход по .. запрещён")
    if not any(value == root or value.startswith(root.rstrip("/") + "/") for root in roots):
        raise AdminArgumentError(
            "Файловый браузер работает только с каталогами конфигурации и журналов: "
            + ", ".join(roots)
        )
    return value


def valid_service_unit(unit: str) -> str:
    value = str(unit or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9@_.:\\-]+\.service", value):
        raise AdminArgumentError("Некорректное имя systemd-службы")
    return value


def shell_quote(value: str) -> str:
    """Одинарные кавычки для POSIX shell (не используется для путей с \n)."""
    return "'" + str(value).replace("'", "'\"'\"'") + "'"


def build_service_action_command(unit: str, action: str) -> str:
    unit = valid_service_unit(unit)
    if action not in ("start", "stop", "restart"):
        raise AdminArgumentError("Недопустимое действие со службой")
    return SERVICE_ACTION_COMMAND.format(action=action, unit=shell_quote(unit))


def build_service_status_command(unit: str) -> str:
    return SERVICE_STATUS_COMMAND.format(unit=shell_quote(valid_service_unit(unit)))


def parse_services(output: str) -> list[dict]:
    services: list[dict] = []
    for raw in (output or "").splitlines():
        line = raw.strip().lstrip("●").strip()
        if not line:
            continue
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        unit, load, active, sub = parts[:4]
        if not unit.endswith(".service"):
            continue
        services.append({
            "unit": unit, "load": load, "active": active, "sub": sub,
            "description": parts[4].strip() if len(parts) > 4 else "",
        })
    return services


def build_logs_command(unit: str = "", lines: int = 200) -> str:
    try:
        count = max(10, min(int(lines), 2000))
    except (TypeError, ValueError):
        raise AdminArgumentError("Некорректное количество строк журнала") from None
    parts = ["LC_ALL=C", "journalctl", "--no-pager", "-o", "short-iso", "-n", str(count)]
    if unit:
        parts += ["-u", shell_quote(valid_service_unit(unit))]
    return " ".join(parts) + " 2>&1 || true"


def build_list_dir_script(path: str) -> str:
    value = normalize_server_path(path)
    return "\n".join([
        "import json, os",
        f"path = {value!r}",
        "entries = []",
        "try:",
        "    with os.scandir(path) as scan:",
        "        for entry in scan:",
        "            if len(entries) >= %d: break" % FILE_LIST_LIMIT,
        "            try:",
        "                st = entry.stat(follow_symlinks=True)",
        "                entries.append({'name': entry.name, 'is_dir': entry.is_dir(follow_symlinks=True),",
        "                                'is_link': entry.is_symlink(), 'size': int(st.st_size),",
        "                                'mtime': int(st.st_mtime)})",
        "            except OSError:",
        "                entries.append({'name': entry.name, 'is_dir': False, 'is_link': entry.is_symlink(),",
        "                                'size': 0, 'mtime': 0})",
        "except OSError as exc:",
        "    print('WPP_FS_ERROR:' + str(exc))",
        "    raise SystemExit(1)",
        "entries.sort(key=lambda item: (not item['is_dir'], item['name'].casefold()))",
        "print('WPP_FS_LIST:' + json.dumps(entries, ensure_ascii=False))",
        "",
    ])


def parse_list_dir_output(output: str) -> list[dict]:
    for line in reversed((output or "").splitlines()):
        if line.startswith("WPP_FS_LIST:"):
            try:
                value = json.loads(line[len("WPP_FS_LIST:"):])
            except ValueError as exc:
                raise ValueError("Сервер вернул некорректный список файлов") from exc
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    raise ValueError("Сервер не вернул список файлов")


def build_read_file_script(path: str, max_bytes: int = FILE_READ_LIMIT) -> str:
    value = normalize_server_path(path)
    return "\n".join([
        "import base64, os",
        f"path = {value!r}",
        "try:",
        "    if not os.path.isfile(path):",
        "        print('WPP_FS_ERROR:это не файл')",
        "        raise SystemExit(1)",
        "    if os.path.getsize(path) > %d:" % max_bytes,
        "        print('WPP_FS_ERROR:файл больше допустимого размера для просмотра (%d байт)')" % max_bytes,
        "        raise SystemExit(1)",
        "    with open(path, 'rb') as stream:",
        "        data = stream.read()",
        "except OSError as exc:",
        "    print('WPP_FS_ERROR:' + str(exc))",
        "    raise SystemExit(1)",
        "print('WPP_FS_FILE:' + base64.b64encode(data).decode('ascii'))",
        "",
    ])


def parse_read_file_output(output: str) -> bytes:
    import base64

    for line in reversed((output or "").splitlines()):
        if line.startswith("WPP_FS_FILE:"):
            try:
                return base64.b64decode(line[len("WPP_FS_FILE:"):].strip())
            except Exception as exc:  # noqa: BLE001
                raise ValueError("Сервер вернул повреждённые данные файла") from exc
    raise ValueError("Сервер не вернул содержимое файла")


def build_backup_file_command(path: str, backup_path: str) -> str:
    value = normalize_server_path(path)
    backup = normalize_server_path(backup_path, roots=(posixpath.dirname(value),))
    return (
        "cp -p -- %s %s 2>/dev/null; test -e %s && echo WPP_BACKUP_OK || true"
        % (shell_quote(value), shell_quote(backup), shell_quote(backup))
    )


def build_write_file_command(path: str) -> str:
    return "base64 -d > " + shell_quote(normalize_server_path(path))


def firewall_status_command() -> str:
    return (
        "if command -v ufw >/dev/null 2>&1; then LC_ALL=C ufw status verbose 2>&1 || true; "
        "else printf 'ufw не установлен\\n'; fi"
    )


def build_firewall_action_command(action: str, port: int, protocol: str) -> str:
    if action not in ("allow", "delete"):
        raise AdminArgumentError("Недопустимое действие с файрволом")
    if protocol not in ("tcp", "udp"):
        raise AdminArgumentError("Протокол файрвола должен быть tcp или udp")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise AdminArgumentError("Порт должен быть в диапазоне 1–65535")
    spec = "%d/%s" % (port, protocol)
    if action == "allow":
        return "if command -v ufw >/dev/null 2>&1; then LC_ALL=C ufw --force allow %s 2>&1; else echo 'ufw не установлен'; exit 1; fi" % spec
    return "if command -v ufw >/dev/null 2>&1; then LC_ALL=C ufw --force delete allow %s 2>&1; else echo 'ufw не установлен'; exit 1; fi" % spec
