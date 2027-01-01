"""Константы приложения, каталог протоколов и описание портов WPP.

Значения установки, обновления, удаления и обходного пути взяты из
README/скриптов POLESNIESOVETI12/web-panel-proxy (v3.0.3).
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

APP_NAME = "WPP Desktop Manager"
APP_VERSION = "0.5.3"
APP_ORG = "WPP Desktop"

REPO_OWNER = "POLESNIESOVETI12"
REPO_NAME = "web-panel-proxy"
REPO_URL = f"https://github.com/{REPO_OWNER}/{REPO_NAME}"
RELEASES_API = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/releases?per_page=12"
RAW_BASE = f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}"
INSTALL_URL = f"{RAW_BASE}/main/install.sh"
UPDATE_BIN = "/usr/local/sbin/web-panel-proxy-update"
UNINSTALL_BIN = "/usr/local/sbin/web-panel-proxy-uninstall"

# Последний известный стабильный релиз WPP; используется только как стартовый
# кэш, пока GitHub Releases недоступен.
FALLBACK_LATEST = "v3.0.3"

# Кэш релизов используется, если GitHub недоступен. Это реальные публичные
# релизы проекта на момент сборки; в рабочей сети список обновляется по API.
BUILTIN_RELEASES = [
    {
        "tag": "v3.0.3",
        "name": "WEB PANEL PROXY 3.0.3",
        "published_at": "2026-12-04T21:53:16Z",
        "prerelease": False,
        "builtin": True,
        "notes": (
            "Исправлен конфликт маршрута проверки CDN. Снимок отката теперь "
            "хранится в /var/tmp. В «Нодах» доступно обновление токена "
            "переустановленного сервера."
        ),
    },
    {
        "tag": "v3.0.2",
        "name": "WEB PANEL PROXY 3.0.2",
        "published_at": "2026-12-04T19:32:46Z",
        "prerelease": False,
        "builtin": True,
        "notes": (
            "Установщик выбирает последний стабильный релиз или указанный тег. "
            "Улучшено обновление привязки переустановленного RU-сервера."
        ),
    },
    {
        "tag": "v3.0.1",
        "name": "WEB PANEL PROXY 3.0.1",
        "published_at": "2026-12-04T10:03:55Z",
        "prerelease": False,
        "builtin": True,
        "notes": "Исправление безопасности публичных маршрутов панели.",
    },
    {
        "tag": "v3.0.0",
        "name": "WEB PANEL PROXY 3.0.0",
        "published_at": "2026-12-04T09:46:15Z",
        "prerelease": False,
        "builtin": True,
        "notes": (
            "SSH-каскад для AmneziaWG 2.0/3.1, Hysteria2 и VLESS REALITY, "
            "отдельные профили AWG, установка по IPv4 с последующей привязкой домена."
        ),
    },
    {
        "tag": "v2.9.1",
        "name": "WEB PANEL PROXY 2.9.1",
        "published_at": "2026-11-20T17:25:05Z",
        "prerelease": False,
        "builtin": True,
        "notes": "Настройка RU-сервера по IP и паролю, поддержка второго RU-сервера.",
    },
]

STABLE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:]+\])$"
)

PROTOCOL_CATALOG = [
    {
        "code": "vless_xhttp",
        "name": "VLESS XHTTP",
        "port": 443,
        "transport": "tcp",
        "group": "Ядро",
        "description": "Маскировка под HTTPS. Работает напрямую и через CDN.",
        "remote": ["vless"],
    },
    {
        "code": "vless_reality",
        "name": "VLESS REALITY",
        "port": 8443,
        "transport": "tcp",
        "group": "Ядро",
        "description": "Прямой TLS без собственного сертификата. При установке по IP — 8443/tcp.",
        "remote": ["vless_reality"],
    },
    {
        "code": "hysteria2",
        "name": "Hysteria2",
        "port": 443,
        "transport": "udp",
        "group": "Скорость",
        "description": "QUIC/UDP, устойчив к потерям пакетов. Порт по умолчанию — 443/udp.",
        "remote": ["hysteria"],
    },
    {
        "code": "awg20",
        "name": "AmneziaWG 2.0",
        "port": 52000,
        "transport": "udp",
        "group": "VPN",
        "description": "Профиль AmneziaWG 2.0. UDP-порт выдаётся из диапазона 52000–52999.",
        "remote": ["awg20"],
    },
    {
        "code": "awg31",
        "name": "AmneziaWG 3.1",
        "port": 52001,
        "transport": "udp",
        "group": "VPN",
        "description": "Профиль AmneziaWG 3.1 с отдельным QR и файлом .conf.",
        "remote": ["awg31"],
    },
    {
        "code": "naive",
        "name": "NaiveProxy",
        "port": 443,
        "transport": "tcp",
        "group": "Маскировка",
        "description": "HTTP/2 CONNECT через Caddy. Требует домен.",
        "remote": ["naive"],
    },
    {
        "code": "mieru",
        "name": "Mieru",
        "port": 52002,
        "transport": "tcp",
        "group": "Маскировка",
        "description": "Порт и транспорт TCP/UDP задаются в настройках подключения.",
        "remote": ["mieru"],
    },
    {
        "code": "mtproto",
        "name": "MTProto",
        "port": 2443,
        "transport": "tcp",
        "group": "Telegram",
        "description": "Отдельный прокси для Telegram. Порт берётся из настроек подключения.",
        "remote": ["mtproto"],
    },
    {
        "code": "tg_web",
        "name": "Telegram Web Proxy",
        "port": 443,
        "transport": "tcp",
        "group": "Telegram",
        "description": "WEB Proxy для Telegram: отдельная Telegram-ссылка, не входит в подписку.",
        "remote": ["web", "webproxy", "tg_web"],
    },
    {
        "code": "openflux",
        "name": "OpenFlux",
        "port": 443,
        "transport": "udp",
        "group": "Экспериментальное",
        "description": "Экспериментальная IPv4-интеграция. Включайте осознанно.",
        "remote": ["openflux"],
    },
]
PROTOCOLS_BY_CODE = {item["code"]: item for item in PROTOCOL_CATALOG}
PROTOCOLS_BY_NAME = {item["name"].lower(): item for item in PROTOCOL_CATALOG}

PORT_SPECS = [
    {"key": "443/tcp", "port": 443, "proto": "tcp", "label": "Панель HTTPS, VLESS XHTTP, NaiveProxy", "required": True},
    {"key": "8443/tcp", "port": 8443, "proto": "tcp", "label": "VLESS REALITY при установке по IP", "required": False},
    {"key": "443/udp", "port": 443, "proto": "udp", "label": "Hysteria2", "required": False},
    {"key": "52000–52999/udp", "port": 52000, "proto": "udp", "label": "AmneziaWG 2.0 / 3.1 (диапазон)", "required": False},
    {"key": "22/tcp", "port": 22, "proto": "tcp", "label": "SSH-доступ (или ваш порт)", "required": True},
]

FIREWALL_PROVIDER_NOTE = (
    "Порт нужно открыть в двух местах: в файрволе VPS (ufw/nftables) и в панели "
    "вашего хостинг-провайдера. Если у провайдера есть внешний firewall или "
    "security group, правила ufw внутри VPS не откроют порт снаружи."
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _system_data_dir() -> Path:
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / APP_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "wpp-desktop-manager"


def _migrate_system_profile(portable: Path) -> None:
    """Один раз копирует профиль из AppData рядом с exe новой portable-сборки."""
    source = _system_data_dir()
    if source == portable or (portable / "wpp-desktop.db").exists() or not (source / "wpp-desktop.db").is_file():
        return
    try:
        for item in source.iterdir():
            dest = portable / item.name
            if item.is_dir():
                shutil.copytree(item, dest, dirs_exist_ok=True)
            elif not dest.exists():
                shutil.copy2(item, dest)
    except OSError:
        pass


class ProfileDirectoryError(OSError):
    """Папка рядом с exe недоступна для записи, а переносить профиль нельзя."""


def _portable_writable(portable: Path) -> bool:
    probe = portable / ".wpp-write-test"
    try:
        probe.write_text("ok", encoding="ascii")
        probe.unlink()
        return True
    except OSError:
        try:
            probe.unlink()
        except OSError:
            pass
        return False


def app_data_dir() -> Path:
    """Каталог данных.

    Windows-сборка полностью портативна: база, бэкапы, журналы, ключи и
    временные файлы находятся рядом с exe. Резервный перенос в AppData
    намеренно убран. WPP_DESKTOP_DATA по-прежнему явно переопределяет
    каталог (например, для smoke-проверки).
    """
    override = os.environ.get("WPP_DESKTOP_DATA")
    if override:
        return Path(override).expanduser()
    if getattr(sys, "frozen", False) and sys.platform.startswith("win"):
        portable = Path(sys.executable).resolve().parent
        if not _portable_writable(portable):
            raise ProfileDirectoryError(
                f"Не удалось сохранить файлы рядом с exe: папка «{portable}» недоступна для записи.\n\n"
                "WPP Desktop Manager хранит профиль, резервные копии и временные файлы только рядом "
                "с exe. Переместите exe в папку, где у вас есть права на запись (например, на рабочий "
                "стол или отдельный диск), и запустите снова. Запуск из Program Files или другой "
                "папки только для чтения не поддерживается."
            )
        _migrate_system_profile(portable)
        return portable
    return _system_data_dir()


def normalize_tag(tag: str) -> str:
    tag = (tag or "").strip()
    if tag and not tag.startswith("v"):
        tag = "v" + tag
    return tag


def is_stable_tag(tag: str) -> bool:
    return bool(STABLE_TAG_RE.match((tag or "").strip()))


def version_key(tag: str) -> tuple[int, int, int]:
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", (tag or "").strip())
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def is_newer(candidate: str, current: str | None) -> bool:
    if not current:
        return bool(candidate)
    return version_key(candidate) > version_key(current)


def install_command(tag: str | None = None) -> str:
    """Точная команда из README. Для последней стабильной версии тег не передаётся."""
    base = (
        "wpp=$(curl -fsSL https://raw.githubusercontent.com/"
        f"{REPO_OWNER}/{REPO_NAME}/main/install.sh) && "
        'bash -c "$wpp" --'
    )
    if tag:
        return f"{base} {tag}"
    return base


def update_command(tag: str) -> str:
    tag = normalize_tag(tag)
    if not is_stable_tag(tag):
        raise ValueError("Тег версии должен иметь вид vX.Y.Z")
    return f"{UPDATE_BIN} --ref {tag}"


def update_workaround_command(tag: str) -> str:
    """Обходной путь из README при заполненном /tmp (рабочие файлы в /var/tmp)."""
    tag = normalize_tag(tag)
    if not is_stable_tag(tag):
        raise ValueError("Тег версии должен иметь вид vX.Y.Z")
    return (
        'wpp_dir=$(mktemp -d /var/tmp/wpp-upgrade.XXXXXX) && '
        'curl -fsSLo "$wpp_dir/update.sh" '
        f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/{tag}/update.sh && "
        'bash "$wpp_dir/update.sh" --ref ' + tag
    )


def upgrade_commands(tag: str) -> dict:
    return {
        "update": update_command(tag),
        "workaround": update_workaround_command(tag),
        "install": install_command(tag),
        "uninstall": UNINSTALL_BIN,
    }
