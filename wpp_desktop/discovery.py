"""Автообнаружение WPP на VPS, проверка требований и расчёт дрейфа конфигурации.

Модуль не зависит от Qt: его можно тестировать и использовать из CLI.
"""

from __future__ import annotations

import base64
import json
import re
import shlex
import socket
import ssl
from datetime import datetime, timezone
from typing import Callable

from .config import (
    PORT_SPECS,
    PROTOCOLS_BY_CODE,
    utc_now,
)
from .security import redact

Progress = Callable[[str, str], None] | None


def _call(progress: Progress, stage: str, line: str) -> None:
    if progress:
        try:
            progress(stage, redact(line))
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Проверка подключения и требования
# ---------------------------------------------------------------------------


def os_supported(os_id: str, version_id: str) -> bool:
    os_id = (os_id or "").lower()
    try:
        major = int(re.match(r"(\d+)", str(version_id or "0")).group(1))
    except Exception:
        major = 0
    if os_id == "ubuntu":
        return major >= 22
    if os_id == "debian":
        return major >= 12
    return False


def build_checks(scan: dict, connection: dict | None = None) -> list[dict]:
    checks: list[dict] = []
    conn = connection or {}
    if conn.get("ssh"):
        checks.append({"id": "ssh", "label": "SSH-доступ", "status": "ok", "detail": conn.get("detail", "Вход выполнен")})
    checks.append({
        "id": "arch", "label": "Архитектура x86_64", "status": "ok" if scan.get("arch") == "x86_64" else "fail",
        "detail": f"Обнаружено: {scan.get('arch') or 'неизвестно'}",
    })
    supported = os_supported(scan.get("os_id", ""), scan.get("os_version_id", ""))
    checks.append({
        "id": "os", "label": "Ubuntu 22.04+ или Debian 12+", "status": "ok" if supported else "warn",
        "detail": scan.get("os_name") or "ОС не определена",
    })
    checks.append({
        "id": "root", "label": "Права root", "status": "ok" if scan.get("root") else "fail",
        "detail": "Пользователь root" if scan.get("root") else "Установка и обновление требуют root",
    })
    tools = scan.get("tools") or []
    missing = [t for t in ("curl", "git") if t not in tools] if tools else []
    checks.append({
        "id": "tools", "label": "curl и git", "status": "ok" if not missing else "warn",
        "detail": "Оба инструмента доступны" if not missing else "Отсутствуют: " + ", ".join(missing) + ". Установщик может доустановить git через apt.",
    })
    port443 = next((p for p in scan.get("ports", []) if p.get("key") == "443/tcp"), None)
    if scan.get("wpp_installed"):
        checks.append({
            "id": "port443", "label": "Порт 443/tcp", "status": "ok" if not port443 or port443.get("state") == "open" else "warn",
            "detail": "Порт используется панелью" if port443 and port443.get("state") == "open" else "На 443/tcp нет слушающего сервиса",
        })
    else:
        checks.append({
            "id": "port443", "label": "Свободный 443/tcp", "status": "ok" if not port443 or port443.get("state") != "open" else "fail",
            "detail": "Порт свободен" if not port443 or port443.get("state") != "open" else "443/tcp уже занят другим сервисом",
        })
    checks.append({
        "id": "disk", "label": "Свободное место в /tmp", "status": "warn" if scan.get("disk_risk") else "ok",
        "detail": f"/tmp: {scan.get('tmp_free_mb', '?')} МБ, /var/tmp: {scan.get('vartmp_free_mb', '?')} МБ",
    })
    return checks


def connection_checks(output: str) -> list[dict]:
    """Преобразует вывод быстрой проверки SSH в список чекбоксов."""
    values: dict[str, str] = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    checks: list[dict] = []
    ssh_ok = "WPP_SSH_OK" in output or "uid" in values
    checks.append({"id": "ssh", "label": "SSH-логин", "status": "ok" if ssh_ok else "fail", "detail": "Вход выполнен" if ssh_ok else "Не удалось войти"})
    arch = values.get("arch", "")
    checks.append({"id": "arch", "label": "Архитектура x86_64", "status": "ok" if arch == "x86_64" else "fail", "detail": arch or "не определена"})
    checks.append({
        "id": "root", "label": "Права root", "status": "ok" if values.get("uid") == "0" else "fail",
        "detail": "uid=0 (root)" if values.get("uid") == "0" else f"uid={values.get('uid', '?')} — выполните sudo -i или используйте root",
    })
    os_id, version_id = values.get("os_id", ""), values.get("os_version_id", "")
    checks.append({
        "id": "os", "label": "Ubuntu 22.04+ / Debian 12+", "status": "ok" if os_supported(os_id, version_id) else "warn",
        "detail": values.get("os_name", "ОС не определена"),
    })
    tools = values.get("tools", "")
    missing = [t for t in ("curl", "git") if t not in tools.split()]
    checks.append({
        "id": "tools", "label": "curl и git", "status": "ok" if not missing else "warn",
        "detail": "Доступны" if not missing else "Не найдены: " + ", ".join(missing),
    })
    listening = values.get("port443", "")
    checks.append({
        "id": "port443", "label": "Порт 443/tcp", "status": "warn" if listening else "ok",
        "detail": f"443/tcp уже прослушивается ({listening})" if listening else "Свободен для установки",
    })
    return checks


def connection_probe_command() -> str:
    return (
        "printf 'WPP_SSH_OK\\n'; "
        "printf 'user=%s\\n' \"$(whoami)\"; "
        "printf 'arch=%s\\n' \"$(uname -m)\"; "
        "printf 'uid=%s\\n' \"$(id -u)\"; "
        "printf 'kernel=%s\\n' \"$(uname -sr)\"; "
        ". /etc/os-release 2>/dev/null || true; "
        "printf 'os_id=%s\\nos_name=%s\\nos_version_id=%s\\n' \"${ID:-}\" \"${PRETTY_NAME:-}\" \"${VERSION_ID:-}\"; "
        "printf 'tools='; for t in curl git python3 base64; do command -v \"$t\" >/dev/null 2>&1 && printf '%s ' \"$t\"; done; printf '\\n'; "
        "printf 'port443='; (ss -H -ltn 2>/dev/null || true) | awk '$4 ~ /:443$/ {print $4; exit}'; "
        "true"
    )


# ---------------------------------------------------------------------------
# Удалённое сканирование (только чтение)
# ---------------------------------------------------------------------------


SCAN_STAGE_SCRIPTS = {
    "ssh": (
        "printf 'hostname=%s\\n' \"$(hostname 2>/dev/null || true)\"; "
        "printf 'user=%s\\n' \"$(whoami)\"; printf 'uid=%s\\n' \"$(id -u)\"; "
        "printf 'arch=%s\\n' \"$(uname -m)\"; printf 'kernel=%s\\n' \"$(uname -sr)\"; true"
    ),
    "os": (
        ". /etc/os-release 2>/dev/null || true; "
        "printf 'os_id=%s\\nos_name=%s\\nos_version_id=%s\\n' \"${ID:-}\" \"${PRETTY_NAME:-}\" \"${VERSION_ID:-}\"; "
        "printf 'tools='; for t in curl git python3 base64 tar; do command -v \"$t\" >/dev/null 2>&1 && printf '%s ' \"$t\"; done; printf '\\n'; true"
    ),
    "wpp": (
        "if [ -s /etc/web-proxy-panel/version ]; then printf 'installed=1\\n'; printf 'version=%s\\n' \"$(cat /etc/web-proxy-panel/version 2>/dev/null | tr -d '\\r\\n')\"; "
        "else printf 'installed=0\\n'; fi; "
        "printf 'wpp_update=%s\\n' \"$(command -v web-panel-proxy-update || true)\"; "
        "printf 'wpp_uninstall=%s\\n' \"$(command -v web-panel-proxy-uninstall || true)\"; "
        "ls -d /etc/web-proxy-panel /var/lib/tproxy-panel /usr/lib/web-panel-proxy /opt/web-panel-proxy 2>/dev/null | sed 's/^/path=/' ; true"
    ),
    "services": (
        "for u in tproxy-panel.service caddy.service tproxy-server.service mtproxy.service web-panel-proxy-naive.service web-panel-proxy-mieru.service web-panel-proxy-awg@.service; do "
        "st=$(systemctl is-active \"$u\" 2>/dev/null || true); [ -n \"$st\" ] && printf 'svc=%s:%s\\n' \"$u\" \"$st\"; done; "
        "(ss -H -lntup 2>/dev/null || ss -H -lntu 2>/dev/null || true); true"
    ),
    "firewall": (
        "if command -v ufw >/dev/null 2>&1; then printf 'ufw_begin\\n'; ufw status 2>/dev/null || true; printf 'ufw_end\\n'; fi; "
        "if command -v nft >/dev/null 2>&1; then printf 'nft_begin\\n'; nft list ruleset 2>/dev/null | grep -E 'dport|accept' | head -n 60 || true; printf 'nft_end\\n'; fi; "
        "if command -v iptables >/dev/null 2>&1; then printf 'ipt_begin\\n'; iptables -S 2>/dev/null | head -n 60 || true; printf 'ipt_end\\n'; fi; true"
    ),
    "disk": (
        "df -Pk /tmp /var/tmp 2>/dev/null || true; "
        "for f in /etc/web-proxy-panel/version-data.json; do [ -f \"$f\" ] && printf 'version_data=%s\\n' \"$(head -c 2000 \"$f\" | tr '\\n' ' ')\"; done; true"
    ),
}

INVENTORY_FILES_SCRIPT = r"""
python3 - <<'PY'
import base64, json, os
paths = [
    '/etc/web-proxy-panel/connections.json',
    '/etc/web-proxy-panel/users.json',
    '/etc/web-proxy-panel/nodes.json',
    '/etc/web-proxy-panel/cascades.json',
    '/etc/web-proxy-panel/ssh-cascades.json',
    '/var/lib/tproxy-panel/data.json',
    '/var/lib/tproxy-panel/nodes.json',
    '/var/lib/tproxy-panel/traffic.json',
    '/etc/systemd/system/tproxy-panel.service',
    '/etc/systemd/system/caddy.service.d/tproxy.conf',
]
out = {}
for p in paths:
    try:
        if not os.path.isfile(p):
            continue
        if os.path.getsize(p) > 3000000:
            out[p] = {'error': 'too_large'}
            continue
        with open(p, 'rb') as f:
            out[p] = base64.b64encode(f.read()).decode('ascii')
    except Exception as exc:
        out[p] = {'error': type(exc).__name__}
print('WPP_FILES_JSON ' + json.dumps(out, separators=(',', ':')))
PY
"""


def probe_tls(domain: str, port: int = 443, timeout: float = 4.0) -> dict:
    """Локальная проверка TLS-сертификата панели (не отправляет секретов)."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert() or {}
        issuer = ""
        for part in cert.get("issuer", ()):
            for key, value in part:
                if key == "organizationName":
                    issuer = value
        not_after = cert.get("notAfter")
        days = None
        if not_after:
            expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expires - datetime.now(timezone.utc)).days
        return {"valid": True, "issuer": issuer or "неизвестно", "days_left": days, "subject": domain}
    except Exception as exc:
        return {"valid": False, "issuer": "", "days_left": None, "subject": domain, "error": str(exc)}


def _kv(output: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in output.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if re.match(r"^[A-Za-z0-9_.-]+$", k.strip()):
                values[k.strip()] = v.strip()
    return values


def _decode_file(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value.encode("ascii")).decode("utf-8", errors="replace")
    except Exception:
        return None


def _json_or_none(text: str | None):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def _rows(document, key: str) -> list[dict]:
    if isinstance(document, list):
        return [x for x in document if isinstance(x, dict)]
    if isinstance(document, dict):
        value = document.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]
        if isinstance(value, dict):
            return [dict(v, id=k) if isinstance(v, dict) and "id" not in v else v for k, v in value.items() if isinstance(v, dict)]
    return []


def _map_remote_protocol(code: str, config: dict | None = None) -> str:
    code = (code or "").lower()
    config = config or {}
    if code == "vless":
        if config.get("reality") or config.get("security") == "reality":
            return "vless_reality"
        return "vless_xhttp"
    return {
        "hysteria": "hysteria2", "vless_xhttp": "vless_xhttp", "vless_reality": "vless_reality",
        "awg20": "awg20", "awg31": "awg31", "naive": "naive", "mieru": "mieru",
        "mtproto": "mtproto", "web": "tg_web", "tg_web": "tg_web", "openflux": "openflux",
    }.get(code, code)


def _deep_find_domain(value) -> str:
    if isinstance(value, dict):
        for key in ("domain", "panel_domain", "public_host", "panel_host", "host"):
            candidate = value.get(key)
            if isinstance(candidate, str) and re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", candidate):
                return candidate.lower()
        for key in ("panel", "data", "settings", "config"):
            if key in value:
                found = _deep_find_domain(value[key])
                if found:
                    return found
    return ""


def _unit_environment(text: str) -> dict[str, str]:
    """Разбирает строки Environment= systemd-юнита (только чтение)."""
    values: dict[str, str] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("Environment="):
            continue
        try:
            tokens = shlex.split(line[len("Environment="):])
        except ValueError:
            tokens = line[len("Environment="):].split()
        for token in tokens:
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                values[key] = value
    return values


def _panel_unit_config(files: dict[str, str]) -> tuple[str, str]:
    """Возвращает (host, path) панели из systemd-юнита WPP 3.x."""
    service = _unit_environment(files.get("/etc/systemd/system/tproxy-panel.service", ""))
    caddy = _unit_environment(files.get("/etc/systemd/system/caddy.service.d/tproxy.conf", ""))
    host = (service.get("WEBPROXY_DOMAIN") or caddy.get("TPROXY_HOSTNAME") or "").strip()
    if host and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host):
        host = ""
    path = (service.get("WEBPROXY_PANEL_PATH") or "").strip()
    if path and not re.fullmatch(r"/[A-Za-z0-9_./~-]*", path):
        path = ""
    return host.lower(), path


def parse_inventory(files: dict[str, str]) -> dict:
    """Best-effort разбор JSON-файлов WPP. Никогда не сохраняет секреты."""
    inventory = {
        "protocols": [], "users": [], "subscriptions": [], "nodes": [], "cascades": [],
        "domain": "", "panel_host": "", "panel_path": "",
    }
    connections_doc = _json_or_none(files.get("/etc/web-proxy-panel/connections.json"))
    users_doc = _json_or_none(files.get("/etc/web-proxy-panel/users.json"))
    traffic_doc = _json_or_none(files.get("/var/lib/tproxy-panel/traffic.json"))
    if not isinstance(traffic_doc, dict) or not traffic_doc:
        fallback_traffic = users_doc.get("traffic") if isinstance(users_doc, dict) else None
        traffic_doc = fallback_traffic if isinstance(fallback_traffic, dict) else {}
    nodes_doc = _json_or_none(files.get("/etc/web-proxy-panel/nodes.json")) or _json_or_none(files.get("/var/lib/tproxy-panel/nodes.json"))
    cascades_doc = _json_or_none(files.get("/etc/web-proxy-panel/cascades.json"))
    data_doc = _json_or_none(files.get("/var/lib/tproxy-panel/data.json"))
    data_domain = _deep_find_domain(data_doc) if data_doc else ""
    unit_host, panel_path = _panel_unit_config(files)
    panel_host = unit_host or data_domain
    # Домен для TLS/отображения: только имя хоста. IP-режим остаётся domain="".
    domain = panel_host if re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", panel_host) else data_domain
    inventory["domain"] = domain
    inventory["panel_host"] = panel_host
    inventory["panel_path"] = panel_path
    seen_protocols: set[str] = set()

    def traffic_gb(profile_id: str) -> float | None:
        entry = traffic_doc.get(str(profile_id))
        if not isinstance(entry, dict):
            return None
        total = 0.0
        for key in ("up", "down"):
            try:
                total += max(0.0, float(entry.get(key, 0) or 0))
            except (TypeError, ValueError):
                return None
        return round(total / (1024 ** 3), 2)

    for row in _rows(connections_doc, "connections"):
        code = _map_remote_protocol(str(row.get("protocol", "")), row.get("config") if isinstance(row.get("config"), dict) else {})
        if code not in PROTOCOLS_BY_CODE:
            continue
        spec = PROTOCOLS_BY_CODE[code]
        cfg = row.get("config") if isinstance(row.get("config"), dict) else {}
        # Секреты из config не переносим: только порт и транспорт.
        safe_cfg = {k: v for k, v in cfg.items() if k in ("port", "transport", "route", "flow", "sni", "mode")}
        protocol_id = f"{code}:{row.get('id', '')}"
        if protocol_id in seen_protocols:
            continue
        seen_protocols.add(protocol_id)
        inventory["protocols"].append({
            "remote_id": str(row.get("id") or code), "code": code,
            "name": row.get("name") or spec["name"], "enabled": row.get("enabled", True) is not False,
            "port": int(cfg.get("port") or spec["port"]), "transport": str(cfg.get("transport") or spec["transport"]).lower(),
            "status": "running" if row.get("enabled", True) is not False else "stopped", "config": safe_cfg,
        })
    subscriptions = []
    for raw in _rows(users_doc, "subscriptions"):
        if not isinstance(raw.get("id"), str):
            continue
        limit = raw.get("traffic_limit_gb")
        if limit is None and raw.get("traffic_limit_bytes") is not None:
            try:
                limit = round(float(raw["traffic_limit_bytes"]) / (1024 ** 3), 2)
            except (TypeError, ValueError):
                limit = 0
        profile_ids = raw.get("profile_ids") if isinstance(raw.get("profile_ids"), list) else []
        profile_traffic = [traffic_gb(str(item)) for item in profile_ids]
        observed = [value for value in profile_traffic if value is not None]
        if observed:
            used = round(sum(observed), 2)
        else:
            used = raw.get("traffic_used_gb")
            if used is None and raw.get("traffic_used_bytes") is not None:
                try:
                    used = round(float(raw["traffic_used_bytes"]) / (1024 ** 3), 2)
                except (TypeError, ValueError):
                    used = 0
        protocols = []
        for item in raw.get("connections", []) if isinstance(raw.get("connections"), list) else []:
            if isinstance(item, dict):
                code = _map_remote_protocol(str(item.get("protocol", "")))
                if code in PROTOCOLS_BY_CODE and code not in protocols:
                    protocols.append(code)
        if isinstance(raw.get("protocols"), list):
            for item in raw["protocols"]:
                code = _map_remote_protocol(str(item))
                if code in PROTOCOLS_BY_CODE and code not in protocols:
                    protocols.append(code)
        if not protocols:
            protocols = ["vless_xhttp", "hysteria2"]
        subscriptions.append({
            "id": raw["id"], "name": str(raw.get("name", "Подписка")),
            "token": "", "enabled": raw.get("enabled", True) is not False,
            "max_devices": int(raw.get("max_devices", 0) or 0),
            "device_count": sum(1 for d in raw.get("devices", []) if isinstance(d, dict) and not d.get("revoked")) if isinstance(raw.get("devices"), list) else 0,
            "traffic_used_gb": float(used or 0), "traffic_limit_gb": float(limit or 0),
            "protocols": protocols,
        })
    inventory["subscriptions"] = subscriptions
    for raw in _rows(users_doc, "users"):
        if not isinstance(raw.get("id"), str):
            continue
        protocol_code = _map_remote_protocol(str(raw.get("protocol", "vless_xhttp")))
        limit = raw.get("traffic_limit_gb")
        if limit is None and raw.get("traffic_limit_bytes") is not None:
            try:
                limit = round(float(raw["traffic_limit_bytes"]) / (1024 ** 3), 2)
            except Exception:
                limit = 0
        used = traffic_gb(raw["id"])
        if used is None:
            used = raw.get("traffic_used_gb")
        if used is None and raw.get("traffic_used_bytes") is not None:
            try:
                used = round(float(raw["traffic_used_bytes"]) / (1024 ** 3), 2)
            except Exception:
                used = 0
        status = "active"
        if raw.get("disabled") is True or raw.get("enabled") is False or raw.get("revoked") is True:
            status = "disabled"
        inventory["users"].append({
            "id": raw["id"], "name": str(raw.get("name") or raw.get("login") or "user"),
            "protocol_code": protocol_code, "traffic_limit_gb": float(limit or 0),
            "traffic_used_gb": float(used or 0), "status": status, "source": "imported",
            "link": "", "conf": "", "connection_id": str(raw.get("connection_id", "")),
            "subscription_id": str(raw.get("subscription_id", "")), "expires_at": str(raw.get("expires_at", "")),
        })
    for raw in _rows(nodes_doc, "nodes"):
        if not isinstance(raw.get("id"), str):
            continue
        node_domain = str(raw.get("domain") or raw.get("host") or "")
        if not node_domain and raw.get("url"):
            from urllib.parse import urlparse
            try:
                node_domain = urlparse(str(raw["url"])).hostname or ""
            except Exception:
                node_domain = ""
        inventory["nodes"].append({
            "id": raw["id"], "name": str(raw.get("name") or raw.get("domain") or "Нода"),
            "domain": node_domain, "role": str(raw.get("role", "output")),
            "status": "connected" if raw.get("enabled", True) is not False else "disabled",
        })
    for raw in _rows(cascades_doc, "cascades") + _rows(cascades_doc, "ssh_cascades"):
        if not isinstance(raw, dict):
            continue
        inventory["cascades"].append({
            "id": str(raw.get("id") or raw.get("name") or "cascade"),
            "name": str(raw.get("name") or "Каскад"),
            "entry_host": str(raw.get("entry_host") or raw.get("listen_host") or ""),
            "exit_host": str(raw.get("exit_host") or raw.get("remote_host") or ""),
            "protocol_code": _map_remote_protocol(str(raw.get("protocol", "awg20"))),
            "status": "configured",
        })
    return inventory


def parse_remote_scan(
    host: str,
    outputs: dict[str, str],
    files: dict[str, str],
    *,
    latest_version: str = "",
    domain: str = "",
    cert: dict | None = None,
    ssh_user: str = "root",
) -> dict:
    ssh_values = _kv(outputs.get("ssh", ""))
    os_values = _kv(outputs.get("os", ""))
    wpp_values = _kv(outputs.get("wpp", ""))
    disk_values = _kv(outputs.get("disk", ""))
    services_out = outputs.get("services", "")
    firewall_out = outputs.get("firewall", "")
    arch = ssh_values.get("arch", "")
    installed = wpp_values.get("installed") == "1" or bool(wpp_values.get("wpp_update"))
    version = wpp_values.get("version", "")
    if version and not version.startswith("v"):
        version = "v" + version
    install_paths = []
    for line in outputs.get("wpp", "").splitlines():
        if line.startswith("path="):
            install_paths.append(line[5:].strip())
        elif line.startswith("wpp_update=") and line.split("=", 1)[1].strip():
            install_paths.append(line.split("=", 1)[1].strip())
        elif line.startswith("wpp_uninstall=") and line.split("=", 1)[1].strip():
            install_paths.append(line.split("=", 1)[1].strip())
    services = []
    for line in services_out.splitlines():
        if line.startswith("svc="):
            name, _, state = line[4:].partition(":")
            if name:
                services.append({"name": name, "state": state})
    # Разбор listening-сокетов.
    observed: set[tuple[str, int]] = set()
    for line in services_out.splitlines():
        m_proto = re.match(r"^(tcp|udp)\s+", line.strip(), re.I)
        if not m_proto:
            continue
        proto = m_proto.group(1).lower()
        m_port = re.search(r"\s(\S+?):(\d+)\s+\S+", line)
        if not m_port:
            continue
        try:
            observed.add((proto, int(m_port.group(2))))
        except ValueError:
            continue
    ports = []
    for spec in PORT_SPECS:
        if spec["key"] == "52000–52999/udp":
            observed_this = any(p == "udp" and 52000 <= port <= 52999 for p, port in observed)
        elif spec["key"] == "22/tcp":
            observed_this = True
        else:
            observed_this = (spec["proto"], spec["port"]) in observed
        ports.append({
            "key": spec["key"], "port": spec["port"], "proto": spec["proto"], "label": spec["label"],
            "state": "open" if observed_this else "closed", "firewall": None,
        })
    # Файрвол: ufw и nft/iptables — только для отображения, без изменения правил.
    backend, fw_status, allowed = "не обнаружен", "unknown", []
    if "ufw_begin" in firewall_out:
        backend = "ufw"
        m = re.search(r"Status:\s*(\w+)", firewall_out)
        fw_status = (m.group(1).lower() if m else "unknown")
        if fw_status in ("active", "активен"):
            for line in firewall_out.splitlines():
                if "ALLOW" in line.upper():
                    token = line.split()[0]
                    if re.match(r"^\d+(:\d+)?(/[a-z]+)?$", token):
                        allowed.append(token)
    elif "nft_begin" in firewall_out:
        backend, fw_status = "nftables", "configured"
    elif "ipt_begin" in firewall_out:
        backend, fw_status = "iptables", "configured"
    for line in firewall_out.splitlines():
        for m in re.finditer(r"dport\s+(\d+)(?::(\d+))?", line):
            if "accept" in line.lower():
                allowed.append(m.group(1) + (":" + m.group(2) if m.group(2) else ""))

    def kb_from_df(token: str) -> int | None:
        try:
            return int(float(token) / 1024)
        except Exception:
            return None

    tmp_mb = vartmp_mb = None
    for line in disk_values.get("", "").splitlines() if isinstance(disk_values, dict) else []:
        pass
    for line in outputs.get("disk", "").splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0].startswith("/dev/"):
            if parts[5] == "/tmp":
                tmp_mb = kb_from_df(parts[3])
            elif parts[5] == "/var/tmp":
                vartmp_mb = kb_from_df(parts[3])
    inventory = parse_inventory(files)
    domain = domain or inventory.get("domain", "")
    panel_host = inventory.get("panel_host", "") or domain or host
    panel_path = inventory.get("panel_path", "")
    panel_url = f"https://{panel_host}{panel_path}" if installed else ""
    latest = latest_version or ""
    warnings: list[str] = []
    if tmp_mb is not None and tmp_mb < 256:
        warnings.append(
            f"В /tmp свободно {tmp_mb} МБ — обновление может прерваться. "
            "Доступен обходной путь из README через /var/tmp."
        )
    if installed and latest and version and latest != version:
        warnings.append(f"Доступно обновление WPP: {version} → {latest}.")
    if installed and not inventory["protocols"]:
        warnings.append("Не удалось прочитать реестр подключений — протоколы не импортированы, но панель найдена.")
    scan = {
        "source": "ssh", "collected_at": utc_now(), "host": host,
        "hostname": ssh_values.get("hostname", ""), "os_name": os_values.get("os_name", "ОС не определена"),
        "os_id": (os_values.get("os_id") or "").lower(), "os_version_id": os_values.get("os_version_id", ""),
        "kernel": ssh_values.get("kernel", ""), "arch": arch, "root": ssh_values.get("uid") == "0",
        "ssh_user": ssh_values.get("user", ssh_user), "tools": os_values.get("tools", "").split(),
        "wpp_installed": installed, "wpp_version": version if installed else "",
        "latest_version": latest, "update_available": bool(installed and latest and version and latest != version),
        "install_paths": sorted(set(install_paths)), "services": services,
        "domain": domain, "panel_host": panel_host, "panel_path": panel_path,
        "panel_url": panel_url, "cert": cert or {"valid": False, "issuer": "", "days_left": None, "subject": domain},
        "tmp_free_mb": tmp_mb, "vartmp_free_mb": vartmp_mb, "disk_risk": bool(tmp_mb is not None and tmp_mb < 256),
        "firewall": {"backend": backend, "status": fw_status, "allowed": sorted(set(allowed))},
        "ports": ports, "warnings": warnings,
        "protocols": inventory["protocols"], "users": inventory["users"],
        "subscriptions": inventory["subscriptions"], "nodes": inventory["nodes"], "cascades": inventory["cascades"],
        "checks": [],
    }
    scan["checks"] = build_checks(scan)
    return scan


def live_scan(
    client,
    host: str,
    *,
    progress: Progress = None,
    latest_version: str = "",
    ssh_user: str = "root",
) -> dict:
    """Полное сканирование через SSH. Только чтение; ничего не меняет на сервере."""
    outputs: dict[str, str] = {}
    labels = {
        "ssh": "SSH: получены ОС и архитектура",
        "os": "ОС: определены дистрибутив и доступные утилиты",
        "wpp": "Поиск WPP: проверены версия и системные пути",
        "services": "Сервисы и порты: прочитаны systemd и listening-сокеты",
        "firewall": "Файрвол: прочитаны правила ufw/nftables/iptables",
        "disk": "Диск: проверено свободное место в /tmp и /var/tmp",
    }
    for stage in ("ssh", "os", "wpp", "services", "firewall", "disk"):
        _call(progress, stage, labels[stage])
        outputs[stage] = client.run(SCAN_STAGE_SCRIPTS[stage], timeout=35, retries=2)
    _call(progress, "domain", "Домен и сертификат: анализируется привязка панели")
    _call(progress, "inventory", "Инвентаризация: читаются users.json, connections.json, nodes.json")
    raw_files_out = client.run(INVENTORY_FILES_SCRIPT, timeout=45, retries=2)
    marker = "WPP_FILES_JSON "
    raw_json = ""
    for line in reversed(raw_files_out.splitlines()):
        if line.startswith(marker):
            raw_json = line[len(marker):]
            break
    raw_files = _json_or_none(raw_json) or {}
    files = {}
    for path, value in raw_files.items():
        decoded = _decode_file(value)
        if decoded is not None:
            files[path] = decoded
    # Домен узнаём до TLS-проверки, затем проверяем сертификат с локальной машины.
    preliminary = parse_inventory(files)
    domain = preliminary.get("domain", "")
    cert = None
    if domain:
        cert = probe_tls(domain)
        _call(progress, "cert", "TLS: сертификат проверен" if cert.get("valid") else "TLS: не удалось подтвердить сертификат с этой машины")
    else:
        _call(progress, "cert", "TLS: домен панели не обнаружен — проверка сертификата пропущена")
    return parse_remote_scan(host, outputs, files, latest_version=latest_version, domain=domain, cert=cert, ssh_user=ssh_user)


# ---------------------------------------------------------------------------
# Дрейф конфигурации
# ---------------------------------------------------------------------------


def diff_snapshots(old: dict, new: dict) -> list[dict]:
    """Сравнивает два снимка и возвращает понятные человеку расхождения."""
    old = old or {}
    drift: list[dict] = []

    def add(kind: str, title: str, detail: str, severity: str = "info") -> None:
        drift.append({"kind": kind, "title": title, "detail": detail, "severity": severity})

    if bool(old.get("wpp_installed")) != bool(new.get("wpp_installed")):
        add("wpp_installed", "Статус WPP изменился", f"{'установлена' if old.get('wpp_installed') else 'не установлена'} → {'установлена' if new.get('wpp_installed') else 'не установлена'}", "warn")
    elif old.get("wpp_version") != new.get("wpp_version"):
        add("version", "Версия WPP изменилась", f"{old.get('wpp_version') or '—'} → {new.get('wpp_version') or '—'}", "warn")
    if (old.get("domain") or "") != (new.get("domain") or ""):
        add("domain", "Домен панели изменился", f"{old.get('domain') or 'не привязан'} → {new.get('domain') or 'не привязан'}", "warn")

    def by_code(scan: dict) -> dict[str, dict]:
        result = {}
        for p in scan.get("protocols", []):
            result[p.get("code", "")] = p
        return result

    old_p, new_p = by_code(old), by_code(new)
    for code in sorted(set(old_p) | set(new_p)):
        spec = PROTOCOLS_BY_CODE.get(code, {})
        name = spec.get("name") or old_p.get(code, {}).get("name") or new_p.get(code, {}).get("name") or code
        if code not in old_p:
            add("protocol_added", f"Новый протокол: {name}", f"Включён на {new_p[code].get('port')}/{new_p[code].get('transport')}" if new_p[code].get("enabled") else "Добавлен, но выключен", "info")
        elif code not in new_p:
            add("protocol_removed", f"Протокол удалён: {name}", "Был в локальной инвентаризации, но не найден на сервере", "warn")
        else:
            a, b = old_p[code], new_p[code]
            if bool(a.get("enabled")) != bool(b.get("enabled")):
                add("protocol_changed", f"{name}: состояние изменено", f"{'включён' if a.get('enabled') else 'выключен'} → {'включён' if b.get('enabled') else 'выключен'}", "warn")
            if a.get("port") != b.get("port") or a.get("transport") != b.get("transport"):
                add("protocol_changed", f"{name}: изменён порт", f"{a.get('port')}/{a.get('transport')} → {b.get('port')}/{b.get('transport')}", "warn")

    def by_id(rows: list[dict]) -> dict[str, dict]:
        return {str(r.get("id", r.get("name", ""))): r for r in rows}

    old_u, new_u = by_id(old.get("users", [])), by_id(new.get("users", []))
    for uid in sorted(set(new_u) - set(old_u)):
        add("user_added", f"Новый пользователь: {new_u[uid].get('name', uid)}", f"Протокол {new_u[uid].get('protocol_code', '—')}", "info")
    for uid in sorted(set(old_u) - set(new_u)):
        add("user_removed", f"Пользователь отсутствует: {old_u[uid].get('name', uid)}", "Был в локальной базе, но не найден на сервере", "warn")
    for uid in sorted(set(old_u) & set(new_u)):
        a, b = old_u[uid], new_u[uid]
        if bool(a.get("traffic_limit_gb")) != bool(b.get("traffic_limit_gb")) or abs(float(a.get("traffic_limit_gb") or 0) - float(b.get("traffic_limit_gb") or 0)) > 0.01:
            add("user_changed", f"Лимит пользователя {b.get('name', uid)}", f"{a.get('traffic_limit_gb', 0)} ГБ → {b.get('traffic_limit_gb', 0)} ГБ", "info")
        if (a.get("status") or "active") != (b.get("status") or "active"):
            add("user_changed", f"Статус пользователя {b.get('name', uid)}", f"{a.get('status')} → {b.get('status')}", "warn")
    old_s, new_s = by_id(old.get("subscriptions", [])), by_id(new.get("subscriptions", []))
    for sid in sorted(set(new_s) - set(old_s)):
        add("subscription_added", f"Новая подписка: {new_s[sid].get('name', sid)}", "Создана вне GUI", "info")
    for sid in sorted(set(old_s) - set(new_s)):
        add("subscription_removed", f"Подписка отсутствует: {old_s[sid].get('name', sid)}", "Была в локальной базе, но не найдена на сервере", "warn")
    old_n, new_n = by_id(old.get("nodes", [])), by_id(new.get("nodes", []))
    for nid in sorted(set(new_n) - set(old_n)):
        add("node_added", f"Новая нода: {new_n[nid].get('name', nid)}", new_n[nid].get("domain", ""), "info")
    for nid in sorted(set(old_n) - set(new_n)):
        add("node_removed", f"Нода отсутствует: {old_n[nid].get('name', nid)}", "Возможно, отвязана или недоступна", "warn")
    old_fw = set((old.get("firewall") or {}).get("allowed", []))
    new_fw = set((new.get("firewall") or {}).get("allowed", []))
    if old_fw != new_fw:
        # Сравниваем только при наличии данных с обеих сторон.
        added, removed = sorted(new_fw - old_fw), sorted(old_fw - new_fw)
        if added:
            add("firewall", "Файрвол: добавлены правила", ", ".join(added), "info")
        if removed:
            add("firewall", "Файрвол: удалены правила", ", ".join(removed), "warn")
    old_ports = {p.get("key"): p.get("state") for p in old.get("ports", [])}
    for p in new.get("ports", []):
        before = old_ports.get(p.get("key"))
        if before is not None and before != p.get("state"):
            add("port", f"Порт {p.get('key')} изменил состояние", f"{before} → {p.get('state')}", "info")
    return drift


def drift_summary(drift: list[dict]) -> str:
    if not drift:
        return "Расхождений нет"
    return f"Обнаружено расхождений: {len(drift)}"
