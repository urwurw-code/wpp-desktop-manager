"""Синтетические данные и SSH-заглушка для автотестов.

Здесь нет демо-режима продукта: это только тестовые фикстуры для проверки
реального кода без сети. IP-адреса взяты из RFC 5737, домены — .example.com.
"""

from __future__ import annotations

import base64
import gzip
import json

from wpp_desktop.config import PORT_SPECS, PROTOCOL_CATALOG, utc_now
from wpp_desktop.discovery import build_checks, connection_probe_command
from wpp_desktop.ssh import SSHError

TEST_PASSWORD = "Very-Secret-Password-123!"
TEST_PANEL_PASSWORD = "VeryStrongPanelPass1!"


def probe_output() -> str:
    return (
        "WPP_SSH_OK\n"
        "user=root\n"
        "arch=x86_64\n"
        "uid=0\n"
        "kernel=Linux 6.8.0-51-generic x86_64\n"
        "os_id=ubuntu\n"
        "os_name=Ubuntu 22.04.5 LTS (Jammy Jellyfish)\n"
        "os_version_id=22.04\n"
        "tools=curl git python3 base64 \n"
        "port443=\n"
    )


def sample_scan(
    host: str = "203.0.113.42",
    *,
    version: str = "v2.9.1",
    domain: str | None = None,
    tmp_free_mb: int = 78,
    extra_drift: bool = False,
) -> dict:
    """Правдоподобный снимок установленной WPP. Секреты панели не содержит."""
    now = utc_now()
    if version == "v3.0.3":
        domain_default = "panel.hel.example.com"
        os_name, os_id, os_version = "Debian GNU/Linux 12 (bookworm)", "debian", "12"
        tmp_free_mb = 1240
    else:
        domain_default = "panel.fra.example.com"
        os_name, os_id, os_version = "Ubuntu 22.04.5 LTS (Jammy Jellyfish)", "ubuntu", "22.04"
    domain = domain_default if domain is None else domain
    panel_url = f"https://{domain}" if domain else f"https://{host}"

    enabled = {
        "vless_xhttp": True, "vless_reality": True, "hysteria2": True,
        "awg20": True, "awg31": False, "naive": False,
        "mieru": False, "mtproto": False, "tg_web": True, "openflux": False,
    }
    proto_ports = {
        "vless_xhttp": 443, "vless_reality": 8443, "hysteria2": 443, "awg20": 52000,
        "awg31": 52001, "naive": 443, "mieru": 52002, "mtproto": 2443, "tg_web": 443, "openflux": 443,
    }
    protocols = []
    for spec in PROTOCOL_CATALOG:
        code = spec["code"]
        if code == "awg31" and version != "v3.0.3":
            continue
        if code == "awg20" and version == "v3.0.3":
            continue
        is_on = bool(enabled.get(code, False))
        protocols.append({
            "remote_id": code,
            "code": code,
            "name": spec["name"],
            "enabled": is_on,
            "port": proto_ports.get(code, spec["port"]),
            "transport": spec["transport"],
            "status": "running" if is_on else "stopped",
            "config": json.dumps({"route": "direct"} if code == "vless_xhttp" else {}, ensure_ascii=False),
        })

    users = [
        {"id": "u-1", "name": "alex", "protocol_code": "vless_xhttp", "traffic_limit_gb": 100,
         "traffic_used_gb": 42.6, "status": "active", "source": "imported"},
        {"id": "u-2", "name": "maria", "protocol_code": "hysteria2", "traffic_limit_gb": 0,
         "traffic_used_gb": 128.4, "status": "active", "source": "imported"},
        {"id": "u-3", "name": "dev-team", "protocol_code": "awg20", "traffic_limit_gb": 500,
         "traffic_used_gb": 211.8, "status": "active", "source": "imported"},
        {"id": "u-4", "name": "test", "protocol_code": "vless_reality", "traffic_limit_gb": 50,
         "traffic_used_gb": 9.3, "status": "disabled", "source": "imported"},
    ]
    subscriptions = [
        {"id": "sub-team", "name": "Команда", "token": "", "enabled": True, "max_devices": 5,
         "device_count": 3, "traffic_used_gb": 128.4, "traffic_limit_gb": 0,
         "protocols": ["vless_xhttp", "hysteria2"]},
        {"id": "sub-guest", "name": "Гости", "token": "", "enabled": True, "max_devices": 2,
         "device_count": 1, "traffic_used_gb": 24.7, "traffic_limit_gb": 100,
         "protocols": ["vless_xhttp"]},
    ]
    nodes = [{
        "id": "node-1", "name": "Нода · выход", "domain": "node.example.com", "role": "output",
        "status": "connected",
    }]
    cascades = [{
        "id": "cascade-1", "name": "Тестовый каскад", "entry_host": host, "exit_host": "198.51.100.17",
        "protocol_code": "awg20", "status": "configured", "route_exit_ip": "198.51.100.17", "last_check": now,
    }]

    if extra_drift:
        for protocol in protocols:
            if protocol["code"] == "mieru":
                protocol.update({"enabled": True, "port": 52110, "status": "running"})
        users.append({
            "id": "u-ext", "name": "external-admin", "protocol_code": "mieru", "traffic_limit_gb": 200,
            "traffic_used_gb": 14.2, "status": "active", "source": "imported",
        })

    ports = []
    for spec in PORT_SPECS:
        key = spec["key"]
        if key == "22/tcp":
            is_open = True
        elif key == "443/tcp":
            is_open = True
        elif key == "443/udp":
            is_open = enabled.get("hysteria2", False)
        elif key == "8443/tcp":
            is_open = enabled.get("vless_reality", False)
        elif key == "52000–52999/udp":
            is_open = any(p["enabled"] and p["transport"] == "udp" and 52000 <= p["port"] <= 52999 for p in protocols)
        else:
            is_open = False
        ports.append({
            "key": key, "port": spec["port"], "proto": spec["proto"], "label": spec["label"],
            "state": "open" if is_open else "closed", "firewall": is_open,
        })

    warnings: list[str] = []
    if tmp_free_mb < 256:
        warnings.append(f"В /tmp свободно {tmp_free_mb} МБ — для обновления доступен обходной путь через /var/tmp.")
    if version != "v3.0.3":
        warnings.append(f"Доступно обновление WPP: {version} → v3.0.3.")

    scan = {
        "source": "ssh",
        "collected_at": now,
        "host": host,
        "hostname": "wpp-test-01",
        "os_name": os_name, "os_id": os_id, "os_version_id": os_version,
        "kernel": "Linux 6.8.0-51-generic x86_64",
        "arch": "x86_64", "root": True, "ssh_user": "root",
        "tools": ["curl", "git", "python3", "base64"],
        "wpp_installed": True, "wpp_version": version, "latest_version": "v3.0.3",
        "update_available": version != "v3.0.3",
        "services": [
            {"name": "tproxy-panel.service", "state": "active"},
            {"name": "caddy.service", "state": "active"},
            {"name": "tproxy-server.service", "state": "active"},
        ],
        "domain": domain, "panel_url": panel_url,
        "cert": {"valid": True, "issuer": "Let's Encrypt", "days_left": 54, "subject": domain},
        "tmp_free_mb": tmp_free_mb, "vartmp_free_mb": 1840, "disk_risk": tmp_free_mb < 256,
        "firewall": {
            "backend": "ufw", "status": "active",
            "allowed": ["22/tcp", "443/tcp", "443/udp", "8443/tcp", "52000:52999/udp"],
        },
        "ports": ports,
        "protocols": protocols, "users": users, "subscriptions": subscriptions,
        "nodes": nodes, "cascades": cascades, "warnings": warnings, "checks": [],
    }
    scan["checks"] = build_checks(scan)
    return scan


def connect_fixture_server(
    core,
    *,
    name: str = "Франкфурт · основной",
    host: str = "203.0.113.42",
    version: str = "v2.9.1",
    domain: str | None = None,
    management_mode: str = "manage",
    import_items: tuple[str, ...] = ("protocols", "users", "subscriptions", "nodes", "cascades"),
    extra_drift: bool = False,
    password: str = TEST_PASSWORD,
) -> str:
    """Создаёт сервер реальным путём connect_existing (без сети)."""
    scan = sample_scan(host, version=version, domain=domain, extra_drift=extra_drift)
    return core.connect_existing(
        {"name": name, "host": host, "ssh_port": 22, "ssh_user": "root",
         "auth_type": "password", "password": password},
        scan, management_mode=management_mode, import_items=import_items,
    )


class FakeSSHClient:
    """Минимальный SSH-транспорт: понимает probe, backup и команды WPP."""

    def __init__(self, *, temp_fail_once: bool = False, fail_backup: bool = False,
                 backup_payload: bytes | None = None, backup_plain_output: str | None = None):
        self.calls: list[dict] = []
        self.temp_fail_once = temp_fail_once
        self.fail_backup = fail_backup
        self.backup_payload = backup_payload if backup_payload is not None else b"test backup payload"
        self.backup_plain_output = backup_plain_output
        self._failed_tmp = False

    def run(self, command: str, timeout: int = 15, retries: int = 1, on_line=None,
            stdin_data: str | None = None, pty: bool = False, redact_output: bool = True) -> str:
        self.calls.append({
            "command": command, "stdin": stdin_data, "pty": pty,
            "timeout": timeout, "retries": retries, "redact_output": redact_output,
        })
        if command == connection_probe_command():
            return probe_output()
        if "wpp-desktop-backup" in command:
            if self.fail_backup:
                raise SSHError("Сервер вернул ошибку резервного копирования", output="tar: failed")
            if self.backup_plain_output is not None:
                return self.backup_plain_output
            return base64.b64encode(gzip.compress(self.backup_payload)).decode("ascii")
        if self.temp_fail_once and not self._failed_tmp and "update.sh" not in command and "TMPDIR=/var/tmp" not in command:
            # Первая попытка штатного обновления/установки упирается в /tmp.
            self._failed_tmp = True
            raise SSHError("Update failed: No space left on device", output="mktemp: failed: No space left on device")
        if on_line:
            on_line("Команда выполняется")
        return "OK: done\n"

    def commands(self) -> list[str]:
        return [call["command"] for call in self.calls]
