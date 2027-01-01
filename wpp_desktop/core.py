"""Бизнес-логика WPP Desktop Manager.

Ядро не импортирует Qt и пригодно для автотестов. Все операции с VPS идут
через системный OpenSSH; тесты подменяют ssh_client_factory и транспорт.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import shutil
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

from .config import (
    APP_VERSION,
    BUILTIN_RELEASES,
    FALLBACK_LATEST,
    RELEASES_API,
    UNINSTALL_BIN,
    app_data_dir,
    is_newer,
    is_stable_tag,
    normalize_tag,
    update_command,
    update_workaround_command,
    utc_now,
    version_key,
)
from .database import Database
from .discovery import (
    connection_checks,
    connection_probe_command,
    diff_snapshots,
    live_scan,
)
from .panel_api import (
    CONNECTION_PROTOCOLS,
    DIRECT_ACCOUNT_PROTOCOLS,
    PANEL_WRITE_ENDPOINTS,
    build_remote_script,
    parse_remote_output,
)
from .profile_backup import (
    ProfileBackupError,
    create_profile_backup,
    restore_profile_backup,
)
from .security import (
    SecretStore,
    ValidationError,
    redact,
    validate_domain,
    validate_email,
    validate_host,
    validate_panel_login,
    validate_panel_password,
    validate_ssh_port,
    validate_tag,
    validate_username,
)
from .ssh import SSHClient, SSHConfig, SSHError, remote_tar_backup_script
from .ssh_admin import (
    AdminArgumentError,
    FILE_WRITE_LIMIT,
    SERVER_FILE_ROOTS,
    SERVICE_LIST_COMMAND,
    build_backup_file_command,
    build_firewall_action_command,
    build_list_dir_script,
    build_logs_command,
    build_read_file_script,
    build_service_action_command,
    build_service_status_command,
    build_write_file_command,
    firewall_status_command,
    normalize_server_path,
    parse_list_dir_output,
    parse_read_file_output,
    parse_services,
)

Progress = Callable[[str], None] | None


class OperationError(RuntimeError):
    def __init__(self, message: str, *, code: str = "operation_failed", retry_command: str = "", extra: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retry_command = retry_command
        self.extra = extra or {}


class SafeGuardError(OperationError):
    def __init__(self, message: str):
        super().__init__(message, code="safety_guard")


class TmpSpaceError(OperationError):
    def __init__(self, message: str, retry_command: str, extra: dict | None = None):
        super().__init__(message, code="tmp_full", retry_command=retry_command, extra=extra)


def _new_id(prefix: str = "") -> str:
    return prefix + uuid.uuid4().hex[:16]


def _emit(progress: Progress, line: str) -> None:
    if progress:
        try:
            progress(redact(line))
        except Exception:
            pass


class Core:
    def __init__(self, data_dir: str | Path | None = None):
        self.data_dir = Path(data_dir) if data_dir else app_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(self.data_dir / "wpp-desktop.db")
        self.secrets = SecretStore(self.db, self.data_dir)
        self.event_callback: Callable[[str], None] | None = None
        # Фабрика SSH-клиента вынесена в атрибут, чтобы тесты могли подставить
        # безопасный фейковый транспорт без сети и без демо-режима в продукте.
        self.ssh_client_factory: Callable[[SSHConfig], Any] = lambda cfg: SSHClient(cfg, self.data_dir)
        self._init_defaults()
        self._purge_legacy_demo()
        self.secrets.rekey_if_needed()
        try:
            self.db.rotate_logs(int(self.db.setting("log_retention_days", 30) or 30))
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Служебные методы
    # ------------------------------------------------------------------
    def _init_defaults(self) -> None:
        defaults = {
            "schema_version": 2,
            "profile_name": "Алексей",
            "theme": "dark",
            "language": "ru",
            "ai_provider": "off",
            "ai_base_url": "https://api.openai.com/v1",
            "ai_model": "gpt-4o-mini",
            "notifications_telegram": False,
            "telegram_chat": "",
            "log_retention_days": 30,
            "onboarding_done": 0,
            "master_password": "0",
            "release_cache": {
                "releases": BUILTIN_RELEASES, "latest": FALLBACK_LATEST, "fetched_at": "",
                "builtin": True,
            },
        }
        for key, value in defaults.items():
            self.db.default_setting(key, value)

    def _purge_legacy_demo(self) -> None:
        """Удаляет данные демо-стенда, созданные версией 0.1.0.

        В новых установках таких записей нет. Миграция нужна, чтобы после
        обновления в списке VPS не оставались фиктивные серверы.
        """
        try:
            columns = {row["name"] for row in self.db.query("PRAGMA table_info(servers)")}
            ids: list[str] = []
            if "demo" in columns:
                ids = [row["id"] for row in self.db.query("SELECT id FROM servers WHERE demo=1")]
            for server_id in ids:
                self.db.delete_server(server_id)
                shutil.rmtree(self.data_dir / "backups" / server_id, ignore_errors=True)
                self.db.execute("DELETE FROM logs WHERE server_id=?", (server_id,))
                self.db.execute("DELETE FROM assistant_messages WHERE plan_json LIKE ?", (f"%{server_id}%",))
            self.db.execute("DELETE FROM settings WHERE key='demo_seeded'")
            if ids:
                self.db.add_log(
                    "Удалены устаревшие демо-данные", "warn",
                    f"Удалено фиктивных серверов: {len(ids)}. Добавьте реальные VPS заново.", level="warn",
                )
            self.db.set_setting("schema_version", 2)
        except Exception:
            # Миграция не должна мешать запуску приложения на нестандартной БД.
            pass

    def emit(self, topic: str) -> None:
        if self.event_callback:
            try:
                self.event_callback(topic)
            except Exception:
                pass

    def log(self, action: str, result: str = "ok", details: str = "", *, server: dict | None = None,
            level: str = "info", silent: bool = False) -> None:
        self.db.add_log(
            action, result, details,
            server_id=(server or {}).get("id", ""), server_name=(server or {}).get("name", ""), level=level,
        )
        if not silent:
            self.emit("logs")

    def setting(self, key: str, default: Any = None) -> Any:
        return self.db.setting(key, default)

    def set_setting(self, key: str, value: Any) -> None:
        self.db.set_setting(key, value)
        self.emit("settings")

    def _decorate_server(self, row: dict | None) -> dict | None:
        if row is None:
            return None
        for key, default in (("ports", []), ("firewall", {}), ("cert", {}), ("snapshot", {}), ("drift", [])):
            json_key = key + "_json"
            try:
                row[key] = json.loads(row.get(json_key) or json.dumps(default))
            except Exception:
                row[key] = default
        row["has_ssh_password"] = self.secrets.has("ssh_password", row["id"])
        row["has_key_passphrase"] = self.secrets.has("ssh_key_passphrase", row["id"])
        # Ручной адрес панели имеет приоритет над адресом из последнего сканирования.
        row["panel_url_auto"] = str(row.get("panel_url", "") or "")
        manual_panel_url = str(row.get("panel_url_manual", "") or "").strip()
        if manual_panel_url:
            row["panel_url"] = manual_panel_url
        tags = [t.strip() for t in (row.get("tags") or "").split(",") if t.strip()]
        row["tag_list"] = tags
        return row

    def servers(self, include_unlinked: bool = True) -> list[dict]:
        return [self._decorate_server(s) for s in self.db.servers(include_unlinked)]  # type: ignore[misc]

    def server(self, server_id: str) -> dict | None:
        return self._decorate_server(self.db.server(server_id))

    def latest_stable(self) -> str:
        cache = self.db.setting("release_cache", {}) or {}
        return cache.get("latest") or FALLBACK_LATEST

    # ------------------------------------------------------------------
    # Серверы и доступы
    # ------------------------------------------------------------------
    def _duplicate(self, host: str, port: int, exclude_id: str = "") -> dict | None:
        return self.db.one(
            "SELECT * FROM servers WHERE host=? AND ssh_port=? AND linked=1 AND id<>? LIMIT 1",
            (host, int(port), exclude_id),
        )

    def create_server(
        self,
        *,
        name: str = "",
        host: str,
        ssh_port: int = 22,
        ssh_user: str = "root",
        auth_type: str = "password",
        password: str | None = None,
        key_path: str = "",
        passphrase: str = "",
        kind: str = "new",
        status: str = "unknown",
        tags: str = "",
        environment: str = "production",
        wpp_installed: bool = False,
        wpp_version: str = "",
        domain: str = "",
        panel_url: str = "",
        management_mode: str = "manage",
        allow_duplicate: bool = False,
    ) -> str:
        host = validate_host(host)
        ssh_port = validate_ssh_port(ssh_port)
        ssh_user = validate_username(ssh_user)
        auth_type = "key" if auth_type == "key" else "password"
        if not allow_duplicate and self._duplicate(host, ssh_port):
            raise OperationError(
                f"Сервер {host}:{ssh_port} уже добавлен. Выполните пересканирование или откройте существующую запись.",
                code="duplicate",
            )
        if auth_type == "password" and not password:
            raise OperationError("Укажите пароль SSH", code="validation")
        if auth_type == "key":
            if not key_path:
                raise OperationError("Укажите путь к приватному SSH-ключу", code="validation")
            if not Path(key_path).expanduser().is_file():
                raise OperationError("Файл SSH-ключа не найден", code="validation")
            key_path = str(Path(key_path).expanduser())
        server_id = _new_id("srv-")
        name = (name or "").strip() or host
        now = utc_now()
        row = {
            "id": server_id, "name": name, "host": host, "ssh_port": ssh_port, "ssh_user": ssh_user,
            "auth_type": auth_type, "key_path": key_path, "environment": environment,
            "kind": "existing" if kind == "existing" else "new", "linked": 1, "status": status,
            "demo": 0, "wpp_installed": int(wpp_installed), "wpp_version": wpp_version,
            "latest_version": self.latest_stable(), "domain": domain, "panel_url": panel_url,
            "panel_url_manual": "",
            "panel_login": "", "management_mode": management_mode if management_mode in ("manage", "readonly") else "manage",
            "tags": tags, "created_at": now, "updated_at": now,
        }
        with self.db.transaction():
            self.db.insert_server(row)
            if auth_type == "password":
                self.secrets.set("ssh_password", server_id, password or "")
            elif passphrase:
                self.secrets.set("ssh_key_passphrase", server_id, passphrase)
        self.log("VPS добавлен", details=f"{name} · {ssh_user}@{host}:{ssh_port}", server={"id": server_id, "name": name})
        self.emit("servers")
        return server_id

    def update_credentials(
        self,
        server_id: str,
        *,
        auth_type: str | None = None,
        password: str | None = None,
        key_path: str | None = None,
        passphrase: str | None = None,
        ssh_user: str | None = None,
        ssh_port: int | None = None,
    ) -> None:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        fields: dict[str, Any] = {}
        try:
            if auth_type in ("password", "key"):
                fields["auth_type"] = auth_type
            if ssh_user is not None:
                fields["ssh_user"] = validate_username(ssh_user)
            if ssh_port is not None:
                fields["ssh_port"] = validate_ssh_port(ssh_port)
            if key_path is not None:
                path = str(Path(key_path).expanduser())
                if fields.get("auth_type", server.get("auth_type")) == "key" and not Path(path).is_file():
                    raise ValidationError("Файл SSH-ключа не найден")
                fields["key_path"] = path
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        if password:
            self.secrets.set("ssh_password", server_id, password)
        if passphrase:
            self.secrets.set("ssh_key_passphrase", server_id, passphrase)
        if fields:
            self.db.update_server(server_id, **fields)
        self.log("Доступы обновлены", details="Секреты сохранены в защищённом хранилище", server=server)
        self.emit("servers")

    def update_server_record(
        self,
        server_id: str,
        *,
        name: str,
        host: str,
        ssh_port: int = 22,
        ssh_user: str = "root",
        auth_type: str = "password",
        password: str = "",
        key_path: str = "",
        passphrase: str = "",
        tags: str = "",
        environment: str = "production",
        management_mode: str = "manage",
        panel_url: str | None = None,
    ) -> dict:
        """Редактирует запись VPS: имя, адрес, SSH-доступы, теги и режим.

        Смена host считается переходом на другой сервер: локальная карта и
        инвентаризация старого хоста очищаются до нового сканирования.
        Смена имени, тегов, порта или доступов карту не сбрасывает.
        """
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        name = (name or "").strip() or server.get("name") or host
        try:
            host = validate_host(host)
            ssh_port = validate_ssh_port(ssh_port)
            ssh_user = validate_username(ssh_user)
            auth_type = "key" if auth_type == "key" else "password"
            if auth_type == "key":
                path = str(Path(key_path).expanduser()) if key_path else server.get("key_path", "")
                if not path or not Path(path).is_file():
                    raise ValidationError("Файл SSH-ключа не найден")
                key_path = path
            else:
                key_path = server.get("key_path", "")
            if len(name) > 120 or any(ord(c) < 32 for c in name):
                raise ValidationError("Имя сервера должно быть от 1 до 120 символов")
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        if self._duplicate(host, ssh_port, exclude_id=server_id):
            raise OperationError(
                f"Сервер {host}:{ssh_port} уже добавлен в список. Откройте существующую запись.",
                code="duplicate",
            )
        password = password or ""
        passphrase = passphrase or ""
        if auth_type == "password" and not password and not self.secrets.get("ssh_password", server_id):
            raise OperationError("Укажите пароль SSH для выбранного способа входа", code="validation")
        environment = (environment or "production").strip()[:32] or "production"
        tags = ",".join(dict.fromkeys(t.strip() for t in (tags or "").split(",") if t.strip()))[:200]
        management_mode = "readonly" if management_mode in ("monitor", "readonly") else "manage"
        host_changed = host != str(server.get("host", "")).lower()
        old_panel_url = str(server.get("panel_url", "") or "").strip()
        new_panel_url = ""
        if panel_url is not None:
            candidate = (panel_url or "").strip()
            if candidate:
                if "://" not in candidate:
                    candidate = "https://" + candidate
                parsed = urlsplit(candidate)
                if (
                    parsed.scheme not in ("http", "https") or not parsed.netloc
                    or parsed.username or parsed.password or any(ch.isspace() for ch in candidate)
                ):
                    raise OperationError(
                        "Укажите корректный адрес панели: http(s)://хост/путь или оставьте поле пустым",
                        code="validation",
                    )
                try:
                    hostname = validate_host(parsed.hostname or "")
                    _ = parsed.port
                except (ValidationError, ValueError) as exc:
                    raise OperationError(
                        "Укажите корректный адрес панели: http(s)://хост/путь или оставьте поле пустым",
                        code="validation",
                    ) from exc
                try:
                    ipaddress.ip_address(hostname)
                except ValueError:
                    if "." not in hostname:
                        raise OperationError(
                            "Укажите корректный адрес панели: http(s)://хост/путь или оставьте поле пустым",
                            code="validation",
                        )
                new_panel_url = candidate.rstrip("/")
        fields: dict[str, Any] = {
            "name": name, "host": host, "ssh_port": ssh_port, "ssh_user": ssh_user,
            "auth_type": auth_type, "key_path": key_path, "tags": tags,
            "environment": environment, "management_mode": management_mode,
        }
        if panel_url is not None:
            auto_panel_url = str(server.get("panel_url_auto", "") or "").strip().rstrip("/")
            if not new_panel_url:
                fields["panel_url_manual"] = ""
            elif host_changed:
                # Старый адрес панели не переносим на новый сервер. Сохраняем
                # только если пользователь явно указал другой адрес.
                fields["panel_url_manual"] = "" if new_panel_url == old_panel_url.rstrip("/") else new_panel_url
            elif new_panel_url == auto_panel_url and not str(server.get("panel_url_manual", "") or "").strip():
                fields["panel_url_manual"] = ""
            else:
                fields["panel_url_manual"] = new_panel_url
        if host_changed:
            if panel_url is None:
                fields["panel_url_manual"] = ""
            fields.update({
                "wpp_installed": 0, "wpp_version": "", "latest_version": self.latest_stable(),
                "domain": "", "panel_url": "", "panel_login": "", "status": "unknown",
                "os_name": "", "arch": "", "tmp_free_mb": None, "vartmp_free_mb": None,
                "users_count": 0, "traffic_today": 0.0, "snapshot_json": "{}", "drift_json": "[]",
                "ports_json": "[]", "firewall_json": "{}", "cert_json": "{}", "last_seen": "",
            })
        with self.db.transaction():
            self.db.update_server(server_id, **fields)
            if auth_type == "password":
                if password:
                    self.secrets.set("ssh_password", server_id, password)
            else:
                self.secrets.delete("ssh_password", server_id)
            if passphrase:
                self.secrets.set("ssh_key_passphrase", server_id, passphrase)
            if host_changed:
                for table in ("protocols", "users", "subscriptions", "nodes", "cascades"):
                    self.db.execute(f"DELETE FROM {table} WHERE server_id=?", (server_id,))
                self.secrets.delete("panel_password", server_id)
        self.log(
            "Запись VPS изменена",
            details=f"{name} · {ssh_user}@{host}:{ssh_port} · режим: {management_mode}"
            + (" · адрес изменён, карта очищена" if host_changed else ""),
            server={"id": server_id, "name": name},
        )
        self.emit("servers")
        return self.server(server_id) or {}

    def credentials_payload(self, server_id: str) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        return {
            "id": server_id, "name": server.get("name", ""), "host": server["host"],
            "ssh_port": int(server.get("ssh_port", 22)), "ssh_user": server.get("ssh_user", "root"),
            "auth_type": server.get("auth_type", "password"),
            "password": self.secrets.get("ssh_password", server_id) or "",
            "key_path": server.get("key_path", ""),
            "passphrase": self.secrets.get("ssh_key_passphrase", server_id) or "",
            "kind": server.get("kind", "new"), "management_mode": server.get("management_mode", "manage"),
        }

    def test_connection(self, fields: dict) -> dict:
        """Быстрая проверка требований. Возвращает ok + список чекбоксов."""
        try:
            host = validate_host(fields.get("host", ""))
            port = validate_ssh_port(fields.get("ssh_port", 22))
            user = validate_username(fields.get("ssh_user", "root"))
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        try:
            cfg = SSHConfig(
                host=host, port=port, user=user, auth_type=fields.get("auth_type", "password"),
                password=fields.get("password", "") or "", key_path=fields.get("key_path", ""),
                key_passphrase=fields.get("passphrase", "") or "", timeout=15,
            )
            client = self.ssh_client_factory(cfg)
            output = client.run(connection_probe_command(), timeout=25, retries=1)
            checks = connection_checks(output)
            for item in checks:
                if item["id"] == "ssh":
                    item["label"] = "SSH-логин"
                    item["detail"] = f"{user}@{host}:{port} — вход выполнен"
            return {"ok": all(c["status"] != "fail" for c in checks), "checks": checks, "output": redact(output)}
        except SSHError as exc:
            return {
                "ok": False,
                "checks": [{"id": "ssh", "label": "SSH-логин", "status": "fail", "detail": str(exc)}],
                "output": redact(getattr(exc, "output", "")) or str(exc),
                "error": str(exc),
            }
        except Exception as exc:
            return {
                "ok": False,
                "checks": [{"id": "ssh", "label": "SSH-логин", "status": "fail", "detail": redact(str(exc))}],
                "output": redact(str(exc)), "error": redact(str(exc)),
            }

    def _client_for_payload(self, fields: dict):
        cfg = SSHConfig(
            host=fields["host"], port=int(fields.get("ssh_port", 22)), user=fields.get("ssh_user", "root"),
            auth_type=fields.get("auth_type", "password"), password=fields.get("password", "") or "",
            key_path=fields.get("key_path", ""), key_passphrase=fields.get("passphrase", "") or "",
        )
        return self.ssh_client_factory(cfg)

    def scan_with_fields(self, fields: dict, progress: Callable[[str, str], None] | None = None) -> dict:
        try:
            client = self._client_for_payload(fields)
            return live_scan(
                client, fields["host"], progress=progress,
                latest_version=self.latest_stable(), ssh_user=fields.get("ssh_user", "root"),
            )
        except SSHError as exc:
            raise OperationError(str(exc), code="ssh") from exc

    def scan_server(self, server_id: str, progress: Callable[[str, str], None] | None = None) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("linked"):
            raise OperationError("Сервер отвязан локально. Сначала восстановите привязку.", code="unlinked")
        if server.get("auth_type") == "password" and not self.secrets.get("ssh_password", server_id):
            raise OperationError("Для этого сервера не сохранён SSH-пароль. Укажите доступы заново.", code="credentials_required")
        try:
            client = self._client_for_payload(self.credentials_payload(server_id))
            return live_scan(
                client, server["host"], progress=progress,
                latest_version=self.latest_stable(), ssh_user=server.get("ssh_user", "root"),
            )
        except SSHError as exc:
            raise OperationError(str(exc), code="ssh") from exc

    def apply_scan(self, server_id: str, scan: dict, *, import_data: bool = False, first: bool = False,
                   management_mode: str | None = None, mode: str | None = None) -> list[dict]:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        old_snapshot = server.get("snapshot") or {}
        drift = [] if first or not old_snapshot else diff_snapshots(old_snapshot, scan)
        fields: dict[str, Any] = {
            "status": "online",
            "wpp_installed": int(bool(scan.get("wpp_installed"))),
            "wpp_version": scan.get("wpp_version") or "",
            "latest_version": scan.get("latest_version") or self.latest_stable(),
            "domain": scan.get("domain", "") or "",
            "panel_url": scan.get("panel_url", "") or "",
            "os_name": scan.get("os_name", "") or "",
            "arch": scan.get("arch", "") or "",
            "tmp_free_mb": scan.get("tmp_free_mb"),
            "vartmp_free_mb": scan.get("vartmp_free_mb"),
            "ports_json": json.dumps(scan.get("ports", []) or [], ensure_ascii=False),
            "firewall_json": json.dumps(scan.get("firewall", {}) or {}, ensure_ascii=False),
            "cert_json": json.dumps(scan.get("cert", {}) or {}, ensure_ascii=False),
            "snapshot_json": json.dumps(scan, ensure_ascii=False),
            "drift_json": json.dumps(drift, ensure_ascii=False),
            "last_seen": utc_now(),
        }
        if management_mode in ("manage", "readonly"):
            fields["management_mode"] = management_mode
        elif mode in ("readonly", "monitor"):
            fields["management_mode"] = "readonly"
        elif mode == "manage":
            fields["management_mode"] = "manage"
        with self.db.transaction():
            self.db.update_server(server_id, **fields)
            if import_data:
                self.db.replace_imported_inventory(server_id, scan)
                self.db.update_server(
                    server_id, drift_json="[]", users_count=len(self.db.users(server_id)),
                    traffic_today=round(sum(float(u.get("traffic_used_gb", 0) or 0) for u in scan.get("users", [])), 2),
                )
                drift = []
            else:
                # Трафик меняется постоянно и не является дрейфом конфигурации:
                # обновляем счётчики сразу, не подменяя остальную инвентаризацию.
                self.db.update_traffic(server_id, scan)
        self.log(
            "Сканирование сервера" + (" (первое подключение)" if first else " (пересканирование)"),
            "ok",
            f"WPP: {scan.get('wpp_version') or 'не найдена'} · протоколов: {len(scan.get('protocols', []))} · "
            f"пользователей: {len(scan.get('users', []))} · расхождений: {len(drift)}",
            server=server,
        )
        if not first and drift:
            self.log("Обнаружен дрейф конфигурации", "warn", "; ".join(d["title"] for d in drift[:5]), server=server, level="warn")
        self.emit("servers")
        return drift

    def connect_existing(
        self,
        payload: dict,
        scan: dict,
        *,
        management_mode: str = "manage",
        import_items: Iterable[str] = ("protocols", "users", "subscriptions", "nodes", "cascades"),
        tag: str = "",
    ) -> str:
        """Подключает существующий VPS. Никогда не запускает install.sh."""
        import_items = tuple(import_items)
        server_id = self.create_server(
            name=payload.get("name", ""), host=payload["host"], ssh_port=payload.get("ssh_port", 22),
            ssh_user=payload.get("ssh_user", "root"), auth_type=payload.get("auth_type", "password"),
            password=payload.get("password"), key_path=payload.get("key_path", ""),
            passphrase=payload.get("passphrase", ""),
            kind="existing", status="online", tags=tag or payload.get("tags", ""),
        )
        filtered_scan = dict(scan)
        for key in ("protocols", "users", "subscriptions", "nodes", "cascades"):
            filtered_scan[key] = list(scan.get(key, [])) if key in import_items else []
        try:
            self.apply_scan(
                server_id, scan, import_data=bool(import_items), first=True,
                management_mode="readonly" if management_mode in ("monitor", "readonly") else "manage",
            )
        except Exception:
            self.db.delete_server(server_id)
            raise
        if import_items:
            self.db.replace_imported_inventory(server_id, filtered_scan)
            self.db.update_server(server_id, users_count=len(self.db.users(server_id)))
        server = self.server(server_id)
        self.log(
            "Подключён существующий VPS",
            details=(
                f"WPP {scan.get('wpp_version') or 'не найдена'}; режим: "
                f"{'только мониторинг' if management_mode in ('monitor', 'readonly') else 'управлять как есть'}; "
                f"импортировано: {', '.join(import_items) if import_items else 'ничего'}. install.sh не запускался."
            ),
            server=server,
        )
        self.emit("servers")
        return server_id

    def synchronize_server(self, server_id: str) -> int:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        snapshot = server.get("snapshot") or {}
        if not snapshot:
            raise OperationError("Нет снимка сервера для синхронизации. Запустите пересканирование.", code="no_snapshot")
        drift = server.get("drift") or []
        self.db.replace_imported_inventory(server_id, snapshot)
        self.db.update_server(
            server_id, drift_json="[]", users_count=len(self.db.users(server_id)),
            traffic_today=round(sum(float(u.get("traffic_used_gb", 0) or 0) for u in self.db.users(server_id)), 2),
        )
        self.log("Дрейф синхронизирован", details=f"Локальные данные обновлены по серверу; изменений: {len(drift)}", server=server)
        self.emit("servers")
        return len(drift)

    def set_management_mode(self, server_id: str, mode: str) -> None:
        if mode not in ("manage", "readonly"):
            raise OperationError("Недопустимый режим управления", code="validation")
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        self.db.update_server(server_id, management_mode=mode)
        self.log("Режим управления изменён", details="Управлять как есть" if mode == "manage" else "Только мониторинг (read-only)", server=server)
        self.emit("servers")

    def unlink_server_local(self, server_id: str) -> None:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        with self.db.transaction():
            self.db.update_server(server_id, linked=0, status="unlinked")
            self.db.execute("UPDATE nodes SET status='unlinked' WHERE server_id=?", (server_id,))
        self.log(
            "Отвязан только здесь", "warn",
            "Сервер исключён из управления на этом компьютере. Панель на VPS не изменялась; ранее выданные ключи и подписки могут оставаться активными.",
            server=server, level="warn",
        )
        self.emit("servers")

    def relink_server_local(self, server_id: str) -> None:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        self.db.update_server(server_id, linked=1, status="unknown")
        self.log("Привязка восстановлена", details="Сервер снова доступен для пересканирования", server=server)
        self.emit("servers")

    def delete_server_local(self, server_id: str) -> None:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        name, host = server["name"], server["host"]
        self.db.delete_server(server_id)
        self.log("Удалён из списка", "warn", f"{name} ({host}) удалён только из локального списка; на VPS ничего не менялось.", server={"id": server_id, "name": name}, level="warn")
        self.emit("servers")

    def _require_mutable(self, server_id: str, action: str = "изменения") -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("linked"):
            raise OperationError("Сервер отвязан локально", code="unlinked")
        if server.get("management_mode") == "readonly":
            raise SafeGuardError(f"Сервер в режиме «Только мониторинг»: {action} запрещены. Переключите режим на «Управлять как есть».")
        if not server.get("wpp_installed"):
            raise OperationError("На сервере не установлена панель WPP", code="not_installed")
        return server

    # ------------------------------------------------------------------
    # Управление содержимым установленной панели WPP
    # ------------------------------------------------------------------
    def _panel_remote(self, server_id: str, request: dict, *, progress: Progress = None, timeout: int = 240) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("linked"):
            raise OperationError("Сервер отвязан локально", code="unlinked")
        if not server.get("wpp_installed"):
            raise OperationError("На сервере не установлена панель WPP", code="not_installed")
        script = build_remote_script(request)
        _emit(progress, "Запрос к панели WPP через SSH…")
        try:
            client = self._server_command_client(server)
            run_kwargs = {"timeout": timeout, "retries": 1, "stdin_data": script}
            if request.get("action") in ("links", "download_backup"):
                # Ссылки подписки и архив WPP — осознанная выдача секретов в GUI.
                # Обычный SSH-транспорт маскирует токены, поэтому для этих
                # запросов возвращаем строку без редакции (в журнал она не идёт).
                run_kwargs["redact_output"] = False
            output = client.run("python3 -", **run_kwargs)
        except SSHError as exc:
            raise OperationError(
                "Не удалось выполнить операцию панели WPP: " + (str(exc).splitlines()[0][:240] if str(exc) else "SSH-ошибка"),
                code="panel_ssh",
            ) from exc
        try:
            result = parse_remote_output(output)
        except ValueError as exc:
            snippet = redact((output or "")[-400:]).strip()
            raise OperationError(
                "Панель WPP не вернула результат операции." + (" Вывод: " + snippet if snippet else ""),
                code="panel_failed",
            ) from exc
        if not result.get("ok"):
            raise OperationError(
                str(result.get("message") or "Панель WPP отклонила операцию."),
                code="panel_failed", extra={"status": result.get("status")},
            )
        return result

    def panel_state(self, server_id: str) -> dict:
        """Текущее состояние подключений, клиентов, нод и мостов WPP (без секретов)."""
        return self._panel_remote(server_id, {"action": "state"}, timeout=90)

    def panel_links(self, server_id: str) -> dict:
        """Ссылки подписок и прямых клиентов. Возвращаются только в GUI, не в журнал."""
        return self._panel_remote(server_id, {"action": "links"}, timeout=120)

    def _panel_write(self, server_id: str, endpoint: str, form: dict, *, action: str,
                     details: str = "", progress: Progress = None, timeout: int = 300) -> dict:
        if endpoint not in PANEL_WRITE_ENDPOINTS:
            raise OperationError("Операция панели WPP не разрешена", code="validation")
        server = self._require_mutable(server_id, "изменение данных панели WPP")
        _emit(progress, "Отправка операции в панель WPP…")
        result = self._panel_remote(
            server_id,
            {"action": "post", "endpoint": endpoint, "form": form},
            progress=progress, timeout=timeout,
        )
        self.log("Панель WPP: " + action, details=details, server=server)
        resynced = False
        refresh_error = ""
        try:
            _emit(progress, "Обновление локальной карты сервера…")
            scan = self.scan_server(
                server_id,
                progress=(lambda stage, line: _emit(progress, line)) if progress else None,
            )
            self.apply_scan(server_id, scan, import_data=True)
            resynced = True
        except Exception as exc:  # noqa: BLE001
            refresh_error = redact(str(exc))[:300]
            self.log("Не удалось обновить карту после операции панели", "warn", refresh_error, server=server, level="warn", silent=True)
        result.update({"resynced": resynced, "refresh_error": refresh_error})
        self.emit("servers")
        return result

    # -- подключения / протоколы -----------------------------------------
    def save_connection(
        self, server_id: str, *,
        connection_id: str = "", name: str, protocol: str,
        route: str = "direct", provider: str = "custom", public_host: str = "",
        sni: str = "", host_header: str = "", fingerprint: str = "chrome",
        port: int | None = None, extra_transport: str = "",
        progress: Progress = None,
    ) -> dict:
        protocol = (protocol or "").strip().lower()
        name = (name or "").strip()
        if protocol not in CONNECTION_PROTOCOLS:
            raise OperationError("Неизвестный протокол подключения", code="validation")
        if not name or len(name) > 80:
            raise OperationError("Укажите название подключения длиной до 80 символов", code="validation")
        form = {"operation": "save", "id": connection_id or "", "name": name, "protocol": protocol}
        if protocol == "vless":
            if route not in ("direct", "cdn"):
                raise OperationError("Неизвестный маршрут VLESS", code="validation")
            if provider not in ("beget", "selectel", "yandex", "vk", "timeweb", "custom"):
                raise OperationError("Неизвестный CDN-провайдер", code="validation")
            if fingerprint not in ("chrome", "firefox", "safari", "edge", "random", "randomized"):
                raise OperationError("Неизвестный TLS fingerprint", code="validation")
            form.update({
                "route": route, "provider": provider, "public_host": (public_host or "").strip(),
                "sni": (sni or "").strip(), "host_header": (host_header or "").strip(),
                "fingerprint": fingerprint,
            })
        else:
            if protocol == "mieru":
                transport = (extra_transport or "TCP").upper()
                if transport not in ("TCP", "UDP"):
                    raise OperationError("Mieru поддерживает TCP или UDP", code="validation")
                form["extra_transport"] = transport
            if port is not None:
                try:
                    port_value = int(port)
                except (TypeError, ValueError) as exc:
                    raise OperationError("Порт должен быть числом", code="validation") from exc
                if not 0 <= port_value <= 65535:
                    raise OperationError("Порт должен быть в диапазоне 0–65535", code="validation")
                form["port"] = str(port_value)
            elif not connection_id:
                defaults = {"hysteria": 8443, "naive": 53000, "mieru": 54000}
                form["port"] = str(defaults.get(protocol, 0))
        details = f"{name} · {protocol}"
        if protocol == "vless":
            details += f" · {route}" + (f" · {provider}" if route == "cdn" else "")
        return self._panel_write(
            server_id, "/connection-action", form,
            action=("подключение создано" if not connection_id else "подключение изменено"),
            details=details, progress=progress,
        )

    def clone_connection(self, server_id: str, connection_id: str, progress: Progress = None) -> dict:
        if not connection_id:
            raise OperationError("Не выбрано подключение", code="validation")
        return self._panel_write(
            server_id, "/connection-action", {"operation": "clone", "id": connection_id},
            action="подключение клонировано", details=connection_id, progress=progress,
        )

    def toggle_connection(self, server_id: str, connection_id: str, progress: Progress = None) -> dict:
        return self._panel_write(
            server_id, "/connection-action", {"operation": "toggle", "id": connection_id},
            action="состояние подключения изменено", details=connection_id, progress=progress,
        )

    def delete_connection(self, server_id: str, connection_id: str, progress: Progress = None) -> dict:
        return self._panel_write(
            server_id, "/connection-action", {"operation": "delete", "id": connection_id},
            action="подключение удалено", details=connection_id, progress=progress,
        )

    # -- подписки ----------------------------------------------------------
    @staticmethod
    def _validate_subscription_ids(connection_ids: Iterable[str]) -> list[str]:
        ids: list[str] = []
        for raw in connection_ids:
            value = str(raw)
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{2,63}", value):
                raise OperationError("Некорректное подключение для подписки", code="validation")
            if value not in ids:
                ids.append(value)
        if not ids:
            raise OperationError("Выберите хотя бы одно подключение VLESS или Hysteria2", code="validation")
        return ids

    def create_subscription(
        self, server_id: str, *, name: str, max_devices: int = 0,
        connection_ids: Iterable[str] = (), failover_enabled: bool = True,
        progress: Progress = None,
    ) -> dict:
        name = (name or "").strip()
        if not name or len(name) > 80:
            raise OperationError("Укажите имя подписки длиной до 80 символов", code="validation")
        try:
            limit = int(max_devices)
        except (TypeError, ValueError) as exc:
            raise OperationError("Лимит устройств должен быть целым числом", code="validation") from exc
        if not 0 <= limit <= 20:
            raise OperationError("Лимит устройств должен быть от 0 до 20", code="validation")
        form: dict[str, str] = {
            "operation": "create", "name": name, "max_devices": str(limit),
            "failover_enabled": "1" if failover_enabled else "0",
        }
        for cid in self._validate_subscription_ids(connection_ids):
            form["connection_" + cid] = "1"
        return self._panel_write(
            server_id, "/subscription-action", form,
            action="подписка создана", details=f"{name} · устройств: {limit}", progress=progress,
        )

    def update_subscription(
        self, server_id: str, *, subscription_id: str, name: str, max_devices: int = 0,
        connection_ids: Iterable[str] = (), failover_enabled: bool = True,
        progress: Progress = None,
    ) -> dict:
        name = (name or "").strip()
        if not subscription_id:
            raise OperationError("Не выбрана подписка", code="validation")
        if not name or len(name) > 80:
            raise OperationError("Укажите имя подписки длиной до 80 символов", code="validation")
        try:
            limit = int(max_devices)
        except (TypeError, ValueError) as exc:
            raise OperationError("Лимит устройств должен быть целым числом", code="validation") from exc
        if not 0 <= limit <= 20:
            raise OperationError("Лимит устройств должен быть от 0 до 20", code="validation")
        form: dict[str, str] = {
            "operation": "update", "id": subscription_id, "name": name, "max_devices": str(limit),
            "failover_present": "1", "failover_enabled": "1" if failover_enabled else "0",
            "connections_present": "1",
        }
        for cid in self._validate_subscription_ids(connection_ids):
            form["connection_" + cid] = "1"
        return self._panel_write(
            server_id, "/subscription-action", form,
            action="подписка изменена", details=f"{name} · устройств: {limit}", progress=progress,
        )

    def subscription_action(
        self, server_id: str, subscription_id: str, operation: str, *,
        device_id: str = "", progress: Progress = None,
    ) -> dict:
        if operation not in ("toggle", "rotate", "delete", "revoke", "allow"):
            raise OperationError("Недопустимая операция подписки", code="validation")
        if operation in ("revoke", "allow") and not device_id:
            raise OperationError("Не выбрано устройство", code="validation")
        form = {"operation": operation, "id": subscription_id}
        if device_id:
            form["device_id"] = device_id
        labels = {
            "toggle": "доступ подписки переключён", "rotate": "ссылка подписки заменена",
            "delete": "подписка удалена", "revoke": "устройство отозвано", "allow": "устройство разрешено",
        }
        return self._panel_write(
            server_id, "/subscription-action", form,
            action=labels[operation], details=subscription_id, progress=progress,
        )

    # -- прямые пользователи ----------------------------------------------
    def create_direct_account(
        self, server_id: str, *, name: str, protocol: str, connection_id: str = "",
        devices: int = 1, traffic_limit_gb: float = 0.0, mtproto_port: int | None = None,
        progress: Progress = None,
    ) -> dict:
        name = (name or "").strip()
        protocol = (protocol or "").strip().lower()
        if not name or len(name) > 80:
            raise OperationError("Укажите имя пользователя длиной до 80 символов", code="validation")
        if protocol not in DIRECT_ACCOUNT_PROTOCOLS:
            raise OperationError("Неизвестный тип отдельного подключения", code="validation")
        try:
            device_count = int(devices)
        except (TypeError, ValueError) as exc:
            raise OperationError("Количество устройств должно быть числом", code="validation") from exc
        if not 1 <= device_count <= 20:
            raise OperationError("Количество устройств должно быть от 1 до 20", code="validation")
        try:
            limit = float(traffic_limit_gb)
        except (TypeError, ValueError) as exc:
            raise OperationError("Лимит трафика должен быть числом", code="validation") from exc
        if not 0 <= limit <= 100000:
            raise OperationError("Лимит трафика должен быть от 0 до 100000 ГБ", code="validation")
        if protocol in ("vless", "hysteria", "awg20", "awg31", "naive", "mieru") and not connection_id:
            raise OperationError("Выберите включённое подключение для этого протокола", code="validation")
        form: dict[str, str] = {
            "kind": protocol, "name": name, "direct_devices": str(device_count),
            "traffic_limit_gb": str(limit),
        }
        if connection_id:
            form["connection_id"] = connection_id
        if protocol == "mtproto" and mtproto_port is not None:
            try:
                port_value = int(mtproto_port)
            except (TypeError, ValueError) as exc:
                raise OperationError("Порт MTProto должен быть числом", code="validation") from exc
            if not 0 <= port_value <= 65535:
                raise OperationError("Порт MTProto должен быть в диапазоне 0–65535", code="validation")
            form["mtproto_port"] = str(port_value)
        return self._panel_write(
            server_id, "/create-account", form,
            action="пользователь создан", details=f"{name} · {protocol} · ключей: {device_count}", progress=progress,
        )

    def set_direct_account_enabled(self, server_id: str, user_id: str, enabled: bool, progress: Progress = None) -> dict:
        return self._panel_write(
            server_id, "/client-action",
            {"kind": "direct", "id": user_id, "operation": "state", "enabled": "1" if enabled else "0"},
            action="доступ пользователя изменён", details=user_id, progress=progress,
        )

    def rename_direct_account(self, server_id: str, user_id: str, name: str, progress: Progress = None) -> dict:
        name = (name or "").strip()
        if not name or len(name) > 80:
            raise OperationError("Укажите имя пользователя длиной до 80 символов", code="validation")
        return self._panel_write(
            server_id, "/client-action",
            {"kind": "direct", "id": user_id, "operation": "rename", "name": name},
            action="пользователь переименован", details=f"{name} · {user_id}", progress=progress,
        )

    def delete_direct_account(self, server_id: str, user_id: str, progress: Progress = None) -> dict:
        return self._panel_write(
            server_id, "/delete-user", {"id": user_id},
            action="пользователь удалён", details=user_id, progress=progress,
        )

    # -- ноды --------------------------------------------------------------
    def add_node(self, server_id: str, connection_token: str, progress: Progress = None) -> dict:
        connection_token = (connection_token or "").strip()
        if not connection_token:
            raise OperationError("Укажите Node API token другой панели", code="validation")
        return self._panel_write(
            server_id, "/node-action", {"operation": "add", "connection_token": connection_token},
            action="нода добавлена", details="нода WPP подключена по Node API token", progress=progress,
        )

    def delete_node(self, server_id: str, node_id: str, progress: Progress = None) -> dict:
        if not node_id:
            raise OperationError("Не выбрана нода", code="validation")
        return self._panel_write(
            server_id, "/node-action", {"operation": "delete", "id": node_id},
            action="нода удалена", details=node_id, progress=progress,
        )

    def set_node_location(self, server_id: str, country_code: str, country_name: str, name: str = "",
                          progress: Progress = None) -> dict:
        country_code = (country_code or "").strip().lower()
        if not re.fullmatch(r"[a-z]{2}", country_code):
            raise OperationError("Код страны должен состоять из двух латинских букв", code="validation")
        label = (country_name or "").strip()[:80]
        if not label:
            raise OperationError("Укажите название страны", code="validation")
        form = {"operation": "location", "country_code": country_code, "country_name": label,
                "name": (name or label)[:80]}
        return self._panel_write(
            server_id, "/node-action", form,
            action="страна ноды изменена", details=f"{country_code} · {label}", progress=progress,
        )

    # -- мост между панелями/нодами ---------------------------------------
    def save_cascade(self, server_id: str, *, connection_id: str, connection_name: str,
                     mode: str, node_ids: Iterable[str] = (), progress: Progress = None) -> dict:
        mode = (mode or "direct").strip().lower()
        if mode not in ("direct", "two", "three"):
            raise OperationError("Неизвестный режим моста", code="validation")
        ids: list[str] = []
        for raw in node_ids:
            value = str(raw or "").strip()
            if not value:
                continue
            if not re.fullmatch(r"[a-f0-9]{16}", value):
                raise OperationError("Некорректная нода для моста", code="validation")
            if value not in ids:
                ids.append(value)
        expected = {"direct": 0, "two": 1, "three": 2}[mode]
        if len(ids) != expected:
            raise OperationError("Выберите все ноды цепочки для выбранного режима моста", code="validation")
        if mode == "three" and len(set(ids)) != 2:
            raise OperationError("Каждая нода может участвовать в цепочке только один раз", code="validation")
        if not connection_id:
            raise OperationError("Не выбрано подключение для моста", code="validation")
        plan = json.dumps({"mode": mode, "nodes": ids}, ensure_ascii=False)
        form = {"operation": "save", "id": connection_id, "name": connection_name, "cascade": plan}
        return self._panel_write(
            server_id, "/cascade-action", form,
            action=("мост настроен" if mode != "direct" else "мост отключён"),
            details=f"{connection_name} · {mode}" + (f" · ноды: {', '.join(ids)}" if ids else ""),
            progress=progress,
        )

    # -- дополнительные функции панели -------------------------------------
    def _panel_rescan(self, server_id: str, progress: Progress = None) -> tuple[bool, str]:
        server = self.server(server_id)
        try:
            _emit(progress, "Обновление локальной карты сервера…")
            scan = self.scan_server(
                server_id,
                progress=(lambda stage, line: _emit(progress, line)) if progress else None,
            )
            self.apply_scan(server_id, scan, import_data=True)
            return True, ""
        except Exception as exc:  # noqa: BLE001
            error = redact(str(exc))[:300]
            self.log(
                "Не удалось обновить карту после операции панели", "warn", error,
                server=server, level="warn", silent=True,
            )
            return False, error

    def change_panel_password(self, server_id: str, new_password: str, progress: Progress = None) -> dict:
        password = str(new_password or "")
        if len(password) < 3 or len(password) > 256:
            raise OperationError("Пароль панели должен содержать от 3 до 256 символов", code="validation")
        result = self._panel_write(
            server_id, "/password", {"a": password},
            action="пароль панели изменён",
            details="Пароль администратора WPP обновлён, прежние сессии панели завершены",
            progress=progress,
        )
        # Храним новый пароль только в защищённом локальном хранилище.
        try:
            self.secrets.set("panel_password", server_id, password)
        except Exception:
            pass
        return result

    def attach_panel_domain(self, server_id: str, domain: str, progress: Progress = None) -> dict:
        server = self._require_mutable(server_id, "подключение домена панели")
        try:
            domain = validate_host(domain).lower().rstrip(".")
        except ValidationError as exc:
            raise OperationError("Укажите корректный домен панели", code="validation") from exc
        current = str(server.get("domain", "") or "").strip()
        if current:
            try:
                ipaddress.ip_address(current)
            except ValueError:
                raise OperationError(
                    "Панель уже работает на домене; WPP 3.0.3 не поддерживает его смену из этой формы. "
                    "Откройте веб-панель WPP.",
                    code="validation",
                )
        self._panel_remote(
            server_id,
            {"action": "post", "endpoint": "/domain-action", "form": {"domain": domain}},
            timeout=90,
        )
        _emit(progress, f"Домен {domain}: панель запустила подключение")
        deadline = time.monotonic() + 360
        job: dict = {}
        while time.monotonic() < deadline:
            try:
                response = self._panel_remote(server_id, {"action": "domain_status"}, timeout=60)
            except Exception as exc:  # noqa: BLE001
                raise OperationError(
                    "Не удалось получить состояние подключения домена: " + str(exc)[:250],
                    code="panel_failed",
                ) from exc
            job = response.get("job") if isinstance(response.get("job"), dict) else {}
            state = str(job.get("state", ""))
            message = str(job.get("message", "") or "")
            if message:
                _emit(progress, "Домен: " + message)
            if state == "done":
                break
            if state == "error":
                raise OperationError("Не удалось подключить домен: " + (message or "панель вернула ошибку"))
            if not state:
                raise OperationError(
                    "Панель не сообщила о запуске подключения домена. Проверьте веб-панель WPP.",
                    code="panel_failed",
                )
            time.sleep(2)
        else:
            raise OperationError(
                "Подключение домена всё ещё выполняется. Проверьте панель позже и пересканируйте сервер.",
                code="timeout",
            )
        resynced, refresh_error = self._panel_rescan(server_id, progress)
        self.log("Домен панели подключён", details=domain, server=server)
        self.emit("servers")
        return {"ok": True, "domain": domain, "job": job, "resynced": resynced, "refresh_error": refresh_error}

    def download_panel_backup(self, server_id: str, destination: str | Path, progress: Progress = None) -> dict:
        server = self._require_panel_readable(server_id)
        _emit(progress, "Панель WPP формирует резервную копию…")
        result = self._panel_remote(server_id, {"action": "download_backup"}, progress=progress, timeout=300)
        try:
            content = base64.b64decode(result.get("content_b64", "") or "")
        except Exception as exc:  # noqa: BLE001
            raise OperationError("Панель вернула повреждённый архив", code="panel_failed") from exc
        if len(content) < 4 or content[:2] != b"PK":
            raise OperationError("Панель вернула не ZIP-архив WPP", code="panel_failed")
        target = Path(destination).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        self.log(
            "Резервная копия WPP скачана", details=target.name, server=server,
        )
        return {"ok": True, "path": str(target), "size": len(content), "filename": result.get("filename", target.name)}

    def _require_panel_readable(self, server_id: str) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("linked"):
            raise OperationError("Сервер отвязан локально", code="unlinked")
        if not server.get("wpp_installed"):
            raise OperationError("На сервере не установлена панель WPP", code="not_installed")
        return server

    def restore_panel_backup(self, server_id: str, source: str | Path, progress: Progress = None) -> dict:
        server = self._require_mutable(server_id, "восстановление резервной копии WPP")
        source_path = Path(source).expanduser()
        try:
            raw = source_path.read_bytes()
        except OSError as exc:
            raise OperationError("Не удалось прочитать файл резервной копии: " + str(exc), code="validation") from exc
        if not raw or len(raw) > 16 * 1024 * 1024:
            raise OperationError("Архив пуст или превышает лимит WPP 16 МБ", code="validation")
        if raw[:2] != b"PK":
            raise OperationError("Выбранный файл не похож на ZIP-архив WPP", code="validation")
        _emit(progress, f"Отправка архива {source_path.name} в панель WPP…")
        result = self._panel_remote(
            server_id,
            {"action": "restore_backup", "content_b64": base64.b64encode(raw).decode("ascii")},
            progress=progress, timeout=600,
        )
        data = result.get("data") if isinstance(result.get("data"), dict) else {}
        resynced, refresh_error = self._panel_rescan(server_id, progress)
        self.log(
            "Резервная копия WPP восстановлена",
            details=f"{source_path.name} · файлов: {data.get('files', data.get('count', '—'))}",
            server=server,
        )
        self.emit("servers")
        return {"ok": True, "files": data.get("files", data.get("count")),
                "resynced": resynced, "refresh_error": refresh_error}

    def save_openflux(self, server_id: str, *, url: str, ios_compatible: bool = False,
                      progress: Progress = None) -> dict:
        return self._panel_write(
            server_id, "/openflux",
            {"operation": "save", "url": (url or "").strip(), "ios_compatible": "1" if ios_compatible else "0"},
            action="настройки OpenFlux сохранены", details="Документ и совместимость обновлены",
            progress=progress,
        )

    def openflux_action(self, server_id: str, operation: str, *, progress: Progress = None) -> dict:
        if operation not in ("enable", "disable", "rotate"):
            raise OperationError("Недопустимая операция OpenFlux", code="validation")
        labels = {"enable": "OpenFlux включён", "disable": "OpenFlux выключен", "rotate": "ключ OpenFlux перевыпущен"}
        return self._panel_write(
            server_id, "/openflux", {"operation": operation},
            action=labels[operation], details="Основной профиль OpenFlux", progress=progress,
        )

    def save_openflux_profile(self, server_id: str, *, profile_id: str = "", name: str, url: str,
                              platform: str = "android", transport: str = "yandex",
                              max_server_token: str = "", max_client_token: str = "",
                              max_uid: str = "", progress: Progress = None) -> dict:
        name = (name or "").strip()
        if not name:
            raise OperationError("Укажите имя профиля OpenFlux", code="validation")
        if platform not in ("android", "ios"):
            raise OperationError("Платформа OpenFlux должна быть android или ios", code="validation")
        if transport not in ("yandex", "mailru", "telemost", "oneme"):
            raise OperationError("Неизвестный транспорт OpenFlux", code="validation")
        form = {
            "operation": "update" if profile_id else "create", "name": name,
            "url": (url or "").strip(), "platform": platform, "transport": transport,
        }
        if profile_id:
            form["id"] = profile_id
        for key, value in (("max_server_token", max_server_token), ("max_client_token", max_client_token),
                           ("max_uid", max_uid)):
            if str(value or "").strip():
                form[key] = str(value).strip()
        return self._panel_write(
            server_id, "/openflux-profile", form,
            action=("профиль OpenFlux создан" if not profile_id else "профиль OpenFlux изменён"),
            details=name, progress=progress,
        )

    def openflux_profile_action(self, server_id: str, profile_id: str, operation: str,
                                progress: Progress = None) -> dict:
        if not profile_id:
            raise OperationError("Не выбран профиль OpenFlux", code="validation")
        if operation not in ("enable", "disable", "rotate", "delete"):
            raise OperationError("Недопустимая операция профиля OpenFlux", code="validation")
        labels = {
            "enable": "профиль OpenFlux включён", "disable": "профиль OpenFlux выключен",
            "rotate": "ключ профиля OpenFlux перевыпущен", "delete": "профиль OpenFlux удалён",
        }
        return self._panel_write(
            server_id, "/openflux-profile", {"operation": operation, "id": profile_id},
            action=labels[operation], details=profile_id, progress=progress,
        )

    def run_cdn_doctor(self, server_id: str, user_id: str, *, repair: bool = False,
                       progress: Progress = None) -> dict:
        if not user_id:
            raise OperationError("Не выбран CDN-пользователь", code="validation")
        endpoint = "/cdn-doctor-repair" if repair else "/cdn-doctor-run"
        return self._panel_write(
            server_id, endpoint, {"id": user_id},
            action=("CDN восстановление выполнено" if repair else "CDN диагностика выполнена"),
            details=user_id, progress=progress,
        )

    def save_routing(self, server_id: str, connection_id: str, operation: str, *,
                     protocol: str = "vless", flags: Iterable[str] = (),
                     direct_domains: str = "", proxy_domains: str = "", allowed_ips: str = "",
                     progress: Progress = None) -> dict:
        if operation not in ("add-selected", "remove-selected"):
            raise OperationError("Недопустимая операция маршрутизации", code="validation")
        if not connection_id:
            raise OperationError("Не выбрано подключение для маршрутизации", code="validation")
        form = {"connection_id": connection_id, "operation": operation}
        if protocol in ("awg20", "awg31"):
            delta = (allowed_ips or "").strip()
            if not delta:
                raise OperationError("Укажите IP-адреса или CIDR для маршрутизации AWG", code="validation")
            form["allowed_ips_delta"] = delta
        else:
            known = {"ru_direct", "private_direct", "captive_direct", "push_proxy",
                     "youtube_proxy", "block_bittorrent", "split_dns"}
            chosen = [flag for flag in flags if flag in known]
            direct = (direct_domains or "").strip()
            proxy = (proxy_domains or "").strip()
            if not chosen and not direct and not proxy:
                raise OperationError("Выберите правило или укажите домены", code="validation")
            for flag in chosen:
                form["select_" + flag] = "1"
            if direct:
                form["direct_domains_delta"] = direct
            if proxy:
                form["proxy_domains_delta"] = proxy
        return self._panel_write(
            server_id, "/routing-action", form,
            action=("маршрутизация добавлена" if operation == "add-selected" else "маршрутизация убрана"),
            details=connection_id, progress=progress,
        )

    def restore_node_token(self, server_id: str, node_id: str, connection_token: str,
                           progress: Progress = None) -> dict:
        token = (connection_token or "").strip()
        if not node_id:
            raise OperationError("Не выбрана нода", code="validation")
        if not token:
            raise OperationError("Укажите новый Node API token", code="validation")
        return self._panel_write(
            server_id, "/node-action",
            {"operation": "replace-token", "id": node_id, "connection_token": token},
            action="токен ноды восстановлен", details=node_id, progress=progress,
        )

    # ------------------------------------------------------------------
    # Администрирование VPS по SSH
    # ------------------------------------------------------------------
    def _require_server_admin(self, server_id: str, action: str, *, mutate: bool) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("linked"):
            raise OperationError("Сервер отвязан локально", code="unlinked")
        if mutate and server.get("management_mode") == "readonly":
            raise SafeGuardError(
                f"Сервер в режиме «Только мониторинг»: {action} запрещены. "
                "Переключите режим на «Управлять как есть»."
            )
        if server.get("auth_type") == "password" and not self.secrets.get("ssh_password", server_id):
            raise OperationError(
                "Для этого сервера не сохранён SSH-пароль. Укажите доступы заново.",
                code="credentials_required",
            )
        return server

    def _admin_client(self, server_id: str, *, mutate: bool, action: str) -> tuple[dict, Any]:
        server = self._require_server_admin(server_id, action, mutate=mutate)
        try:
            client = self._server_command_client(server)
        except SSHError as exc:
            raise OperationError("Не удалось подготовить SSH-подключение: " + str(exc)[:240], code="ssh") from exc
        return server, client

    @staticmethod
    def _admin_path(path: str) -> str:
        try:
            return normalize_server_path(path)
        except AdminArgumentError as exc:
            raise OperationError(str(exc), code="validation") from exc

    def server_services(self, server_id: str) -> list[dict]:
        _, client = self._admin_client(server_id, mutate=False, action="просмотр служб VPS")
        try:
            output = client.run(SERVICE_LIST_COMMAND, timeout=30, retries=1)
        except SSHError as exc:
            raise OperationError("Не удалось получить список служб: " + str(exc)[:240], code="ssh") from exc
        return parse_services(output)

    def server_service_action(self, server_id: str, unit: str, action: str) -> dict:
        server, client = self._admin_client(
            server_id, mutate=True, action="управление службами VPS",
        )
        try:
            command = build_service_action_command(unit, action)
            status_command = build_service_status_command(unit)
        except AdminArgumentError as exc:
            raise OperationError(str(exc), code="validation") from exc
        try:
            client.run(command, timeout=90, retries=1)
        except SSHError as exc:
            raise OperationError(
                f"Не удалось выполнить «{action}» для службы {unit}: " + str(exc)[:240],
                code="ssh",
            ) from exc
        state = ""
        try:
            state = client.run(status_command, timeout=15, retries=1).strip()
        except SSHError:
            pass
        self.log(
            "Служба VPS: " + action, details=f"{unit} · состояние: {state or '—'}", server=server,
        )
        return {"ok": True, "unit": unit, "action": action, "state": state}

    def server_service_logs(self, server_id: str, unit: str = "", lines: int = 200) -> str:
        _, client = self._admin_client(server_id, mutate=False, action="просмотр журнала VPS")
        try:
            command = build_logs_command(unit, lines)
        except AdminArgumentError as exc:
            raise OperationError(str(exc), code="validation") from exc
        try:
            return client.run(command, timeout=40, retries=1)
        except SSHError as exc:
            raise OperationError("Не удалось прочитать журнал: " + str(exc)[:240], code="ssh") from exc

    def server_list_directory(self, server_id: str, path: str) -> dict:
        server, client = self._admin_client(server_id, mutate=False, action="просмотр файлов VPS")
        normalized = self._admin_path(path)
        try:
            script = build_list_dir_script(normalized)
            output = client.run("python3 -", timeout=30, retries=1, stdin_data=script)
            entries = parse_list_dir_output(output)
        except AdminArgumentError as exc:
            raise OperationError(str(exc), code="validation") from exc
        except SSHError as exc:
            raise OperationError("Не удалось прочитать каталог: " + str(exc)[:240], code="ssh") from exc
        except ValueError as exc:
            raise OperationError(str(exc), code="ssh") from exc
        return {"path": normalized, "entries": entries, "roots": list(SERVER_FILE_ROOTS)}

    def server_read_file(self, server_id: str, path: str) -> bytes:
        _, client = self._admin_client(server_id, mutate=False, action="просмотр файлов VPS")
        normalized = self._admin_path(path)
        try:
            script = build_read_file_script(normalized)
            output = client.run(
                "python3 -", timeout=40, retries=1, stdin_data=script, redact_output=False,
            )
            return parse_read_file_output(output)
        except AdminArgumentError as exc:
            raise OperationError(str(exc), code="validation") from exc
        except SSHError as exc:
            raise OperationError("Не удалось прочитать файл: " + str(exc)[:240], code="ssh") from exc
        except ValueError as exc:
            raise OperationError(str(exc), code="ssh") from exc

    def server_write_file(self, server_id: str, path: str, content: bytes | bytearray) -> dict:
        server, client = self._admin_client(
            server_id, mutate=True, action="изменение файлов VPS",
        )
        normalized = self._admin_path(path)
        data = bytes(content)
        if len(data) > FILE_WRITE_LIMIT:
            raise OperationError("Файл больше 5 МБ нельзя записать через встроенный редактор", code="validation")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
        backup = normalized + ".bak-" + stamp
        backup_created = False
        try:
            output = client.run(build_backup_file_command(normalized, backup), timeout=20, retries=1)
            backup_created = "WPP_BACKUP_OK" in output
            client.run(
                build_write_file_command(normalized), timeout=60, retries=1,
                stdin_data=base64.b64encode(data).decode("ascii"),
            )
        except AdminArgumentError as exc:
            raise OperationError(str(exc), code="validation") from exc
        except SSHError as exc:
            raise OperationError("Не удалось записать файл: " + str(exc)[:240], code="ssh") from exc
        self.log(
            "Файл на сервере изменён",
            details=normalized + (f" · резервная копия: {Path(backup).name}" if backup_created else ""),
            server=server,
        )
        return {"ok": True, "path": normalized, "size": len(data), "backup": backup if backup_created else ""}

    def server_firewall_status(self, server_id: str) -> str:
        _, client = self._admin_client(server_id, mutate=False, action="просмотр файрвола VPS")
        try:
            return client.run(firewall_status_command(), timeout=30, retries=1)
        except SSHError as exc:
            raise OperationError("Не удалось прочитать состояние файрвола: " + str(exc)[:240], code="ssh") from exc

    def server_firewall_action(self, server_id: str, action: str, port: int, protocol: str = "tcp") -> dict:
        server, client = self._admin_client(
            server_id, mutate=True, action="изменение файрвола VPS",
        )
        try:
            port_value = int(port)
            command = build_firewall_action_command(action, port_value, protocol)
        except (TypeError, ValueError) as exc:
            raise OperationError(str(exc), code="validation") from exc
        except AdminArgumentError as exc:
            raise OperationError(str(exc), code="validation") from exc
        if action == "delete" and protocol == "tcp" and port_value == int(server.get("ssh_port", 22)):
            raise OperationError("Нельзя закрыть TCP-порт, через который приложение подключается по SSH", code="validation")
        try:
            output = client.run(command, timeout=45, retries=1)
        except SSHError as exc:
            raise OperationError("Не удалось изменить файрвол: " + str(exc)[:240], code="ssh") from exc
        self.log(
            "Файрвол VPS: правило " + ("открыто" if action == "allow" else "удалено"),
            details=f"{port_value}/{protocol}", server=server,
        )
        return {"ok": True, "action": action, "port": port_value, "protocol": protocol, "output": output.strip()}

    def ssh_console(self, server_id: str, command: str, *, progress: Progress = None,
                    timeout: int = 120) -> dict:
        server = self._require_server_admin(server_id, "команды в SSH-консоли", mutate=True)
        command = str(command or "").strip()
        if not command:
            raise OperationError("Введите команду для SSH-консоли", code="validation")
        if len(command) > 16000:
            raise OperationError("Слишком длинная команда для SSH-консоли", code="validation")
        try:
            client = self._server_command_client(server)
        except SSHError as exc:
            raise OperationError("Не удалось подготовить SSH-подключение: " + str(exc)[:240], code="ssh") from exc
        try:
            output = client.run(
                command, timeout=max(5, int(timeout)), retries=1,
                on_line=(lambda line: progress(line)) if progress else None,
            )
            ok, code, error = True, 0, ""
        except SSHError as exc:
            output = str(getattr(exc, "output", "") or "")
            ok, code, error = False, int(exc.code or 1), str(exc)
        self.log(
            "SSH-консоль: команда выполнена" + ("" if ok else " с ошибкой"),
            "ok" if ok else "warn", "", server=server, level="info" if ok else "warn",
        )
        return {"ok": ok, "code": code, "output": output, "error": error}

    # ------------------------------------------------------------------
    # Резервные копии
    # ------------------------------------------------------------------
    def _backup_dir(self, server_id: str) -> Path:
        path = self.data_dir / "backups" / server_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def create_backup(self, server_id: str, progress: Progress = None, *, kind: str = "manual", note: str = "") -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("linked"):
            raise OperationError("Сервер отвязан локально", code="unlinked")
        if not server.get("wpp_installed"):
            raise OperationError("На сервере нет установленной WPP — резервная копия недоступна.", code="not_installed")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        dest_dir = self._backup_dir(server_id)
        path = dest_dir / f"wpp-backup-{stamp}-{kind}.tar.gz"
        _emit(progress, f"[{stamp}] Резервная копия: {kind}")
        _emit(progress, "Сбор конфигурации WPP: пользователи, подключения, подписки, сайт…")
        try:
            client = self._client_for_payload(self.credentials_payload(server_id))
            output = client.run(remote_tar_backup_script(), timeout=300, retries=1)
            chunks = [line.strip() for line in output.splitlines() if re.fullmatch(r"[A-Za-z0-9+/=]+", line.strip())]
            if "NO_WPP_DATA" in output or not chunks:
                raise OperationError("На сервере не найдены каталоги настроек WPP", code="backup_failed")
            raw = base64.b64decode("".join(chunks), validate=True)
            if raw[:2] != b"\x1f\x8b":
                raise OperationError("Сервер вернул повреждённый архив резервной копии", code="backup_failed")
            path.write_bytes(raw)
            _emit(progress, f"Получено {len(raw)} байт; архив настроек сохранён локально (содержит секреты).")
        except OperationError as exc:
            self.log("Резервная копия", "error", str(exc), server=server, level="error")
            raise
        except (SSHError, binascii.Error, ValueError) as exc:
            message = f"Не удалось создать резервную копию: {exc}"
            self.log("Резервная копия", "error", message, server=server, level="error")
            raise OperationError(message, code="backup_failed") from exc
        size = path.stat().st_size
        backup_id = _new_id("bkp-")
        row = {
            "id": backup_id, "server_id": server_id, "server_name": server["name"], "path": str(path),
            "size": size, "kind": kind, "note": note, "created_at": utc_now(),
        }
        self.db.add_backup(row)
        self.log("Создана резервная копия", details=f"{path.name} · {size} байт · тип: {kind}", server=server)
        self.emit("backups")
        return row

    def export_backup(self, backup_id: str, destination: str | Path) -> str:
        row = self.db.backup(backup_id)
        if not row:
            raise OperationError("Резервная копия не найдена", code="not_found")
        source = Path(row["path"])
        if not source.is_file():
            raise OperationError("Файл резервной копии отсутствует на диске", code="missing_file")
        dest = Path(destination)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, dest)
        server = self.server(row["server_id"])
        self.log("Резервная копия экспортирована", details=f"{dest.name} ({dest.parent})", server=server)
        return str(dest)

    # ------------------------------------------------------------------
    # Полная переносимая резервная копия профиля
    # ------------------------------------------------------------------
    def create_full_backup(
        self, destination: str | Path, password: str, progress: Progress = None
    ) -> dict:
        """Создаёт один защищённый паролем файл со всем профилем приложения."""
        try:
            return create_profile_backup(self, destination, password, progress=progress)
        except ProfileBackupError as exc:
            raise OperationError(exc.message, code=exc.code) from exc
        except OSError as exc:
            raise OperationError(
                "Не удалось сохранить полную резервную копию: недостаточно прав или места на диске.",
                code="backup_failed",
            ) from exc
        except Exception as exc:  # noqa: BLE001 - граница пользовательской операции
            raise OperationError(
                "Не удалось создать полную резервную копию: "
                + (redact(str(exc)) or exc.__class__.__name__),
                code="backup_failed",
            ) from exc

    def restore_full_backup(
        self, source: str | Path, password: str, progress: Progress = None
    ) -> dict:
        """Восстанавливает полный профиль в профиль без серверов."""
        try:
            return restore_profile_backup(self, source, password, progress=progress)
        except ProfileBackupError as exc:
            raise OperationError(exc.message, code=exc.code) from exc
        except OSError as exc:
            raise OperationError(
                "Не удалось восстановить профиль: недостаточно прав или места на диске.",
                code="restore_failed",
            ) from exc
        except Exception as exc:  # noqa: BLE001 - граница пользовательской операции
            raise OperationError(
                "Не удалось восстановить профиль: "
                + (redact(str(exc)) or exc.__class__.__name__),
                code="restore_failed",
            ) from exc

    # ------------------------------------------------------------------
    # Установка / обновление / откат / удаление
    # ------------------------------------------------------------------
    def _server_command_client(self, server: dict):
        return self._client_for_payload(self.credentials_payload(server["id"]))

    @staticmethod
    def _answers_install(admin_user: str, admin_password: str) -> str:
        # Домен/IP и email передаются через WEB_PANEL_PROXY_DOMAIN и
        # WEB_PANEL_PROXY_ACME_EMAIL (подтверждение IP при этом не спрашивается).
        # По stdin установщик читает только логин и пароль администратора;
        # пароль не попадает ни в argv удалённой команды, ни в журнал.
        return f"{admin_user}\n{admin_password}\n"

    @staticmethod
    def _remote_install_command(tag: str, target: str, email: str, extra_env: str = "") -> str:
        import shlex
        return (
            "wpp=$(curl -fsSL https://raw.githubusercontent.com/POLESNIESOVETI12/web-panel-proxy/main/install.sh) && "
            f"env {extra_env + ' ' if extra_env else ''}WEB_PANEL_PROXY_DOMAIN={shlex.quote(target)} "
            f"WEB_PANEL_PROXY_ACME_EMAIL={shlex.quote(email)} "
            f'bash -c "$wpp" -- {tag}'
        )

    def install_panel(
        self,
        server_id: str,
        *,
        tag: str | None = None,
        target: str,
        target_mode: str = "domain",
        email: str = "",
        admin_user: str = "",
        admin_password: str = "",
        allow_reinstall: bool = False,
        progress: Progress = None,
        tmp_workaround: bool = False,
    ) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("linked"):
            raise OperationError("Сервер отвязан локально", code="unlinked")
        if server.get("management_mode") == "readonly":
            raise SafeGuardError("Сервер в режиме «Только мониторинг»: установка запрещена")
        if server.get("wpp_installed") and not allow_reinstall:
            raise SafeGuardError(
                "На VPS уже установлена WPP. Программа не переустанавливает её автоматически. "
                "Для переустановки требуется отдельное подтверждение и предварительный бэкап."
            )
        try:
            tag = validate_tag(tag) if tag else self.latest_stable()
            if target_mode == "domain":
                target = validate_domain(target)
            elif target_mode == "ip":
                target = validate_host(target)
                import ipaddress
                try:
                    ipaddress.ip_address(target)
                except ValueError as exc:
                    raise ValidationError("В режиме IPv4 укажите корректный IP-адрес") from exc
            else:
                raise ValidationError("Неизвестный режим адреса панели")
            email = validate_email(email)
            admin_user = validate_panel_login(admin_user)
            admin_password = validate_panel_password(admin_password)
            if target_mode == "ip" and version_key(tag) < (3, 0, 0):
                raise ValidationError("Установка по публичному IPv4 поддерживается в WPP v3.0.0 и новее. Выберите тег v3.0.0+ или укажите домен.")
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        from_version = server.get("wpp_version") or ""
        backup_id = ""
        if server.get("wpp_installed"):
            backup = self.create_backup(server_id, progress, kind="pre_reinstall", note="Автоматически перед переустановкой")
            backup_id = backup["id"]
        _emit(progress, f"Версия WPP: {tag}; адрес панели: {target} ({'домен' if target_mode == 'domain' else 'IPv4'})")
        _emit(progress, "Проверка предусловий: root, x86_64, Ubuntu 22.04+/Debian 12+, свободный 443/tcp…")
        history_id = _new_id("upd-")
        client = self._server_command_client(server)
        command = self._remote_install_command(tag, target, email, extra_env="TMPDIR=/var/tmp" if tmp_workaround else "")
        _emit(progress, "Команда установки (без пароля; он передаётся через stdin): " + command)
        try:
            client.run(
                command, timeout=1500, retries=1, on_line=progress,
                stdin_data=self._answers_install(admin_user, admin_password), pty=False,
            )
        except SSHError as exc:
            text = (str(exc) + " " + (exc.output or "")).lower()
            is_tmp = any(x in text for x in ("no space left", "disk quota", "not enough space", "/tmp"))
            msg = f"Установка прервана: {str(exc).splitlines()[0][:240]}"
            self.db.add_update_history({
                "id": history_id, "server_id": server_id, "server_name": server["name"],
                "from_version": from_version, "to_version": tag, "kind": "install", "status": "failed",
                "backup_id": backup_id, "details": msg,
            })
            self.log("Установка WPP", "error", msg, server=server, level="error")
            self.emit("updates")
            if is_tmp:
                retry = self._remote_install_command(tag, target, email, extra_env="TMPDIR=/var/tmp")
                raise TmpSpaceError(msg, retry_command=retry) from exc
            raise OperationError(msg, code="install_failed") from exc
        _emit(progress, "Установка завершена удалённой командой.")
        # После чистой установки/переустановки старая инвентаризация недействительна.
        # Пользователи, протоколы и порты появятся после пересканирования.
        with self.db.transaction():
            for table in ("protocols", "users", "subscriptions", "nodes", "cascades"):
                self.db.execute(f"DELETE FROM {table} WHERE server_id=?", (server_id,))
            self.db.update_server(
                server_id, wpp_installed=1, wpp_version=tag, panel_url=f"https://{target}",
                domain=target if target_mode == "domain" else "", panel_login=admin_user,
                status="online", last_seen=utc_now(), drift_json="[]", snapshot_json="{}",
                ports_json="[]", firewall_json="{}", cert_json="{}", users_count=0, traffic_today=0.0,
            )
            self.secrets.set("panel_password", server_id, admin_password)
            self.db.add_update_history({
                "id": history_id, "server_id": server_id, "server_name": server["name"],
                "from_version": from_version, "to_version": tag,
                "kind": "reinstall" if from_version else "install", "status": "done",
                "backup_id": backup_id, "details": f"Панель: https://{target}; режим адреса: {target_mode}. Требуется пересканирование.",
            })
        server = self.server(server_id)
        self.log(
            "Установка WPP завершена",
            details=f"WPP {tag}; панель https://{target}; данные входа сохранены защищённо. Пересканируйте сервер для импорта протоколов и пользователей.",
            server=server,
        )
        self.emit("servers")
        self.emit("updates")
        return {"server_id": server_id, "version": tag, "panel_url": f"https://{target}", "login": admin_user, "backup_id": backup_id}

    def update_panel(
        self,
        server_id: str,
        tag: str,
        *,
        kind: str = "update",
        progress: Progress = None,
        via_workaround: bool = False,
        backup_first: bool = True,
    ) -> dict:
        try:
            tag = validate_tag(tag)
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        server = self._require_mutable(server_id, "обновление")
        current = server.get("wpp_version") or ""
        if tag == current:
            raise OperationError(f"Версия {tag} уже установлена", code="same_version")
        if kind == "update" and current and version_key(tag) < version_key(current):
            raise OperationError("Для перехода на более старую версию используйте откат.", code="use_rollback")
        if kind == "rollback" and current and version_key(tag) >= version_key(current):
            raise OperationError("Откат возможен только на версию ниже текущей.", code="invalid_rollback")
        backup_id = ""
        if backup_first:
            backup = self.create_backup(server_id, progress, kind="pre_update", note=f"Автоматически перед {kind} {tag}")
            backup_id = backup["id"]
        else:
            latest_backup = self.db.one(
                "SELECT id FROM backups WHERE server_id=? AND kind='pre_update' ORDER BY created_at DESC LIMIT 1",
                (server_id,),
            )
            backup_id = latest_backup["id"] if latest_backup else ""
            if not backup_id:
                raise SafeGuardError("Перед изменением существующего VPS нужна резервная копия")
        _emit(progress, f"Текущая версия: {current}; целевая: {tag}")
        history_id = _new_id("upd-")
        command = update_workaround_command(tag) if via_workaround else update_command(tag)
        _emit(progress, f"Команда: {command}")
        client = self._server_command_client(server)
        try:
            client.run(command, timeout=1800, retries=1, on_line=progress)
        except SSHError as exc:
            text = (str(exc) + " " + (exc.output or "")).lower()
            is_tmp = any(x in text for x in ("no space left", "disk quota", "/tmp", "no space"))
            msg = f"Операция {kind} прервана: {str(exc).splitlines()[0][:240]}"
            self._record_update(history_id, server, current, tag, kind, "failed", backup_id, msg)
            if is_tmp:
                raise TmpSpaceError(msg, retry_command=update_workaround_command(tag), extra={"server_id": server_id, "tag": tag, "backup_id": backup_id}) from exc
            raise OperationError(msg, code="update_failed") from exc
        _emit(progress, "Удалённая команда завершилась успешно.")
        new_snapshot = server.get("snapshot") or {}
        if new_snapshot:
            new_snapshot["wpp_version"] = tag
            new_snapshot["update_available"] = bool(is_newer(self.latest_stable(), tag))
            new_snapshot["collected_at"] = utc_now()
        with self.db.transaction():
            self.db.update_server(
                server_id, wpp_version=tag, latest_version=self.latest_stable(),
                snapshot_json=json.dumps(new_snapshot, ensure_ascii=False), status="online", last_seen=utc_now(),
            )
            self._record_update(history_id, server, current, tag, kind, "done", backup_id, f"Бэкап: {backup_id or '—'}. Предыдущая версия: {current or '—'}.")
        self.log("Откат WPP выполнен" if kind == "rollback" else "Обновление WPP выполнено", details=f"{current or '—'} → {tag}; бэкап {backup_id or '—'}", server=server)
        self.emit("servers")
        self.emit("updates")
        return {"status": "done", "from_version": current, "to_version": tag, "backup_id": backup_id, "history_id": history_id}

    def _record_update(self, history_id: str, server: dict, old: str, new: str, kind: str, status: str, backup_id: str, details: str) -> None:
        self.db.add_update_history({
            "id": history_id, "server_id": server["id"], "server_name": server["name"],
            "from_version": old, "to_version": new, "kind": kind, "status": status,
            "backup_id": backup_id, "details": redact(details),
        })
        self.log("Откат WPP" if kind == "rollback" else "Обновление WPP", "ok" if status == "done" else "error", details, server=server, level="info" if status == "done" else "error")
        self.emit("updates")

    def retry_update_workaround(self, server_id: str, tag: str, progress: Progress = None) -> dict:
        # Бэкап уже сделан перед первой попыткой; повторно его не создаём.
        return self.update_panel(server_id, tag, kind="update", progress=progress, via_workaround=True, backup_first=False)

    def rollback_panel(self, server_id: str, target_version: str, progress: Progress = None) -> dict:
        server = self._require_mutable(server_id, "откат")
        target = validate_tag(target_version)
        rows = self.db.update_history(server_id)
        known = {r["from_version"] for r in rows} | {r["to_version"] for r in rows}
        if target not in known:
            raise OperationError(f"Версия {target} не найдена в истории обновлений этого сервера", code="unknown_rollback")
        if not server.get("wpp_version") or version_key(target) >= version_key(server["wpp_version"]):
            raise OperationError("Откат возможен только на версию ниже текущей", code="invalid_rollback")
        return self.update_panel(server_id, target, kind="rollback", progress=progress)

    def remove_panel(self, server_id: str, progress: Progress = None) -> dict:
        server = self._require_mutable(server_id, "удаление панели")
        backup = self.create_backup(server_id, progress, kind="pre_uninstall", note="Автоматически перед удалением панели")
        _emit(progress, "Удаление WPP: службы, пользователи, подписки, ключи, настройки и файлы сайта…")
        old_version = server.get("wpp_version") or ""
        client = self._server_command_client(server)
        try:
            client.run("DEBIAN_FRONTEND=noninteractive " + UNINSTALL_BIN, timeout=900, retries=1, on_line=progress)
        except SSHError as exc:
            msg = f"Удаление панели прервано: {str(exc).splitlines()[0][:240]}"
            self.log("Удаление WPP", "error", msg, server=server, level="error")
            raise OperationError(msg, code="uninstall_failed") from exc
        with self.db.transaction():
            for table in ("protocols", "users", "subscriptions", "nodes", "cascades"):
                self.db.execute(f"DELETE FROM {table} WHERE server_id=?", (server_id,))
            self.db.update_server(
                server_id, wpp_installed=0, wpp_version="", panel_url="", domain="", panel_login="",
                snapshot_json="{}", drift_json="[]", ports_json="[]", firewall_json="{}", cert_json="{}",
                users_count=0, traffic_today=0.0, last_seen=utc_now(),
            )
            self.secrets.delete("panel_password", server_id)
            self.db.add_update_history({
                "id": _new_id("upd-"), "server_id": server_id, "server_name": server["name"],
                "from_version": old_version, "to_version": "", "kind": "uninstall", "status": "done",
                "backup_id": backup["id"], "details": "Панель WPP удалена. Перед удалением создана резервная копия.",
            })
        server = self.server(server_id)
        self.log("Панель WPP удалена", "warn", f"Удалена версия {old_version}. Бэкап: {backup['id']}", server=server, level="warn")
        self.emit("servers")
        self.emit("updates")
        return {"backup_id": backup["id"], "old_version": old_version}

    # ------------------------------------------------------------------
    # Релизы и настройки ИИ
    # ------------------------------------------------------------------
    def _release_cache(self) -> dict:
        cache = self.db.setting("release_cache", {}) or {}
        if not cache.get("releases"):
            cache = {"releases": BUILTIN_RELEASES, "latest": FALLBACK_LATEST, "fetched_at": "", "builtin": True}
        return cache

    def cached_releases(self) -> dict:
        return self._release_cache()

    def fetch_releases(self) -> dict:
        """Загружает стабильные релизы WPP с GitHub Releases; при сбое — кэш."""
        cache = self._release_cache()
        request = urllib.request.Request(
            RELEASES_API, headers={"User-Agent": f"WPP-Desktop-Manager/{APP_VERSION}", "Accept": "application/vnd.github+json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=9) as response:
                data = json.loads(response.read().decode("utf-8"))
            releases = []
            for raw in data if isinstance(data, list) else []:
                tag = normalize_tag(str(raw.get("tag_name", "")))
                if not is_stable_tag(tag) or raw.get("draft"):
                    continue
                releases.append({
                    "tag": tag, "name": str(raw.get("name") or tag),
                    "published_at": raw.get("published_at") or raw.get("created_at") or "",
                    "prerelease": bool(raw.get("prerelease")), "builtin": False,
                    "notes": str(raw.get("body") or "")[:4000],
                })
            if not releases:
                raise ValueError("В ответе GitHub нет стабильных релизов")
            releases.sort(key=lambda r: version_key(r["tag"]), reverse=True)
            cache = {"releases": releases, "latest": releases[0]["tag"], "fetched_at": utc_now(), "builtin": False}
            self.db.set_setting("release_cache", cache)
            self.log("Список релизов обновлён", details=f"GitHub Releases: {len(releases)} стабильных версий; последняя {cache['latest']}")
            self.emit("settings")
            return {**cache, "error": ""}
        except Exception as exc:
            reason = redact(str(exc))[:180]
            self.log("Не удалось загрузить релизы GitHub", "warn", f"Используется кэш: {reason}", level="warn", silent=True)
            return {**cache, "error": reason}

    def save_ai_settings(self, provider: str, base_url: str, model: str, api_key: str | None = None) -> None:
        if provider not in ("off", "openai", "ollama"):
            raise OperationError("Недопустимый AI-провайдер", code="validation")
        self.db.set_setting("ai_provider", provider)
        self.db.set_setting("ai_base_url", (base_url or "").strip().rstrip("/"))
        self.db.set_setting("ai_model", (model or "").strip())
        if api_key is not None:
            self.secrets.set("ai_api_key", "app", api_key)
        self.log("Настройки AI сохранены", details=f"Провайдер: {provider}; модель: {model or '—'}. Ключ хранится в защищённом хранилище.")
        self.emit("settings")

    def ai_plan_local(self, text: str) -> dict:
        from .ai import build_plan
        return build_plan(text, self)

    def ai_plan(self, text: str) -> dict:
        provider = self.db.setting("ai_provider", "off")
        if provider == "off":
            return self.ai_plan_local(text)
        from .ai import request_llm_plan, sanitize_llm_plan
        try:
            plan = sanitize_llm_plan(request_llm_plan(text, self), self)
            if plan:
                return plan
        except Exception as exc:
            fallback = self.ai_plan_local(text)
            fallback["reply"] = (
                f"Не удалось получить ответ от {provider}: {redact(str(exc))[:160]}. "
                "План ниже построен локальным разборщиком команд.\n\n" + fallback.get("reply", "")
            )
            fallback["fallback"] = True
            return fallback
        fallback = self.ai_plan_local(text)
        fallback["fallback"] = True
        return fallback

    # ------------------------------------------------------------------
    # Уведомления Telegram (опционально)
    # ------------------------------------------------------------------
    def notify_telegram_async(self, text: str) -> None:
        if not self.db.setting("notifications_telegram", False):
            return
        chat = (self.db.setting("telegram_chat", "") or "").strip()
        try:
            token = self.secrets.get("telegram_token", "app")
        except Exception:
            token = None
        if not token or not chat:
            return

        def worker() -> None:
            try:
                data = json.dumps({"chat_id": chat, "text": f"WPP Desktop Manager\n{text}"}).encode("utf-8")
                req = urllib.request.Request(
                    f"https://api.telegram.org/bot{token}/sendMessage", data=data,
                    headers={"Content-Type": "application/json"},
                )
                urllib.request.urlopen(req, timeout=8).read()
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def test_telegram(self) -> tuple[bool, str]:
        chat = (self.db.setting("telegram_chat", "") or "").strip()
        token = self.secrets.get("telegram_token", "app")
        if not chat or not token:
            return False, "Укажите токен бота и chat_id"
        try:
            data = json.dumps({"chat_id": chat, "text": "WPP Desktop Manager: тестовое уведомление"}).encode("utf-8")
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{token}/sendMessage", data=data, headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req, timeout=8).read()
            return True, "Тестовое сообщение отправлено"
        except Exception as exc:
            return False, redact(str(exc))[:200]

    # ------------------------------------------------------------------
    # Метаданные серверов для ассистента
    # ------------------------------------------------------------------
    def servers_brief(self) -> list[dict]:
        return [
            {
                "index": i, "id": s["id"], "name": s["name"], "host": s["host"], "kind": s["kind"],
                "status": s["status"], "version": s.get("wpp_version") or "", "domain": s.get("domain") or "",
                "users": s.get("users_count", 0), "linked": bool(s.get("linked")),
            }
            for i, s in enumerate([x for x in self.servers() if x.get("linked")], start=1)
        ]
