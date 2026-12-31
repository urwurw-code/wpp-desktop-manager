"""Бизнес-логика WPP Desktop Manager.

Ядро не импортирует Qt и пригодно для автотестов. Демо-серверы полностью
функциональны локально; реальные VPS используют OpenSSH и не требуют
установки чего-либо на компьютер пользователя, кроме клиента ssh.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from .config import (
    APP_VERSION,
    BUILTIN_RELEASES,
    DEMO_LATEST,
    PORT_SPECS,
    PROTOCOL_CATALOG,
    PROTOCOLS_BY_CODE,
    PROTOCOLS_BY_NAME,
    RELEASES_API,
    RAW_BASE,
    UNINSTALL_BIN,
    UPDATE_BIN,
    app_data_dir,
    install_command,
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
    build_checks,
    connection_checks,
    connection_probe_command,
    demo_scan,
    diff_snapshots,
    live_scan,
)
from .security import (
    SecretStore,
    SecretStoreError,
    ValidationError,
    generate_password,
    redact,
    validate_domain,
    validate_email,
    validate_host,
    validate_panel_login,
    validate_panel_password,
    validate_port,
    validate_ssh_port,
    validate_tag,
    validate_traffic_limit,
    validate_username,
)
from .ssh import SSHClient, SSHConfig, SSHError, remote_tar_backup_script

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
    return (prefix + uuid.uuid4().hex[:16])


def _emit(progress: Progress, line: str) -> None:
    if progress:
        try:
            progress(redact(line))
        except Exception:
            pass


def _is_demo_server(server: dict) -> bool:
    return bool(server.get("demo"))


class Core:
    def __init__(self, data_dir: str | Path | None = None, *, seed: bool = True):
        self.data_dir = Path(data_dir) if data_dir else app_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(self.data_dir / "wpp-desktop.db")
        self.secrets = SecretStore(self.db, self.data_dir)
        self.event_callback: Callable[[str], None] | None = None
        self._init_defaults()
        self.secrets.rekey_if_needed()
        if seed and int(self.db.scalar("SELECT COUNT(*) FROM servers", default=0) or 0) == 0:
            from .seed import seed_demo
            seed_demo(self)
        try:
            self.db.rotate_logs(int(self.db.setting("log_retention_days", 30) or 30))
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Служебные методы
    # ------------------------------------------------------------------
    def _init_defaults(self) -> None:
        defaults = {
            "schema_version": 1,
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
                "releases": BUILTIN_RELEASES, "latest": DEMO_LATEST, "fetched_at": "",
                "builtin": True,
            },
        }
        for key, value in defaults.items():
            self.db.default_setting(key, value)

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
        row["has_ssh_password"] = bool(row.get("demo")) or self.secrets.has("ssh_password", row["id"])
        row["has_key_passphrase"] = self.secrets.has("ssh_key_passphrase", row["id"])
        row["has_panel_password"] = bool(row.get("demo")) or self.secrets.has("panel_password", row["id"])
        tags = [t.strip() for t in (row.get("tags") or "").split(",") if t.strip()]
        row["tag_list"] = tags
        return row

    def servers(self, include_unlinked: bool = True) -> list[dict]:
        return [self._decorate_server(s) for s in self.db.servers(include_unlinked)]  # type: ignore[misc]

    def server(self, server_id: str) -> dict | None:
        return self._decorate_server(self.db.server(server_id))

    def latest_stable(self) -> str:
        cache = self.db.setting("release_cache", {}) or {}
        return cache.get("latest") or DEMO_LATEST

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
        panel_password: str | None = None,
        demo: bool = False,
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
            raise OperationError(f"Сервер {host}:{ssh_port} уже добавлен. Выполните пересканирование или откройте существующую запись.", code="duplicate")
        if not demo:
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
            "demo": int(demo), "wpp_installed": int(wpp_installed), "wpp_version": wpp_version,
            "latest_version": self.latest_stable(), "domain": domain, "panel_url": panel_url,
            "panel_login": "", "management_mode": management_mode if management_mode in ("manage", "readonly") else "manage",
            "tags": tags, "created_at": now, "updated_at": now,
        }
        with self.db.transaction():
            self.db.insert_server(row)
            if demo:
                self.secrets.set("ssh_password", server_id, "demo-not-a-real-password")
            else:
                if auth_type == "password":
                    self.secrets.set("ssh_password", server_id, password or "")
                elif passphrase:
                    self.secrets.set("ssh_key_passphrase", server_id, passphrase)
            if panel_password:
                self.secrets.set("panel_password", server_id, panel_password)
        self.log("VPS добавлен", details=f"{name} · {ssh_user}@{host}:{ssh_port} · " + ("демо-стенд" if demo else "реальный сервер"), server={"id": server_id, "name": name})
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
        panel_password: str | None = None,
        ssh_user: str | None = None,
        ssh_port: int | None = None,
    ) -> None:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if server.get("demo"):
            raise OperationError("У демо-сервера не нужно менять доступы", code="validation")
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
        if panel_password:
            self.secrets.set("panel_password", server_id, panel_password)
        if fields:
            self.db.update_server(server_id, **fields)
        self.log("Доступы обновлены", details="Секреты сохранены в защищённом хранилище", server=server)
        self.emit("servers")

    def credentials_payload(self, server_id: str) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        password = "" if server.get("demo") else (self.secrets.get("ssh_password", server_id) or "")
        passphrase = "" if server.get("demo") else (self.secrets.get("ssh_key_passphrase", server_id) or "")
        return {
            "id": server_id, "name": server.get("name", ""), "host": server["host"],
            "ssh_port": int(server.get("ssh_port", 22)), "ssh_user": server.get("ssh_user", "root"),
            "auth_type": server.get("auth_type", "password"), "password": password,
            "key_path": server.get("key_path", ""), "passphrase": passphrase,
            "demo": bool(server.get("demo")), "kind": server.get("kind", "new"),
            "management_mode": server.get("management_mode", "manage"),
        }

    def test_connection(self, fields: dict) -> dict:
        """Быстрая проверка требований. Возвращает ok + список чекбоксов."""
        demo = bool(fields.get("demo"))
        try:
            host = validate_host(fields.get("host", ""))
            port = validate_ssh_port(fields.get("ssh_port", 22))
            user = validate_username(fields.get("ssh_user", "root"))
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        if demo:
            scan = demo_scan(host, scenario="frankfurt")
            checks = [{"id": "ssh", "label": "SSH-логин", "status": "ok", "detail": "Демо-стенд: вход выполнен мгновенно"}] + scan["checks"]
            return {"ok": True, "checks": checks, "output": "Демо-стенд: сетевые запросы не выполнялись."}
        try:
            cfg = SSHConfig(
                host=host, port=port, user=user, auth_type=fields.get("auth_type", "password"),
                password=fields.get("password", "") or "", key_path=fields.get("key_path", ""),
                key_passphrase=fields.get("passphrase", "") or "", demo=False, timeout=15,
            )
            client = SSHClient(cfg, self.data_dir)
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

    def _client_for_payload(self, fields: dict) -> SSHClient:
        cfg = SSHConfig(
            host=fields["host"], port=int(fields.get("ssh_port", 22)), user=fields.get("ssh_user", "root"),
            auth_type=fields.get("auth_type", "password"), password=fields.get("password", "") or "",
            key_path=fields.get("key_path", ""), key_passphrase=fields.get("passphrase", "") or "",
            demo=bool(fields.get("demo")),
        )
        return SSHClient(cfg, self.data_dir)

    def scan_with_fields(self, fields: dict, progress: Callable[[str, str], None] | None = None) -> dict:
        if fields.get("demo"):
            return demo_scan(fields.get("host", "203.0.113.42"), scenario="frankfurt", progress=progress, slow=True)
        try:
            client = self._client_for_payload(fields)
            return live_scan(client, fields["host"], progress=progress, latest_version=self.latest_stable(), ssh_user=fields.get("ssh_user", "root"))
        except SSHError as exc:
            raise OperationError(str(exc), code="ssh") from exc

    def scan_server(self, server_id: str, progress: Callable[[str, str], None] | None = None) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("demo") and not server.get("linked"):
            raise OperationError("Сервер отвязан локально. Сначала восстановите привязку.", code="unlinked")
        if not server.get("demo") and server.get("auth_type") == "password" and not self.secrets.get("ssh_password", server_id):
            raise OperationError("Для этого сервера не сохранён SSH-пароль. Укажите доступы заново.", code="credentials_required")
        fields = self.credentials_payload(server_id)
        if server.get("demo"):
            scenario = "helsinki_drift" if server["host"] == "198.51.100.17" else "frankfurt"
            scan = demo_scan(server["host"], scenario=scenario, progress=progress, slow=True)
            if server.get("domain"):
                scan["domain"] = server["domain"]
                scan["panel_url"] = server.get("panel_url") or f"https://{server['domain']}"
                scan["cert"]["subject"] = scan["domain"]
            return scan
        try:
            client = self._client_for_payload(fields)
            return live_scan(client, server["host"], progress=progress, latest_version=self.latest_stable(), ssh_user=server.get("ssh_user", "root"))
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
            "status": "online" if scan.get("wpp_installed") or scan.get("wpp_version") else ("online" if scan.get("source") == "manual" or scan.get("checks") else "online"),
            "demo": int(scan.get("source") == "demo") if False else server.get("demo"),
            "wpp_installed": int(bool(scan.get("wpp_installed"))),
            "wpp_version": scan.get("wpp_version") or "",
            "latest_version": scan.get("latest_version") or self.latest_stable(),
            "domain": scan.get("domain", "") or "",
            "panel_url": scan.get("panel_url", "") or "",
            "os_name": scan.get("os_name", "") or "",
            "arch": scan.get("arch", "") or "",
            "tmp_free_mb": scan.get("tmp_free_mb"),
            "vartmp_free_mb": scan.get("vartmp_free_mb"),
            "users_count": len(scan.get("users", [])) if scan.get("users") or import_data else server.get("users_count", 0),
            "traffic_today": sum(float(u.get("traffic_used_gb", 0) or 0) for u in scan.get("users", [])) if scan.get("users") else server.get("traffic_today", 0),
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
                self.db.update_server(server_id, drift_json="[]")
                drift = []
        # Счётчики после импорта
        if import_data:
            count = len(self.db.users(server_id))
            self.db.update_server(server_id, users_count=count)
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
        panel_login: str = "",
        panel_password: str = "",
        tag: str = "",
    ) -> str:
        """Подключает существующий VPS. Никогда не запускает install.sh."""
        import_items = tuple(import_items)
        server_id = self.create_server(
            name=payload.get("name", ""), host=payload["host"], ssh_port=payload.get("ssh_port", 22),
            ssh_user=payload.get("ssh_user", "root"), auth_type=payload.get("auth_type", "password"),
            password=payload.get("password"), key_path=payload.get("key_path", ""),
            passphrase=payload.get("passphrase", ""), panel_password=panel_password or payload.get("panel_password"),
            demo=bool(payload.get("demo")), kind="existing", status="online",
            tags=tag or payload.get("tags", ""),
        )
        filtered_scan = dict(scan)
        for key in ("protocols", "users", "subscriptions", "nodes", "cascades"):
            filtered_scan[key] = list(scan.get(key, [])) if key in import_items else []
        try:
            self.apply_scan(server_id, scan, import_data=bool(import_items), first=True, management_mode="readonly" if management_mode == "monitor" else "manage")
        except Exception:
            # Не оставляем «полуподключённый» сервер при ошибке импорта.
            self.db.delete_server(server_id)
            raise
        if import_items:
            self.db.replace_imported_inventory(server_id, filtered_scan)
        if panel_login:
            self.db.update_server(server_id, panel_login=panel_login)
        server = self.server(server_id)
        self.log(
            "Подключён существующий VPS",
            details=(
                f"WPP {scan.get('wpp_version') or 'не найдена'}; режим: "
                f"{'только мониторинг' if management_mode == 'monitor' else 'управлять как есть'}; "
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
        self.db.update_server(server_id, drift_json="[]", users_count=len(self.db.users(server_id)))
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

    def _require_demo_edit(self, server_id: str, action: str = "Изменение") -> dict:
        server = self._require_mutable(server_id, action)
        if not server.get("demo"):
            raise OperationError(
                f"{action} протоколов, пользователей и подписок на реальном VPS выполняется в веб-панели WPP. "
                "Здесь доступны импорт, мониторинг и безопасные операции жизненного цикла (обновление, бэкап, удаление).",
                code="real_management_unavailable",
            )
        return server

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
            raise OperationError("На сервере нет установленной WPP — резервная копия настроек недоступна.", code="not_installed")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        base = f"wpp-backup-{stamp}-{kind}"
        dest_dir = self._backup_dir(server_id)
        _emit(progress, f"[{stamp}] Резервная копия: {kind}")
        _emit(progress, "Сбор конфигурации WPP: пользователи, подключения, подписки, сайт…")
        if server.get("demo"):
            path = dest_dir / f"{base}.zip"
            version = server.get("wpp_version") or ""
            now = utc_now()
            files: dict[str, bytes] = {
                "state/config/users.json": json.dumps({
                    "users": self.db.users(server_id) if False else [
                        {"id": u["id"], "name": u["name"], "protocol": u.get("connection_id") or u["protocol_code"],
                         "traffic_limit_gb": u["traffic_limit_gb"], "status": u["status"]}
                        for u in self.db.users(server_id)
                    ],
                    "subscriptions": [{"id": s["id"], "name": s["name"], "max_devices": s["max_devices"],
                                       "protocols": s.get("protocols_json", "[]")} for s in self.db.subscriptions(server_id)],
                    "_demo": True,
                }, ensure_ascii=False, indent=2).encode("utf-8"),
                "state/config/connections.json": json.dumps({
                    "schema": 1, "connections": [
                        {"id": p["id"], "name": p["name"], "protocol": p["code"], "port": p["port"], "enabled": bool(p["enabled"])}
                        for p in self.db.protocols(server_id)
                    ],
                    "_demo": True,
                }, ensure_ascii=False, indent=2).encode("utf-8"),
                "state/panel/data.json": json.dumps({
                    "domain": server.get("domain", ""), "panel_url": server.get("panel_url", ""),
                    "version": version, "nodes": [{"id": n["id"], "name": n["name"], "domain": n["domain"]} for n in self.db.nodes(server_id)],
                    "_demo": True,
                }, ensure_ascii=False, indent=2).encode("utf-8"),
                "state/site/index.html": (
                    "<!doctype html><meta charset='utf-8'><title>WPP demo backup</title>"
                    "<h1>WEB PANEL PROXY — демонстрационная резервная копия</h1>"
                    "<p>Архив создан на синтетическом демо-стенде WPP Desktop Manager.</p>"
                ).encode("utf-8"),
            }
            manifest = {
                "format": 1, "product": "web-panel-proxy", "version": version, "created_at": int(time.time()),
                "demo": True, "files": [
                    {"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    for name, data in files.items()
                ],
            }
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for name, data in files.items():
                    archive.writestr(name, data)
                archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, separators=(",", ":")))
            _emit(progress, "Архив проверен контрольными суммами (демо, ZIP).")
        else:
            path = dest_dir / f"{base}.tar.gz"
            try:
                client = self._client_for_payload(self.credentials_payload(server_id))
                output = client.run(remote_tar_backup_script(), timeout=300, retries=1)
                b64 = "".join(line.strip() for line in output.splitlines() if re.fullmatch(r"[A-Za-z0-9+/=]+", line.strip() or "x"))
                if "NO_WPP_DATA" in output or not b64:
                    raise OperationError("На сервере не найдены каталоги настроек WPP", code="backup_failed")
                raw = base64.b64decode(b64, validate=False)
                path.write_bytes(raw)
                _emit(progress, f"Получено {len(raw)} байт; архив настроек сохранён локально (содержит секреты).")
            except SSHError as exc:
                self.log("Резервная копия", "error", str(exc), server=server, level="error")
                raise OperationError(f"Не удалось создать резервную копию: {exc}", code="backup_failed") from exc
        size = path.stat().st_size
        backup_id = _new_id("bkp-")
        row = {
            "id": backup_id, "server_id": server_id, "server_name": server["name"], "path": str(path),
            "size": size, "kind": kind, "note": note, "created_at": utc_now(),
        }
        self.db.add_backup(row)
        self.log("Создана резервная копия", details=f"{path.name} · {size} байт · тип: {kind}", server=server)
        self.emit("backups")
        return {**row, "demo": bool(server.get("demo"))}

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
    # Установка / обновление / откат / удаление
    # ------------------------------------------------------------------
    def _server_command_client(self, server: dict) -> SSHClient:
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
        base = (
            "wpp=$(curl -fsSL https://raw.githubusercontent.com/POLESNIESOVETI12/web-panel-proxy/main/install.sh) && "
            f"env {extra_env + ' ' if extra_env else ''}WEB_PANEL_PROXY_DOMAIN={shlex.quote(target)} "
            f"WEB_PANEL_PROXY_ACME_EMAIL={shlex.quote(email)} "
            f'bash -c "$wpp" -- {tag}'
        )
        return base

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
        simulate_tmp_fail: bool = False,
        tmp_workaround: bool = False,
    ) -> dict:
        server = self.server(server_id)
        if not server:
            raise OperationError("Сервер не найден", code="not_found")
        if not server.get("linked"):
            raise OperationError("Сервер отвязан локально", code="unlinked")
        if server.get("management_mode") == "readonly":
            raise SafeGuardError("Сервер в режиме «Только мониторинг»: установка запрещена")
        if server.get("wpp_installed") and server.get("kind") == "existing" and not allow_reinstall:
            raise SafeGuardError(
                "На существующем VPS уже установлена WPP. Программа не переустанавливает её автоматически. "
                "Если переустановка действительно нужна, подтвердите её отдельно: будет сделан бэкап, затем clean install."
            )
        if server.get("wpp_installed") and not allow_reinstall:
            raise SafeGuardError("WPP уже установлена. Для переустановки требуется отдельное подтверждение.")
        try:
            tag = validate_tag(tag) if tag else self.latest_stable()
            if target_mode == "domain":
                target = validate_domain(target)
            elif target_mode == "ip":
                target = validate_host(target)
                try:
                    import ipaddress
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

        if server.get("demo"):
            steps = [
                (6, "Подготовка сервера и установка зависимостей"),
                (14, "Загрузка install.sh с GitHub"),
                (24, "Установка прокси-служб (Xray, Hysteria2, Caddy)"),
                (40, "Установка компонентов AmneziaWG, NaiveProxy, Mieru"),
                (58, "Установка панели управления и HTTPS-сертификата"),
                (72, "Настройка домена и файрвола"),
                (86, "Проверка служб"),
                (95, "Проверка доступности панели"),
            ]
            for pct, text in steps:
                _emit(progress, f"[{pct:3d}%] {text}")
                if progress:
                    time.sleep(0.03)
                if simulate_tmp_fail and not tmp_workaround and pct >= 58:
                    msg = "Установка прервана: недостаточно места в /tmp (симуляция демо-стенда)."
                    self.db.add_update_history({
                        "id": history_id, "server_id": server_id, "server_name": server["name"],
                        "from_version": from_version, "to_version": tag, "kind": "install", "status": "failed",
                        "backup_id": backup_id, "details": msg,
                    })
                    self.log("Установка WPP", "error", msg, server=server, level="error")
                    self.emit("updates")
                    raise TmpSpaceError(
                        msg, retry_command="TMPDIR=/var/tmp " + install_command(tag), extra={"backup_id": backup_id, "tag": tag},
                    )
            _emit(progress, f"[100%] WPP {tag} установлена. Панель: https://{target}")
            _emit(progress, "Данные администратора сохранены в защищённом хранилище ОС.")
        else:
            client = self._server_command_client(server)
            command = self._remote_install_command(tag, target, email, extra_env="TMPDIR=/var/tmp" if tmp_workaround else "")
            _emit(progress, "Команда установки (без пароля; он передаётся через stdin): " + command)
            try:
                output = client.run(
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

        # Успех: обновляем локальную запись и создаём стартовую инвентаризацию.
        now = utc_now()
        scan = demo_scan(server["host"], scenario="fresh_install", progress=None, domain_override=target if target_mode == "domain" else "") if server.get("demo") else None
        fields: dict[str, Any] = {
            "wpp_installed": 1, "wpp_version": tag, "panel_url": f"https://{target}",
            "domain": target if target_mode == "domain" else "", "panel_login": admin_user,
            "status": "online", "last_seen": now, "drift_json": "[]",
        }
        if server.get("demo"):
            ports = [
                {"key": s["key"], "port": s["port"], "proto": s["proto"], "label": s["label"],
                 "state": "open" if s["key"] in ("443/tcp", "22/tcp") else "closed",
                 "firewall": s["key"] in ("22/tcp", "443/tcp")}
                for s in PORT_SPECS
            ]
            protocols = []
            for spec in PROTOCOL_CATALOG:
                enabled = spec["code"] == "vless_xhttp"
                protocols.append({
                    "remote_id": spec["code"], "code": spec["code"], "name": spec["name"],
                    "enabled": enabled, "port": spec["port"], "transport": spec["transport"],
                    "status": "running" if enabled else "stopped", "config": {},
                })
            scan = {
                "source": "demo", "collected_at": now, "host": server["host"], "hostname": "wpp-new-01",
                "os_name": server.get("os_name") or "Ubuntu 22.04.5 LTS", "os_id": "ubuntu", "os_version_id": "22.04",
                "kernel": "Linux 6.8.0-51-generic x86_64", "arch": "x86_64", "root": True, "ssh_user": "root",
                "wpp_installed": True, "wpp_version": tag, "latest_version": self.latest_stable(),
                "update_available": bool(is_newer(self.latest_stable(), tag)),
                "install_paths": ["/usr/local/sbin/web-panel-proxy-update", "/usr/local/sbin/web-panel-proxy-uninstall"],
                "services": [{"name": "tproxy-panel.service", "state": "active"}, {"name": "caddy.service", "state": "active"}],
                "domain": target if target_mode == "domain" else "",
                "panel_url": f"https://{target}",
                "cert": {"valid": target_mode == "domain", "issuer": "Let's Encrypt" if target_mode == "domain" else "", "days_left": 90 if target_mode == "domain" else None, "subject": target},
                "tmp_free_mb": 1640, "vartmp_free_mb": 2048, "disk_risk": False,
                "firewall": {"backend": "ufw", "status": "active", "allowed": ["22/tcp", "443/tcp"]},
                "ports": ports, "protocols": protocols, "users": [], "subscriptions": [], "nodes": [], "cascades": [],
                "warnings": [] if target_mode == "domain" else ["Панель установлена по IP. Для CDN, нод и NaiveProxy позже привяжите домен."],
                "checks": [],
            }
            scan["checks"] = build_checks(scan)
            fields.update({
                "os_name": scan["os_name"], "arch": scan["arch"], "tmp_free_mb": scan["tmp_free_mb"],
                "vartmp_free_mb": scan["vartmp_free_mb"], "ports_json": json.dumps(scan["ports"], ensure_ascii=False),
                "firewall_json": json.dumps(scan["firewall"], ensure_ascii=False),
                "cert_json": json.dumps(scan["cert"], ensure_ascii=False),
                "snapshot_json": json.dumps(scan, ensure_ascii=False), "users_count": 0, "traffic_today": 0.0,
            })
        with self.db.transaction():
            self.db.update_server(server_id, **fields)
            if server.get("demo"):
                # Новая чистая установка: удаляем старую инвентаризацию, импортируем стартовую.
                for table in ("protocols", "users", "subscriptions", "nodes", "cascades"):
                    self.db.execute(f"DELETE FROM {table} WHERE server_id=?", (server_id,))
                self.db.replace_imported_inventory(server_id, scan)
            self.secrets.set("panel_password", server_id, admin_password)
            self.db.add_update_history({
                "id": history_id, "server_id": server_id, "server_name": server["name"],
                "from_version": from_version, "to_version": tag,
                "kind": "reinstall" if from_version else "install", "status": "done",
                "backup_id": backup_id, "details": f"Панель: https://{target}; режим адреса: {target_mode}",
            })
        server = self.server(server_id)
        self.log("Установка WPP завершена", details=f"WPP {tag}; панель https://{target}; данные входа сохранены защищённо", server=server)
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
        simulate_tmp_fail: bool = False,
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
            latest_backup = self.db.one("SELECT id FROM backups WHERE server_id=? AND kind='pre_update' ORDER BY created_at DESC LIMIT 1", (server_id,))
            backup_id = latest_backup["id"] if latest_backup else ""
            if not backup_id:
                raise SafeGuardError("Перед изменением существующего VPS нужна резервная копия")
        _emit(progress, f"Текущая версия: {current}; целевая: {tag}")
        history_id = _new_id("upd-")
        if server.get("demo"):
            steps = [
                (9, "Проверка установки и целевой версии"),
                (22, "Получение файлов выбранного релиза"),
                (40, "Проверка контрольных сумм и совместимости данных"),
                (58, "Установка панели"),
                (76, "Проверка служб и маршрутов"),
                (92, "Завершение"),
            ]
            for pct, text in steps:
                _emit(progress, f"[{pct:3d}%] {text}")
                if progress:
                    time.sleep(0.03)
                if simulate_tmp_fail and not via_workaround and pct >= 40:
                    msg = "Обновление прервано: заполнен /tmp (симуляция демо-стенда). Предыдущее состояние восстановлено."
                    self._record_update(history_id, server, current, tag, kind, "failed", backup_id, msg)
                    raise TmpSpaceError(
                        msg,
                        retry_command=update_workaround_command(tag),
                        extra={"server_id": server_id, "tag": tag, "backup_id": backup_id},
                    )
            _emit(progress, f"[100%] Обновление до {tag} завершено.")
            output = ""
        else:
            command = update_workaround_command(tag) if via_workaround else update_command(tag)
            _emit(progress, f"Команда: {command}")
            client = self._server_command_client(server)
            try:
                output = client.run(command, timeout=1800, retries=1, on_line=progress)
            except SSHError as exc:
                text = (str(exc) + " " + (exc.output or "")).lower()
                is_tmp = any(x in text for x in ("no space left", "disk quota", "/tmp", "no space"))
                msg = f"Операция {kind} прервана: {str(exc).splitlines()[0][:240]}"
                self._record_update(history_id, server, current, tag, kind, "failed", backup_id, msg)
                if is_tmp:
                    raise TmpSpaceError(msg, retry_command=update_workaround_command(tag), extra={"server_id": server_id, "tag": tag, "backup_id": backup_id}) from exc
                raise OperationError(msg, code="update_failed") from exc
            _emit(progress, "Удалённая команда завершилась успешно.")
        # Успех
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
        if server.get("demo"):
            _emit(progress, "Остановка служб tproxy-panel, caddy, xray, hysteria, amneziawg…")
            _emit(progress, "Удаление systemd-юнитов, файлов панели и правил nftables…")
            if progress:
                time.sleep(0.1)
            _emit(progress, "[100%] Панель удалена (демо-стенд).")
        else:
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
                snapshot_json="{}", drift_json="[]", users_count=0, traffic_today=0.0, last_seen=utc_now(),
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
    # Управление протоколами / пользователями / подписками (демо)
    # ------------------------------------------------------------------
    def protocol_row(self, server_id: str, code: str) -> dict | None:
        return self.db.one("SELECT * FROM protocols WHERE server_id=? AND code=? ORDER BY source='imported' LIMIT 1", (server_id, code))

    def configure_protocol(
        self, server_id: str, code: str, *, enabled: bool = True, port: int | None = None,
        transport: str | None = None, config: dict | None = None, silent: bool = False,
    ) -> dict:
        server = self._require_demo_edit(server_id, "Настройка протоколов")
        spec = PROTOCOLS_BY_CODE.get(code)
        if not spec:
            raise OperationError(f"Неизвестный протокол: {code}", code="validation")
        existing = self.protocol_row(server_id, code)
        try:
            port = validate_port(port if port is not None else (existing["port"] if existing else spec["port"]))
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        transport = (transport or (existing["transport"] if existing else spec["transport"])).lower()
        if transport not in ("tcp", "udp"):
            raise OperationError("Транспорт должен быть tcp или udp", code="validation")
        if enabled:
            for other in self.db.protocols(server_id):
                if other["code"] == code or not other["enabled"]:
                    continue
                if other["port"] == port and other["transport"] == transport:
                    # 443/tcp может совместно использоваться Caddy (панель, VLESS XHTTP, NaiveProxy, TG Web).
                    shared_tcp = port == 443 and transport == "tcp" and code in ("vless_xhttp", "naive", "tg_web") and other["code"] in ("vless_xhttp", "naive", "tg_web")
                    if not shared_tcp:
                        raise OperationError(
                            f"Порт {port}/{transport} уже занят протоколом «{other['name']}». Выберите другой порт.",
                            code="port_conflict",
                        )
        payload = config if config is not None else (json.loads(existing["config_json"] or "{}") if existing else {})
        row_id = existing["id"] if existing else f"{server_id}:gui:{code}"
        self.db.upsert_protocol({
            "id": row_id, "server_id": server_id, "code": code, "name": spec["name"], "enabled": enabled,
            "port": port, "transport": transport, "status": "running" if enabled else "stopped",
            "source": existing["source"] if existing else "gui", "config": payload,
        })
        if not silent:
            self.log("Протокол настроен", details=f"{spec['name']}: {'включён' if enabled else 'выключен'}, {port}/{transport}", server=server)
        self.emit("servers")
        return self.db.protocol(row_id) or {}

    def toggle_protocol(self, protocol_id: str, enabled: bool) -> None:
        row = self.db.protocol(protocol_id)
        if not row:
            raise OperationError("Протокол не найден", code="not_found")
        self.configure_protocol(row["server_id"], row["code"], enabled=enabled, port=row["port"], transport=row["transport"])

    def _protocol_link(self, server: dict, user_name: str, code: str, port: int, transport: str) -> tuple[str, str]:
        public_host = server.get("domain") or server["host"]
        spec = PROTOCOLS_BY_CODE.get(code, {})
        token_hex = secrets.token_hex(16)
        if code == "vless_xhttp":
            return (f"vless://00000000-0000-4000-8000-{token_hex[:12]}@{public_host}:{port}?type=xhttp&path=%2Fwpp&security=tls&sni={public_host}#{user_name}", "")
        if code == "vless_reality":
            return (f"vless://00000000-0000-4000-8000-{token_hex[:12]}@{public_host}:{port}?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome#{user_name}", "")
        if code == "hysteria2":
            return (f"hysteria2://{token_hex[:20]}@{public_host}:{port}/?sni={public_host}#{user_name}", "")
        if code in ("awg20", "awg31"):
            key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            conf = (
                "[Interface]\n"
                f"PrivateKey = {key}\n"
                "Address = 10.66.66.2/32\nDNS = 1.1.1.1\n\n"
                "[Peer]\nPublicKey = " + base64.b64encode(secrets.token_bytes(32)).decode("ascii") + "\n"
                f"Endpoint = {public_host}:{port}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
            )
            return ("awg://" + token_hex[:24], conf)
        if code in ("naive", "mieru", "mtproto", "tg_web", "openflux"):
            return (f"{code}://{token_hex[:24]}@{public_host}:{port}", "")
        return (f"https://{public_host}/", "")

    def create_user(self, server_id: str, name: str, protocol_code: str, limit_gb: float = 0.0,
                    *, source: str = "gui", silent: bool = False) -> dict:
        server = self._require_demo_edit(server_id, "Создание пользователей")
        name = (name or "").strip()
        if not 2 <= len(name) <= 40 or not re.match(r"^[A-Za-z0-9А-Яа-яЁё_. -]+$", name):
            raise OperationError("Имя пользователя: 2–40 символов (буквы, цифры, пробел, . _ -)", code="validation")
        try:
            limit = validate_traffic_limit(limit_gb)
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        if protocol_code not in PROTOCOLS_BY_CODE:
            raise OperationError("Выберите протокол из списка", code="validation")
        proto = self.protocol_row(server_id, protocol_code)
        if not proto or not proto.get("enabled"):
            raise OperationError(f"Протокол «{PROTOCOLS_BY_CODE[protocol_code]['name']}» выключен. Сначала включите его.", code="protocol_disabled")
        link, conf = self._protocol_link(server, name, protocol_code, int(proto["port"]), proto["transport"])
        user_id = _new_id("usr-")
        now = utc_now()
        row = {
            "id": user_id, "server_id": server_id, "name": name, "protocol_code": protocol_code,
            "traffic_limit_gb": limit, "traffic_used_gb": 0.0, "status": "active", "source": source,
            "link": link, "conf": conf, "connection_id": proto["id"], "subscription_id": "",
            "expires_at": "", "created_at": now, "updated_at": now,
        }
        self.db.upsert_user(row)
        self.db.update_server(server_id, users_count=len(self.db.users(server_id)))
        if not silent:
            self.log("Пользователь создан", details=f"{name} · {PROTOCOLS_BY_CODE[protocol_code]['name']} · лимит {limit:g} ГБ", server=server)
        self.emit("servers")
        return self.db.user(user_id) or row

    def update_user(self, user_id: str, *, name: str, protocol_code: str, limit_gb: float, status: str) -> dict:
        user = self.db.user(user_id)
        if not user:
            raise OperationError("Пользователь не найден", code="not_found")
        server = self._require_demo_edit(user["server_id"], "Изменение пользователей")
        name = (name or "").strip()
        if not 2 <= len(name) <= 40:
            raise OperationError("Имя пользователя: 2–40 символов", code="validation")
        try:
            limit = validate_traffic_limit(limit_gb)
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        if protocol_code not in PROTOCOLS_BY_CODE:
            raise OperationError("Неизвестный протокол", code="validation")
        if status not in ("active", "disabled"):
            raise OperationError("Недопустимый статус", code="validation")
        proto = self.protocol_row(user["server_id"], protocol_code)
        if not proto or not proto.get("enabled"):
            raise OperationError("Протокол выключен", code="protocol_disabled")
        row = dict(user)
        row.update(name=name, protocol_code=protocol_code, traffic_limit_gb=limit, status=status)
        if not row.get("link"):
            row["link"], row["conf"] = self._protocol_link(server, name, protocol_code, int(proto["port"]), proto["transport"])
        self.db.upsert_user(row)
        self.log("Пользователь изменён", details=f"{name} · {PROTOCOLS_BY_CODE[protocol_code]['name']} · лимит {limit:g} ГБ · {status}", server=server)
        self.emit("servers")
        return self.db.user(user_id) or row

    def delete_user(self, user_id: str) -> None:
        user = self.db.user(user_id)
        if not user:
            raise OperationError("Пользователь не найден", code="not_found")
        server = self._require_demo_edit(user["server_id"], "Удаление пользователей")
        self.db.delete_user(user_id)
        self.db.update_server(user["server_id"], users_count=len(self.db.users(user["server_id"])))
        self.log("Пользователь удалён", "warn", f"{user['name']} · {user.get('protocol_code')} · ключи отозваны", server=server, level="warn")
        self.emit("servers")

    def create_subscription(self, server_id: str, name: str, max_devices: int = 2,
                            protocols: Iterable[str] = ("vless_xhttp", "hysteria2"), *, silent: bool = False) -> dict:
        server = self._require_demo_edit(server_id, "Создание подписок")
        name = (name or "").strip()
        if not 2 <= len(name) <= 60:
            raise OperationError("Название подписки: 2–60 символов", code="validation")
        try:
            max_devices = int(max_devices)
        except (TypeError, ValueError) as exc:
            raise OperationError("Лимит устройств должен быть числом", code="validation") from exc
        if not 0 <= max_devices <= 20:
            raise OperationError("Лимит устройств: от 0 (без привязки) до 20", code="validation")
        protocols = [p for p in protocols if p in PROTOCOLS_BY_CODE]
        if not protocols:
            raise OperationError("Выберите хотя бы один протокол", code="validation")
        sub_id = _new_id("sub-")
        row = {
            "id": sub_id, "server_id": server_id, "name": name, "token": secrets.token_urlsafe(18),
            "enabled": True, "max_devices": max_devices, "device_count": 0,
            "traffic_used_gb": 0.0, "traffic_limit_gb": 0.0, "protocols": protocols, "source": "gui",
        }
        self.db.upsert_subscription(row)
        if not silent:
            self.log("Подписка создана", details=f"{name} · устройств: {max_devices or 'без лимита'} · протоколы: {', '.join(protocols)}", server=server)
        self.emit("servers")
        return self.db.subscription(sub_id) or row

    def update_subscription(self, sub_id: str, *, name: str, max_devices: int, protocols: Iterable[str], enabled: bool = True) -> dict:
        row = self.db.subscription(sub_id)
        if not row:
            raise OperationError("Подписка не найдена", code="not_found")
        server = self._require_demo_edit(row["server_id"], "Изменение подписок")
        name = (name or "").strip()
        if not 2 <= len(name) <= 60:
            raise OperationError("Название подписки: 2–60 символов", code="validation")
        try:
            max_devices = int(max_devices)
        except (TypeError, ValueError) as exc:
            raise OperationError("Лимит устройств должен быть числом", code="validation") from exc
        if not 0 <= max_devices <= 20:
            raise OperationError("Лимит устройств: от 0 до 20", code="validation")
        protocols = [p for p in protocols if p in PROTOCOLS_BY_CODE]
        if not protocols:
            raise OperationError("Выберите хотя бы один протокол", code="validation")
        new = dict(row)
        new.update(name=name, max_devices=max_devices, protocols=protocols, enabled=enabled)
        self.db.upsert_subscription(new)
        self.log("Подписка изменена", details=f"{name} · устройств: {max_devices} · протоколы: {', '.join(protocols)}", server=server)
        self.emit("servers")
        return self.db.subscription(sub_id) or new

    def toggle_subscription(self, sub_id: str, enabled: bool) -> None:
        row = self.db.subscription(sub_id)
        if not row:
            raise OperationError("Подписка не найдена", code="not_found")
        self._require_demo_edit(row["server_id"], "Изменение подписки")
        self.db.upsert_subscription({**row, "enabled": enabled})
        server = self.server(row["server_id"])
        self.log("Подписка " + ("включена" if enabled else "выключена"), details=row["name"], server=server)
        self.emit("servers")

    def delete_subscription(self, sub_id: str) -> None:
        row = self.db.subscription(sub_id)
        if not row:
            raise OperationError("Подписка не найдена", code="not_found")
        server = self._require_demo_edit(row["server_id"], "Удаление подписки")
        self.db.delete_subscription(sub_id)
        self.log("Подписка удалена", "warn", f"{row['name']}: ссылка отозвана, устройства потеряют доступ", server=server, level="warn")
        self.emit("servers")

    def rotate_subscription_token(self, sub_id: str) -> dict:
        row = self.db.subscription(sub_id)
        if not row:
            raise OperationError("Подписка не найдена", code="not_found")
        server = self._require_demo_edit(row["server_id"], "Смена ссылки подписки")
        new = dict(row)
        new["token"] = secrets.token_urlsafe(18)
        new["device_count"] = 0
        self.db.upsert_subscription(new)
        self.log("Ссылка подписки изменена", details=f"{row['name']}: прежняя ссылка отозвана", server=server)
        self.emit("servers")
        return self.db.subscription(sub_id) or new

    def subscription_url(self, sub: dict) -> str:
        server = self.server(sub["server_id"]) or {}
        host = server.get("domain") or server.get("host") or "panel.example.com"
        return f"https://{host}/wpp-sub/{sub.get('token', '')}"

    # ------------------------------------------------------------------
    # Ноды, каскады, домен
    # ------------------------------------------------------------------
    def restore_node(self, node_id: str, token: str, domain: str | None = None) -> dict:
        node = self.db.one("SELECT * FROM nodes WHERE id=?", (node_id,))
        if not node:
            raise OperationError("Нода не найдена", code="not_found")
        server = self._require_demo_edit(node["server_id"], "Восстановление ноды")
        token = (token or "").strip()
        if len(token) < 12 or len(token) > 256 or any(ch.isspace() for ch in token):
            raise OperationError("Node API token должен быть строкой от 12 до 256 символов без пробелов", code="validation")
        new = dict(node)
        if domain:
            try:
                new["domain"] = validate_domain(domain)
            except ValidationError as exc:
                raise OperationError(str(exc), code="validation") from exc
        if not new.get("domain"):
            raise OperationError("Укажите домен ноды", code="validation")
        new["status"] = "connected"
        new["name"] = node.get("name") or new["domain"]
        with self.db.transaction():
            self.db.upsert_node(new)
            self.secrets.set("node_token", node_id, token)
        self.log("Восстановление ноды", details=f"{new['name']}: Node API token обновлён, домен {new['domain']} проверен (демо). Привязки каскадов сохранены.", server=server)
        self.emit("servers")
        return new

    def unlink_node(self, node_id: str) -> None:
        node = self.db.one("SELECT * FROM nodes WHERE id=?", (node_id,))
        if not node:
            raise OperationError("Нода не найдена", code="not_found")
        server = self._require_demo_edit(node["server_id"], "Отвязка ноды")
        self.db.upsert_node({**node, "status": "unlinked"})
        self.log(
            "Нода отвязана только здесь", "warn",
            f"{node['name']}: запись исключена локально. Ранее выданные на ноде ключи могут остаться активными. "
            "Если нода входит в действующий каскад, сначала уберите её из настроек каскада.",
            server=server, level="warn",
        )
        self.emit("servers")

    def add_node(self, server_id: str, target_server_id: str, name: str = "") -> dict:
        server = self._require_demo_edit(server_id, "Добавление ноды")
        target = self.server(target_server_id)
        if not target or not target.get("wpp_installed"):
            raise OperationError("Для ноды нужен VPS с установленной WPP", code="validation")
        if not target.get("domain"):
            raise OperationError("Нода должна иметь домен (A-запись и сертификат)", code="validation")
        if self.db.one("SELECT 1 AS x FROM nodes WHERE server_id=? AND domain=?", (server_id, target["domain"])):
            raise OperationError("Этот домен уже добавлен как нода", code="duplicate")
        node = {
            "id": _new_id("node-"), "server_id": server_id, "name": (name or target["name"]).strip(),
            "domain": target["domain"], "role": "output", "status": "connected", "source": "gui",
        }
        self.db.upsert_node(node)
        self.log("Нода добавлена", details=f"{node['name']} → {node['domain']}", server=server)
        self.emit("servers")
        return node

    def create_cascade(self, server_id: str, name: str, entry_server_id: str, protocol_code: str,
                       exit_host: str = "", *, silent: bool = False) -> dict:
        server = self._require_demo_edit(server_id, "Настройка каскада")
        name = (name or "").strip()
        if not 2 <= len(name) <= 60:
            raise OperationError("Название каскада: 2–60 символов", code="validation")
        entry = self.server(entry_server_id)
        if not entry or not entry.get("wpp_installed"):
            raise OperationError("Выберите входной VPS с установленной WPP", code="validation")
        if entry_server_id == server_id:
            raise OperationError("Входной и выходной VPS должны различаться", code="validation")
        if protocol_code not in PROTOCOLS_BY_CODE:
            raise OperationError("Неизвестный протокол каскада", code="validation")
        exit_host = (exit_host or (server.get("domain") or server["host"])).strip()
        try:
            exit_host = validate_host(exit_host)
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        row = {
            "id": _new_id("cas-"), "server_id": server_id, "name": name,
            "entry_server_id": entry_server_id, "entry_host": entry["host"], "exit_host": exit_host,
            "protocol_code": protocol_code, "status": "configured", "route_exit_ip": "",
            "last_check": "", "source": "gui", "config": {"entry_port": 22},
        }
        self.db.upsert_cascade(row)
        if not silent:
            self.log("Каскад настроен", details=f"{name}: {entry['host']} → {exit_host} · {PROTOCOLS_BY_CODE[protocol_code]['name']}", server=server)
        self.emit("servers")
        return row

    def check_cascade_route(self, cascade_id: str) -> dict:
        row = self.db.one("SELECT * FROM cascades WHERE id=?", (cascade_id,))
        if not row:
            raise OperationError("Каскад не найден", code="not_found")
        server = self._require_demo_edit(row["server_id"], "Проверка маршрута каскада")
        ok = bool(row.get("exit_host"))
        status = "verified" if ok else "mismatch"
        fields = {"status": status, "route_exit_ip": row.get("exit_host", "") if ok else "", "last_check": utc_now()}
        self.db.upsert_cascade({**row, **fields})
        self.log(
            "Проверка маршрута каскада", "ok" if ok else "warn",
            f"{row['name']}: внешний IP {'совпал с выходным VPS' if ok else 'не совпал'} ({row.get('exit_host') or '—'}) — демо-проверка",
            server=server, level="info" if ok else "warn",
        )
        self.emit("servers")
        return {**row, **fields}

    def delete_cascade(self, cascade_id: str) -> None:
        row = self.db.one("SELECT * FROM cascades WHERE id=?", (cascade_id,))
        if not row:
            raise OperationError("Каскад не найден", code="not_found")
        server = self._require_demo_edit(row["server_id"], "Удаление каскада")
        self.db.execute("DELETE FROM cascades WHERE id=?", (cascade_id,))
        self.log("Каскад удалён", "warn", row["name"], server=server, level="warn")
        self.emit("servers")

    def set_server_domain(self, server_id: str, domain: str) -> dict:
        server = self._require_demo_edit(server_id, "Смена домена панели")
        try:
            domain = validate_domain(domain)
        except ValidationError as exc:
            raise OperationError(str(exc), code="validation") from exc
        old = server.get("domain") or ""
        snapshot = server.get("snapshot") or {}
        if snapshot:
            snapshot["domain"] = domain
            snapshot["panel_url"] = f"https://{domain}"
            snapshot.setdefault("cert", {}).update({"valid": True, "subject": domain, "issuer": "Let's Encrypt", "days_left": 90})
        self.db.update_server(server_id, domain=domain, panel_url=f"https://{domain}", snapshot_json=json.dumps(snapshot, ensure_ascii=False))
        self.log(
            "Домен панели привязан", details=f"{old or 'IP'} → {domain}. A-запись должна указывать на VPS; в DNS включён режим «Только DNS».",
            server=server,
        )
        self.emit("servers")
        return self.server(server_id) or server

    # ------------------------------------------------------------------
    # Релизы и настройки ИИ
    # ------------------------------------------------------------------
    def _release_cache(self) -> dict:
        cache = self.db.setting("release_cache", {}) or {}
        if not cache.get("releases"):
            cache = {"releases": BUILTIN_RELEASES, "latest": DEMO_LATEST, "fetched_at": "", "builtin": True}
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
            cache = {
                "releases": releases, "latest": releases[0]["tag"], "fetched_at": utc_now(),
                "builtin": False,
            }
            self.db.set_setting("release_cache", cache)
            self.log("Список релизов обновлён", details=f"GitHub Releases: {len(releases)} стабильных версий; последняя {cache['latest']}")
            self.emit("settings")
            return {**cache, "error": ""}
        except Exception as exc:
            # Не отдаём техническую ошибку пользователю без контекста, но и не скрываем её.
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
        from .ai import build_plan, request_llm_plan, sanitize_llm_plan
        try:
            plan = request_llm_plan(text, self)
            plan = sanitize_llm_plan(plan, self)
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
    # Итог для ассистента
    # ------------------------------------------------------------------
    def servers_brief(self) -> list[dict]:
        return [
            {
                "index": i, "id": s["id"], "name": s["name"], "host": s["host"], "kind": s["kind"],
                "status": s["status"], "version": s.get("wpp_version") or "", "domain": s.get("domain") or "",
                "demo": bool(s.get("demo")), "users": s.get("users_count", 0), "linked": bool(s.get("linked")),
            }
            for i, s in enumerate([x for x in self.servers() if x.get("linked")], start=1)
        ]
