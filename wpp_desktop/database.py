"""Локальное хранилище WPP Desktop Manager (SQLite).

Схема намеренно денормализована для интерфейса: серверы, импортированная
инвентаризация панели, история обновлений, резервные копии, журнал и чат.
Секреты в этой БД не хранятся в открытом виде — только blob'ы SecretStore.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from .config import utc_now
from .security import redact

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS secrets(
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    value BLOB NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(name, owner_id)
);
CREATE TABLE IF NOT EXISTS servers(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    ssh_port INTEGER NOT NULL DEFAULT 22,
    ssh_user TEXT NOT NULL DEFAULT 'root',
    auth_type TEXT NOT NULL DEFAULT 'password',
    key_path TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT 'production',
    kind TEXT NOT NULL DEFAULT 'new',
    linked INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'unknown',
    demo INTEGER NOT NULL DEFAULT 0,
    wpp_installed INTEGER NOT NULL DEFAULT 0,
    wpp_version TEXT NOT NULL DEFAULT '',
    latest_version TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    panel_url TEXT NOT NULL DEFAULT '',
    panel_url_manual TEXT NOT NULL DEFAULT '',
    panel_login TEXT NOT NULL DEFAULT '',
    management_mode TEXT NOT NULL DEFAULT 'manage',
    os_name TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    tmp_free_mb INTEGER,
    vartmp_free_mb INTEGER,
    users_count INTEGER NOT NULL DEFAULT 0,
    traffic_today REAL NOT NULL DEFAULT 0,
    ports_json TEXT NOT NULL DEFAULT '{}',
    firewall_json TEXT NOT NULL DEFAULT '{}',
    cert_json TEXT NOT NULL DEFAULT '{}',
    snapshot_json TEXT NOT NULL DEFAULT '{}',
    drift_json TEXT NOT NULL DEFAULT '[]',
    tags TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    last_seen TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_servers_host ON servers(host, ssh_port);
CREATE TABLE IF NOT EXISTS protocols(
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    code TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    port INTEGER NOT NULL DEFAULT 443,
    transport TEXT NOT NULL DEFAULT 'tcp',
    status TEXT NOT NULL DEFAULT 'stopped',
    source TEXT NOT NULL DEFAULT 'gui',
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_protocols_server ON protocols(server_id);
CREATE TABLE IF NOT EXISTS users(
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    name TEXT NOT NULL,
    protocol_code TEXT NOT NULL,
    traffic_limit_gb REAL NOT NULL DEFAULT 0,
    traffic_used_gb REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    source TEXT NOT NULL DEFAULT 'gui',
    link TEXT NOT NULL DEFAULT '',
    conf TEXT NOT NULL DEFAULT '',
    connection_id TEXT NOT NULL DEFAULT '',
    subscription_id TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_server ON users(server_id);
CREATE TABLE IF NOT EXISTS subscriptions(
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    name TEXT NOT NULL,
    token TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    max_devices INTEGER NOT NULL DEFAULT 2,
    device_count INTEGER NOT NULL DEFAULT 0,
    traffic_used_gb REAL NOT NULL DEFAULT 0,
    traffic_limit_gb REAL NOT NULL DEFAULT 0,
    protocols_json TEXT NOT NULL DEFAULT '["vless_xhttp","hysteria2"]',
    source TEXT NOT NULL DEFAULT 'gui',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes(
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    name TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'output',
    status TEXT NOT NULL DEFAULT 'connected',
    source TEXT NOT NULL DEFAULT 'gui',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cascades(
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    name TEXT NOT NULL,
    entry_server_id TEXT NOT NULL DEFAULT '',
    entry_host TEXT NOT NULL DEFAULT '',
    exit_host TEXT NOT NULL DEFAULT '',
    protocol_code TEXT NOT NULL DEFAULT 'awg20',
    status TEXT NOT NULL DEFAULT 'configured',
    route_exit_ip TEXT NOT NULL DEFAULT '',
    last_check TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'gui',
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS update_history(
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    server_name TEXT NOT NULL DEFAULT '',
    from_version TEXT NOT NULL DEFAULT '',
    to_version TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'update',
    status TEXT NOT NULL DEFAULT 'done',
    backup_id TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_updates_server ON update_history(server_id);
CREATE TABLE IF NOT EXISTS backups(
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    server_name TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'manual',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_backups_server ON backups(server_id);
CREATE TABLE IF NOT EXISTS logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    server_id TEXT NOT NULL DEFAULT '',
    server_name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    result TEXT NOT NULL DEFAULT 'ok',
    details TEXT NOT NULL DEFAULT '',
    level TEXT NOT NULL DEFAULT 'info'
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts);
CREATE TABLE IF NOT EXISTS assistant_messages(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    plan_json TEXT NOT NULL DEFAULT '',
    server_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""


def _row_to_dict(row: sqlite3.Row | None) -> dict | None:
    return dict(row) if row is not None else None


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=20)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=OFF")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        columns = {str(row[1]) for row in self.conn.execute("PRAGMA table_info(servers)")}
        if "panel_url_manual" not in columns:
            self.conn.execute(
                "ALTER TABLE servers ADD COLUMN panel_url_manual TEXT NOT NULL DEFAULT ''"
            )
        self.conn.commit()
        self._tx_depth = 0

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def snapshot_to(self, destination: str | Path) -> None:
        """Создаёт согласованный снимок SQLite для резервной копии."""
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            target = sqlite3.connect(str(path))
            try:
                self.conn.backup(target)
            finally:
                target.close()

    # -- низкоуровневые операции ------------------------------------------
    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cursor = self.conn.execute(sql, tuple(params))
            if self._tx_depth == 0:
                self.conn.commit()
            return cursor

    def executemany(self, sql: str, seq: Iterable[Iterable[Any]]) -> None:
        with self._lock:
            self.conn.executemany(sql, [tuple(x) for x in seq])
            if self._tx_depth == 0:
                self.conn.commit()

    @contextmanager
    def transaction(self):
        with self._lock:
            if self._tx_depth == 0:
                self.conn.execute("BEGIN IMMEDIATE")
            self._tx_depth += 1
            try:
                yield self
            except Exception:
                self._tx_depth -= 1
                if self._tx_depth == 0:
                    self.conn.rollback()
                raise
            else:
                self._tx_depth -= 1
                if self._tx_depth == 0:
                    self.conn.commit()

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(sql, tuple(params)).fetchall()
        return [dict(row) for row in rows]

    def one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        with self._lock:
            row = self.conn.execute(sql, tuple(params)).fetchone()
        return _row_to_dict(row)

    def scalar(self, sql: str, params: Iterable[Any] = (), default: Any = None) -> Any:
        row = self.one(sql, params)
        if not row:
            return default
        return next(iter(row.values()))

    # -- настройки ---------------------------------------------------------
    def setting(self, key: str, default: Any = None) -> Any:
        row = self.one("SELECT value FROM settings WHERE key=?", (key,))
        if row is None:
            return default
        raw = row["value"]
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            return raw

    def set_setting(self, key: str, value: Any) -> None:
        raw = json.dumps(value, ensure_ascii=False)
        self.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, raw),
        )

    def default_setting(self, key: str, value: Any) -> None:
        if self.one("SELECT 1 AS x FROM settings WHERE key=?", (key,)) is None:
            self.set_setting(key, value)

    # -- серверы -----------------------------------------------------------
    def servers(self, include_unlinked: bool = True) -> list[dict]:
        sql = "SELECT * FROM servers ORDER BY created_at, rowid"
        return self.query(sql) if include_unlinked else self.query(sql + " WHERE linked=1")

    def server(self, server_id: str) -> dict | None:
        return self.one("SELECT * FROM servers WHERE id=?", (server_id,))

    def insert_server(self, data: dict) -> None:
        columns = [
            "id", "name", "host", "ssh_port", "ssh_user", "auth_type", "key_path",
            "environment", "kind", "linked", "status", "demo", "wpp_installed",
            "wpp_version", "latest_version", "domain", "panel_url", "panel_url_manual", "panel_login",
            "management_mode", "os_name", "arch", "tmp_free_mb", "vartmp_free_mb",
            "users_count", "traffic_today", "ports_json", "firewall_json", "cert_json",
            "snapshot_json", "drift_json", "tags", "notes", "last_seen", "created_at", "updated_at",
        ]
        now = utc_now()
        defaults = {
            "ssh_port": 22, "ssh_user": "root", "auth_type": "password", "key_path": "",
            "environment": "production", "kind": "new", "linked": 1, "status": "unknown",
            "demo": 0, "wpp_installed": 0, "wpp_version": "", "latest_version": "",
            "domain": "", "panel_url": "", "panel_url_manual": "", "panel_login": "", "management_mode": "manage",
            "os_name": "", "arch": "", "users_count": 0, "traffic_today": 0.0,
            "ports_json": "[]", "firewall_json": "{}", "cert_json": "{}", "snapshot_json": "{}",
            "drift_json": "[]", "tags": "", "notes": "", "last_seen": "", "created_at": now, "updated_at": now,
        }
        values = []
        for col in columns:
            value = data.get(col)
            if value is None and col in defaults:
                value = defaults[col]
            values.append(value)
        for i, col in enumerate(columns):
            if col in ("created_at", "updated_at") and not values[i]:
                values[i] = now
            elif col == "linked" and values[i] is None:
                values[i] = 1
        placeholders = ",".join("?" for _ in columns)
        self.execute(f"INSERT INTO servers({','.join(columns)}) VALUES({placeholders})", values)

    _JSON_SERVER_FIELDS = {"ports_json", "firewall_json", "cert_json", "snapshot_json", "drift_json"}

    def update_server(self, server_id: str, **fields) -> None:
        allowed = {
            "name", "host", "ssh_port", "ssh_user", "auth_type", "key_path", "environment",
            "kind", "linked", "status", "demo", "wpp_installed", "wpp_version",
            "latest_version", "domain", "panel_url", "panel_url_manual", "panel_login", "management_mode",
            "os_name", "arch", "tmp_free_mb", "vartmp_free_mb", "users_count",
            "traffic_today", "ports_json", "firewall_json", "cert_json", "snapshot_json",
            "drift_json", "tags", "notes", "last_seen",
        }
        clean = {k: v for k, v in fields.items() if k in allowed}
        if not clean:
            return
        for key, value in list(clean.items()):
            if key in self._JSON_SERVER_FIELDS and not isinstance(value, str):
                clean[key] = json.dumps(value, ensure_ascii=False)
            elif key in ("linked", "demo", "wpp_installed") and isinstance(value, bool):
                clean[key] = int(value)
        clean["updated_at"] = utc_now()
        assignments = ", ".join(f"{key}=?" for key in clean)
        self.execute(f"UPDATE servers SET {assignments} WHERE id=?", [*clean.values(), server_id])

    def delete_server(self, server_id: str) -> None:
        with self.transaction():
            for table in ("protocols", "users", "subscriptions", "nodes", "cascades", "backups", "update_history"):
                self.execute(f"DELETE FROM {table} WHERE server_id=?", (server_id,))
            self.execute("DELETE FROM secrets WHERE owner_id=?", (server_id,))
            self.execute("DELETE FROM servers WHERE id=?", (server_id,))

    # -- инвентаризация ----------------------------------------------------
    def protocols(self, server_id: str) -> list[dict]:
        return self.query("SELECT * FROM protocols WHERE server_id=? ORDER BY rowid", (server_id,))

    def protocol(self, protocol_id: str) -> dict | None:
        return self.one("SELECT * FROM protocols WHERE id=?", (protocol_id,))

    def upsert_protocol(self, row: dict) -> None:
        config = row.get("config", row.get("config_json", "{}"))
        if not isinstance(config, str):
            config = json.dumps(config, ensure_ascii=False)
        self.execute(
            """
            INSERT INTO protocols(id, server_id, code, name, enabled, port, transport, status, source, config_json, updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET code=excluded.code, name=excluded.name, enabled=excluded.enabled,
                port=excluded.port, transport=excluded.transport, status=excluded.status,
                source=excluded.source, config_json=excluded.config_json, updated_at=excluded.updated_at
            """,
            (
                row["id"], row["server_id"], row["code"], row["name"], int(bool(row.get("enabled"))),
                int(row.get("port", 443)), row.get("transport", "tcp"), row.get("status", "stopped"),
                row.get("source", "gui"), config, utc_now(),
            ),
        )

    def delete_protocol(self, protocol_id: str) -> None:
        self.execute("DELETE FROM protocols WHERE id=?", (protocol_id,))

    def users(self, server_id: str) -> list[dict]:
        return self.query("SELECT * FROM users WHERE server_id=? ORDER BY created_at, rowid", (server_id,))

    def user(self, user_id: str) -> dict | None:
        return self.one("SELECT * FROM users WHERE id=?", (user_id,))

    def upsert_user(self, row: dict) -> None:
        now = utc_now()
        self.execute(
            """
            INSERT INTO users(id, server_id, name, protocol_code, traffic_limit_gb, traffic_used_gb,
                status, source, link, conf, connection_id, subscription_id, expires_at, created_at, updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name, protocol_code=excluded.protocol_code,
                traffic_limit_gb=excluded.traffic_limit_gb, traffic_used_gb=excluded.traffic_used_gb,
                status=excluded.status, source=excluded.source, link=excluded.link, conf=excluded.conf,
                connection_id=excluded.connection_id, subscription_id=excluded.subscription_id,
                expires_at=excluded.expires_at, updated_at=excluded.updated_at
            """,
            (
                row["id"], row["server_id"], row["name"], row.get("protocol_code", "vless_xhttp"),
                float(row.get("traffic_limit_gb", 0)), float(row.get("traffic_used_gb", 0)),
                row.get("status", "active"), row.get("source", "gui"), row.get("link", ""),
                row.get("conf", ""), row.get("connection_id", ""), row.get("subscription_id", ""),
                row.get("expires_at", ""), row.get("created_at") or now, row.get("updated_at") or now,
            ),
        )

    def delete_user(self, user_id: str) -> None:
        self.execute("DELETE FROM users WHERE id=?", (user_id,))

    def subscriptions(self, server_id: str) -> list[dict]:
        return self.query("SELECT * FROM subscriptions WHERE server_id=? ORDER BY updated_at DESC", (server_id,))

    def subscription(self, sub_id: str) -> dict | None:
        return self.one("SELECT * FROM subscriptions WHERE id=?", (sub_id,))

    def upsert_subscription(self, row: dict) -> None:
        protocols = row.get("protocols", row.get("protocols_json", []))
        if not isinstance(protocols, str):
            protocols = json.dumps(protocols, ensure_ascii=False)
        self.execute(
            """
            INSERT INTO subscriptions(id, server_id, name, token, enabled, max_devices, device_count,
                traffic_used_gb, traffic_limit_gb, protocols_json, source, updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name, token=excluded.token, enabled=excluded.enabled,
                max_devices=excluded.max_devices, device_count=excluded.device_count,
                traffic_used_gb=excluded.traffic_used_gb, traffic_limit_gb=excluded.traffic_limit_gb,
                protocols_json=excluded.protocols_json, source=excluded.source, updated_at=excluded.updated_at
            """,
            (
                row["id"], row["server_id"], row["name"], row.get("token", ""), int(bool(row.get("enabled", True))),
                int(row.get("max_devices", 2)), int(row.get("device_count", 0)),
                float(row.get("traffic_used_gb", 0)), float(row.get("traffic_limit_gb", 0)),
                protocols, row.get("source", "gui"), utc_now(),
            ),
        )

    def delete_subscription(self, sub_id: str) -> None:
        self.execute("DELETE FROM subscriptions WHERE id=?", (sub_id,))

    def update_traffic(self, server_id: str, scan: dict) -> None:
        """Обновляет только счётчики трафика, не меняя остальную инвентаризацию."""
        now = utc_now()
        users = [row for row in (scan.get("users") or []) if isinstance(row, dict)]
        subscriptions = [row for row in (scan.get("subscriptions") or []) if isinstance(row, dict)]
        with self.transaction():
            for row in users:
                remote_id = row.get("id") or row.get("name") or "user"
                self.execute(
                    "UPDATE users SET traffic_used_gb=?, updated_at=? "
                    "WHERE server_id=? AND (id=? OR id=?)",
                    (
                        float(row.get("traffic_used_gb", 0) or 0), now, server_id,
                        f"{server_id}:imported:{remote_id}", str(remote_id),
                    ),
                )
            for row in subscriptions:
                remote_id = row.get("id") or row.get("name") or "sub"
                self.execute(
                    "UPDATE subscriptions SET traffic_used_gb=?, updated_at=? "
                    "WHERE server_id=? AND (id=? OR id=?)",
                    (
                        float(row.get("traffic_used_gb", 0) or 0), now, server_id,
                        f"{server_id}:imported:{remote_id}", str(remote_id),
                    ),
                )
            self.update_server(
                server_id,
                traffic_today=round(sum(float(row.get("traffic_used_gb", 0) or 0) for row in users), 2),
            )

    def nodes(self, server_id: str) -> list[dict]:
        return self.query("SELECT * FROM nodes WHERE server_id=? ORDER BY rowid", (server_id,))

    def upsert_node(self, row: dict) -> None:
        self.execute(
            """
            INSERT INTO nodes(id, server_id, name, domain, role, status, source, updated_at)
            VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name, domain=excluded.domain, role=excluded.role,
                status=excluded.status, source=excluded.source, updated_at=excluded.updated_at
            """,
            (
                row["id"], row["server_id"], row["name"], row.get("domain", ""), row.get("role", "output"),
                row.get("status", "connected"), row.get("source", "gui"), utc_now(),
            ),
        )

    def cascades(self, server_id: str) -> list[dict]:
        return self.query("SELECT * FROM cascades WHERE server_id=? ORDER BY rowid", (server_id,))

    def upsert_cascade(self, row: dict) -> None:
        config = row.get("config", row.get("config_json", {}))
        if not isinstance(config, str):
            config = json.dumps(config, ensure_ascii=False)
        self.execute(
            """
            INSERT INTO cascades(id, server_id, name, entry_server_id, entry_host, exit_host, protocol_code,
                status, route_exit_ip, last_check, source, config_json, updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name, entry_server_id=excluded.entry_server_id,
                entry_host=excluded.entry_host, exit_host=excluded.exit_host, protocol_code=excluded.protocol_code,
                status=excluded.status, route_exit_ip=excluded.route_exit_ip, last_check=excluded.last_check,
                source=excluded.source, config_json=excluded.config_json, updated_at=excluded.updated_at
            """,
            (
                row["id"], row["server_id"], row["name"], row.get("entry_server_id", ""),
                row.get("entry_host", ""), row.get("exit_host", ""), row.get("protocol_code", "awg20"),
                row.get("status", "configured"), row.get("route_exit_ip", ""), row.get("last_check", ""),
                row.get("source", "gui"), config, utc_now(),
            ),
        )

    def replace_imported_inventory(self, server_id: str, scan: dict) -> None:
        """Заменяет импортированные записи, сохраняя созданные в GUI."""
        now = utc_now()
        with self.transaction():
            for table in ("protocols", "users", "subscriptions", "nodes", "cascades"):
                self.execute(f"DELETE FROM {table} WHERE server_id=? AND source='imported'", (server_id,))
            for p in scan.get("protocols", []):
                remote_id = p.get("remote_id") or p.get("code") or "proto"
                self.upsert_protocol({
                    "id": f"{server_id}:imported:{remote_id}", "server_id": server_id,
                    "code": p.get("code", "vless_xhttp"), "name": p.get("name", p.get("code", "")),
                    "enabled": p.get("enabled", False), "port": p.get("port", 443),
                    "transport": p.get("transport", "tcp"), "status": p.get("status", "stopped"),
                    "source": "imported", "config": p.get("config", {}),
                })
            for u in scan.get("users", []):
                remote_id = u.get("id") or u.get("name") or "user"
                self.upsert_user({
                    "id": f"{server_id}:imported:{remote_id}", "server_id": server_id,
                    "name": u.get("name", "user"), "protocol_code": u.get("protocol_code", u.get("protocol", "vless_xhttp")),
                    "traffic_limit_gb": u.get("traffic_limit_gb", u.get("limit_gb", 0)),
                    "traffic_used_gb": u.get("traffic_used_gb", u.get("used_gb", 0)),
                    "status": u.get("status", "active"), "source": "imported",
                    "link": u.get("link", ""), "conf": u.get("conf", ""),
                    "connection_id": u.get("connection_id", ""), "subscription_id": u.get("subscription_id", ""),
                    "expires_at": u.get("expires_at", ""), "created_at": u.get("created_at") or now,
                    "updated_at": now,
                })
            for s in scan.get("subscriptions", []):
                remote_id = s.get("id") or s.get("name") or "sub"
                self.upsert_subscription({
                    "id": f"{server_id}:imported:{remote_id}", "server_id": server_id,
                    "name": s.get("name", "Подписка"), "token": s.get("token", ""),
                    "enabled": s.get("enabled", True), "max_devices": s.get("max_devices", 2),
                    "device_count": s.get("device_count", 0), "traffic_used_gb": s.get("traffic_used_gb", 0),
                    "traffic_limit_gb": s.get("traffic_limit_gb", 0),
                    "protocols": s.get("protocols", ["vless_xhttp", "hysteria2"]), "source": "imported",
                })
            for n in scan.get("nodes", []):
                remote_id = n.get("id") or n.get("name") or "node"
                self.upsert_node({
                    "id": f"{server_id}:imported:{remote_id}", "server_id": server_id,
                    "name": n.get("name", n.get("domain", "Нода")), "domain": n.get("domain", ""),
                    "role": n.get("role", "output"), "status": n.get("status", "connected"), "source": "imported",
                })
            for c in scan.get("cascades", []):
                remote_id = c.get("id") or c.get("name") or "cascade"
                self.upsert_cascade({
                    "id": f"{server_id}:imported:{remote_id}", "server_id": server_id,
                    "name": c.get("name", "Каскад"), "entry_server_id": c.get("entry_server_id", ""),
                    "entry_host": c.get("entry_host", ""), "exit_host": c.get("exit_host", ""),
                    "protocol_code": c.get("protocol_code", "awg20"), "status": c.get("status", "configured"),
                    "route_exit_ip": c.get("route_exit_ip", ""), "last_check": c.get("last_check", ""),
                    "source": "imported", "config": c.get("config", {}),
                })

    # -- журнал, обновления, бэкапы ---------------------------------------
    def add_log(self, action: str, result: str = "ok", details: str = "", *, server_id: str = "",
                server_name: str = "", level: str = "info") -> None:
        self.execute(
            "INSERT INTO logs(ts, server_id, server_name, action, result, details, level) VALUES(?,?,?,?,?,?,?)",
            (utc_now(), server_id or "", server_name or "", action, result, redact(details), level),
        )

    def logs(self, limit: int = 500) -> list[dict]:
        return self.query("SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,))

    def rotate_logs(self, max_days: int = 30, max_rows: int = 10000) -> int:
        from datetime import datetime, timedelta, timezone
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, max_days))).isoformat(timespec="seconds")
        cursor = self.execute("DELETE FROM logs WHERE ts < ?", (cutoff,))
        deleted = cursor.rowcount if cursor.rowcount and cursor.rowcount > 0 else 0
        cursor = self.execute(
            "DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT ?)", (max_rows,)
        )
        deleted += cursor.rowcount if cursor.rowcount and cursor.rowcount > 0 else 0
        return deleted

    def add_update_history(self, row: dict) -> None:
        self.execute(
            """
            INSERT INTO update_history(id, server_id, server_name, from_version, to_version, kind, status,
                backup_id, details, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                row["id"], row["server_id"], row.get("server_name", ""), row.get("from_version", ""),
                row.get("to_version", ""), row.get("kind", "update"), row.get("status", "done"),
                row.get("backup_id", ""), row.get("details", ""), row.get("created_at") or utc_now(),
            ),
        )

    def update_history(self, server_id: str | None = None) -> list[dict]:
        if server_id:
            return self.query("SELECT * FROM update_history WHERE server_id=? ORDER BY created_at DESC, rowid DESC", (server_id,))
        return self.query("SELECT * FROM update_history ORDER BY created_at DESC, rowid DESC")

    def add_backup(self, row: dict) -> None:
        self.execute(
            "INSERT INTO backups(id, server_id, server_name, path, size, kind, note, created_at) VALUES(?,?,?,?,?,?,?,?)",
            (
                row["id"], row["server_id"], row.get("server_name", ""), row["path"], int(row.get("size", 0)),
                row.get("kind", "manual"), row.get("note", ""), row.get("created_at") or utc_now(),
            ),
        )

    def backups(self, server_id: str | None = None) -> list[dict]:
        if server_id:
            return self.query("SELECT * FROM backups WHERE server_id=? ORDER BY created_at DESC", (server_id,))
        return self.query("SELECT * FROM backups ORDER BY created_at DESC")

    def backup(self, backup_id: str) -> dict | None:
        return self.one("SELECT * FROM backups WHERE id=?", (backup_id,))

    # -- ассистент ---------------------------------------------------------
    def assistant_messages(self, limit: int = 100) -> list[dict]:
        rows = self.query("SELECT * FROM assistant_messages ORDER BY id DESC LIMIT ?", (limit,))
        return list(reversed(rows))

    def add_assistant_message(self, role: str, content: str, plan: dict | None = None, server_id: str = "") -> int:
        cursor = self.execute(
            "INSERT INTO assistant_messages(role, content, plan_json, server_id, created_at) VALUES(?,?,?,?,?)",
            (role, content, json.dumps(plan, ensure_ascii=False) if plan else "", server_id or "", utc_now()),
        )
        return int(cursor.lastrowid)

    def clear_assistant(self) -> None:
        self.execute("DELETE FROM assistant_messages")

    # -- экспорт / импорт конфигурации ------------------------------------
    def export_config(self) -> dict:
        """Экспорт без секретов: пароли/ключи/токены в файл не попадают."""
        server_rows = [s for s in self.servers() if not s.get("demo")]
        servers = []
        for s in server_rows:
            # demo исключён из экспорта: старые профили 0.1.0 не должны
            # возвращать фиктивные серверы через импорт конфигурации.
            public = {k: v for k, v in s.items() if k not in ("snapshot_json", "demo")}
            servers.append(public)
        settings_keys = [
            "theme", "language", "profile_name", "ai_provider", "ai_base_url", "ai_model",
            "notifications_telegram", "telegram_chat", "log_retention_days", "release_cache",
        ]
        settings = {key: self.setting(key) for key in settings_keys if self.one("SELECT 1 AS x FROM settings WHERE key=?", (key,))}
        inventory = {}
        for s in server_rows:
            sid = s["id"]
            inventory[sid] = {
                "protocols": self.protocols(sid),
                "users": self.users(sid),
                "subscriptions": self.subscriptions(sid),
                "nodes": self.nodes(sid),
                "cascades": self.cascades(sid),
            }
        return {
            "format": "wpp-desktop-config",
            "version": 1,
            "exported_at": utc_now(),
            "secrets_included": False,
            "servers": servers,
            "inventory": inventory,
            "settings": settings,
            "backups": self.backups(),
            "update_history": self.update_history(),
        }

    def import_config(self, payload: dict, mode: str = "merge") -> dict:
        """Импорт конфигурации. Секреты не импортируются; их нужно ввести заново."""
        if not isinstance(payload, dict) or payload.get("format") != "wpp-desktop-config":
            raise ValueError("Файл не является конфигурацией WPP Desktop Manager")
        if payload.get("version") != 1:
            raise ValueError("Неподдерживаемая версия формата конфигурации")
        servers = payload.get("servers")
        if not isinstance(servers, list):
            raise ValueError("В конфигурации отсутствует список серверов")
        added = 0
        with self.transaction():
            for raw in servers:
                if not isinstance(raw, dict) or not raw.get("id") or not raw.get("host"):
                    continue
                if raw.get("demo"):
                    # Импорт из старой версии: демо-записи не восстанавливаем.
                    continue
                existing = self.server(raw["id"])
                if existing and mode == "merge":
                    continue
                if existing:
                    for table in ("protocols", "users", "subscriptions", "nodes", "cascades"):
                        self.execute(f"DELETE FROM {table} WHERE server_id=?", (raw["id"],))
                    # Старые доступы от заменяемого сервера не должны
                    # использоваться для нового хоста с тем же id.
                    self.execute("DELETE FROM secrets WHERE owner_id=?", (raw["id"],))
                    self.execute("DELETE FROM servers WHERE id=?", (raw["id"],))
                data = {k: v for k, v in raw.items() if k not in ("created_at", "updated_at", "demo")}
                data["linked"] = 1
                data["demo"] = 0
                self.insert_server(data)
                inv = (payload.get("inventory") or {}).get(raw["id"], {})
                for p in inv.get("protocols", []):
                    p = dict(p); p["server_id"] = raw["id"]; p["config"] = p.pop("config_json", "{}"); self.upsert_protocol(p)
                for u in inv.get("users", []):
                    u = dict(u); u["server_id"] = raw["id"]; self.upsert_user(u)
                for s in inv.get("subscriptions", []):
                    s = dict(s); s["server_id"] = raw["id"]; s["protocols"] = s.pop("protocols_json", "[]"); self.upsert_subscription(s)
                for n in inv.get("nodes", []):
                    n = dict(n); n["server_id"] = raw["id"]; self.upsert_node(n)
                for c in inv.get("cascades", []):
                    c = dict(c); c["server_id"] = raw["id"]; c["config"] = c.pop("config_json", "{}"); self.upsert_cascade(c)
                for h in payload.get("update_history", []):
                    if h.get("server_id") == raw["id"] and not self.one("SELECT 1 AS x FROM update_history WHERE id=?", (h.get("id"),)):
                        self.add_update_history(h)
                added += 1
            for key, value in (payload.get("settings") or {}).items():
                if key in {"theme", "language", "profile_name", "ai_provider", "ai_base_url", "ai_model", "notifications_telegram", "telegram_chat", "log_retention_days", "release_cache"}:
                    self.set_setting(key, value)
        return {"servers_imported": added, "credentials_required": True}
