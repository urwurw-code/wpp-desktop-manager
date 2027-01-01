from __future__ import annotations

import copy
import base64
import gzip
import hashlib
import hmac
import http.server
import json
import shutil
import subprocess
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest

from tests.factories import (
    TEST_PANEL_PASSWORD,
    TEST_PASSWORD,
    FakeSSHClient,
    connect_fixture_server,
    sample_scan,
)
from wpp_desktop import crypto
from wpp_desktop.ai import sanitize_llm_plan
from wpp_desktop.config import (
    install_command,
    normalize_tag,
    update_command,
    update_workaround_command,
)
from wpp_desktop.core import Core, OperationError, SafeGuardError, TmpSpaceError
from wpp_desktop.discovery import diff_snapshots, os_supported, parse_inventory, parse_remote_scan
from wpp_desktop.panel_api import build_remote_script, parse_remote_output
from wpp_desktop.security import (
    SecretStore,
    generate_password,
    redact,
    validate_email,
    validate_host,
    validate_tag,
)
from wpp_desktop.ssh import SSHClient, SSHConfig

ALL_ITEMS = ("protocols", "users", "subscriptions", "nodes", "cascades")


# ---------------------------------------------------------------------------
# Криптография и секреты
# ---------------------------------------------------------------------------

def test_aead_rfc8439_vector():
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    expected_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3f"
        "f4def08e4b7a9de576d26586cec64b6116"
    )
    expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    sealed = crypto.aead_encrypt(key, nonce, plaintext, aad)
    assert sealed == expected_ct + expected_tag
    assert crypto.aead_decrypt(key, nonce, sealed, aad) == plaintext
    with pytest.raises(ValueError):
        crypto.aead_decrypt(key, nonce, sealed[:-1] + bytes([sealed[-1] ^ 1]), aad)
    with pytest.raises(ValueError):
        crypto.aead_decrypt(key, nonce, sealed, aad + b"x")


def test_secret_store_and_master_password(ctx):
    core = ctx.core
    core.secrets.set("ssh_password", "srv-x", "Very-Secret-Password-123!")
    assert core.secrets.get("ssh_password", "srv-x") == "Very-Secret-Password-123!"
    raw = core.db.one("SELECT value FROM secrets WHERE name=? AND owner_id=?", ("ssh_password", "srv-x"))["value"]
    assert b"Very-Secret-Password-123!" not in bytes(raw)
    # Мастер-пароль перешифровывает секреты и блокирует новое хранилище.
    core.secrets.set_master_password("master-pass-42")
    assert core.secrets.has_master_password
    assert core.secrets.unlock("wrong-password") is False
    fresh = SecretStore(core.db, core.data_dir)
    assert fresh.has_master_password and not fresh.is_unlocked
    with pytest.raises(Exception):
        fresh.get("ssh_password", "srv-x")
    assert fresh.unlock("master-pass-42") is True
    assert fresh.get("ssh_password", "srv-x") == "Very-Secret-Password-123!"
    assert fresh.backend.startswith("PBKDF2")
    # Смена пароля и снятие защиты.
    fresh.set_master_password("new-master-77", "master-pass-42")
    assert fresh.unlock("new-master-77") is True
    fresh.set_master_password(None, "new-master-77")
    assert not fresh.has_master_password
    assert fresh.get("ssh_password", "srv-x") == "Very-Secret-Password-123!"
    raw = core.db.one("SELECT value FROM secrets WHERE name=? AND owner_id=?", ("ssh_password", "srv-x"))["value"]
    assert b"Very-Secret-Password-123!" not in bytes(raw)


def test_master_password_wrong_current_rejected(ctx):
    core = ctx.core
    core.secrets.set_master_password("first-master-1")
    with pytest.raises(Exception):
        core.secrets.set_master_password("second-master-2", "not-the-password")
    assert core.secrets.unlock("first-master-1") is True


def test_master_password_change_is_atomic(ctx, monkeypatch):
    core = ctx.core
    core.secrets.set("ssh_password", "srv-a", "one-secret")
    core.secrets.set("ssh_password", "srv-b", "two-secret")
    original_seal = core.secrets.seal
    calls = {"count": 0}

    def flaky_seal(value: str) -> bytes:
        calls["count"] += 1
        if calls["count"] == 2:
            raise RuntimeError("simulated seal failure")
        return original_seal(value)

    monkeypatch.setattr(core.secrets, "seal", flaky_seal)
    with pytest.raises(RuntimeError):
        core.secrets.set_master_password("master-pass-42")
    monkeypatch.setattr(core.secrets, "seal", original_seal)

    # Настройки, режим и первый уже перешифрованный секрет откатились.
    assert core.secrets.has_master_password is False
    assert core.secrets.is_unlocked is True
    assert core.db.setting("master_salt", None) is None
    assert core.db.setting("master_verifier", None) is None
    assert core.secrets.get("ssh_password", "srv-a") == "one-secret"
    assert core.secrets.get("ssh_password", "srv-b") == "two-secret"
    # Повторная попытка после сбоя проходит штатно.
    core.secrets.set_master_password("master-pass-42")
    assert core.secrets.has_master_password is True
    assert core.secrets.unlock("master-pass-42") is True
    assert core.secrets.get("ssh_password", "srv-a") == "one-secret"


def test_redaction_and_validation():
    text = "password=hunter2 token: abc123 Authorization: Bearer XYZ https://user:pass@host/x wpp-sub/ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
    cleaned = redact(text)
    for secret in ("hunter2", "abc123", "XYZ", "pass@", "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"):
        assert secret not in cleaned
    assert "***" in cleaned
    assert validate_email("admin@example.com") == "admin@example.com"
    assert validate_host("203.0.113.42") == "203.0.113.42"
    assert validate_host("Panel.Example.com") == "panel.example.com"
    with pytest.raises(Exception):
        validate_email("bad-email")
    with pytest.raises(Exception):
        validate_host("host; rm -rf /")
    with pytest.raises(Exception):
        validate_tag("v3.0.3; reboot")
    password = generate_password(24)
    assert len(password) == 24 and any(c.isupper() for c in password) and any(c.isdigit() for c in password)


# ---------------------------------------------------------------------------
# Приложение стартует без демо-данных; старые демо-записи вычищаются
# ---------------------------------------------------------------------------

def test_new_core_starts_empty(tmp_path):
    core = Core(tmp_path / "empty-profile")
    try:
        assert core.servers() == []
        assert core.db.backups() == []
    finally:
        core.db.close()


def test_frozen_windows_build_keeps_profile_next_to_exe(tmp_path, monkeypatch):
    import wpp_desktop.config as config
    legacy = tmp_path / "AppData" / "WPP Desktop Manager"
    legacy.mkdir(parents=True)
    (legacy / "wpp-desktop.db").write_bytes(b"legacy-profile")
    (legacy / "backups").mkdir()
    (legacy / "backups" / "old.tar.gz").write_bytes(b"backup")
    exe_dir = tmp_path / "portable"
    exe_dir.mkdir()
    exe = exe_dir / "WPP Desktop Manager.exe"
    exe.write_bytes(b"stub")
    monkeypatch.setattr(config.sys, "frozen", True, raising=False)
    monkeypatch.setattr(config.sys, "executable", str(exe))
    monkeypatch.setattr(config.sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData"))
    monkeypatch.delenv("WPP_DESKTOP_DATA", raising=False)

    assert config.app_data_dir() == exe_dir
    assert (exe_dir / "wpp-desktop.db").read_bytes() == b"legacy-profile"
    assert (exe_dir / "backups" / "old.tar.gz").is_file()
    # Профиль рядом с exe уже есть — миграция его не перезаписывает.
    (exe_dir / "wpp-desktop.db").write_bytes(b"current-profile")
    assert config.app_data_dir() == exe_dir
    assert (exe_dir / "wpp-desktop.db").read_bytes() == b"current-profile"


def test_frozen_windows_requires_writable_exe_directory_and_has_no_appdata_fallback(tmp_path, monkeypatch):
    import wpp_desktop.config as config

    exe_dir = tmp_path / "read-only-portable"
    exe_dir.mkdir()
    exe = exe_dir / "WPP Desktop Manager.exe"
    exe.write_bytes(b"stub")
    legacy = tmp_path / "AppData" / "WPP Desktop Manager"
    legacy.mkdir(parents=True)
    (legacy / "wpp-desktop.db").write_bytes(b"legacy-profile")
    monkeypatch.setattr(config.sys, "frozen", True, raising=False)
    monkeypatch.setattr(config.sys, "executable", str(exe))
    monkeypatch.setattr(config.sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData"))
    monkeypatch.delenv("WPP_DESKTOP_DATA", raising=False)
    monkeypatch.setattr(config, "_portable_writable", lambda path: False)

    with pytest.raises(config.ProfileDirectoryError) as info:
        config.app_data_dir()
    message = str(info.value)
    assert str(exe_dir) in message and "exe" in message and "записи" in message
    assert not (exe_dir / "wpp-desktop.db").exists()
    assert (legacy / "wpp-desktop.db").read_bytes() == b"legacy-profile"


def test_legacy_demo_rows_are_purged_on_startup(tmp_path):
    core = Core(tmp_path / "legacy-profile")
    demo_id = core.create_server(name="Демо", host="203.0.113.77", password="x")
    core.db.update_server(demo_id, demo=1)
    core.db.set_setting("demo_seeded", 1)
    core.db.add_log("Старый журнал демо", server_id=demo_id, server_name="Демо")
    backup_dir = core.data_dir / "backups" / demo_id
    backup_dir.mkdir(parents=True)
    (backup_dir / "old.tar.gz").write_bytes(b"x")
    keep_id = core.create_server(name="Живой", host="203.0.113.78", password="y")
    core.db.close()

    reopened = Core(tmp_path / "legacy-profile")
    try:
        assert reopened.server(demo_id) is None
        assert reopened.server(keep_id) is not None
        assert reopened.db.setting("demo_seeded", None) is None
        assert not reopened.secrets.has("ssh_password", demo_id)
        assert not (reopened.data_dir / "backups" / demo_id).exists()
        assert not any(row["server_id"] == demo_id for row in reopened.db.logs(100))
        assert any("демо-данные" in row["action"] for row in reopened.db.logs(100))
        # Живой сервер и его секрет не тронуты.
        assert reopened.server(keep_id)["linked"] == 1
        assert reopened.secrets.get("ssh_password", keep_id) == "y"
    finally:
        reopened.db.close()


def test_demo_crud_methods_are_gone_from_core(ctx):
    for name in (
        "configure_protocol", "toggle_protocol", "protocol_row", "create_user", "update_user",
        "delete_user", "delete_subscription",
        "subscription_url", "toggle_subscription", "restore_node", "unlink_node",
        "create_cascade", "check_cascade_route", "delete_cascade", "set_server_domain",
        "toggle_subscription",
    ):
        assert not hasattr(ctx.core, name), name
    import importlib.util
    assert importlib.util.find_spec("wpp_desktop.seed") is None
    # Реальные операции панели WPP существуют и используют её API по SSH.
    for name in (
        "panel_state", "panel_links", "save_connection", "toggle_connection", "delete_connection",
        "create_subscription", "update_subscription", "subscription_action",
        "create_direct_account", "delete_direct_account", "add_node", "delete_node",
    ):
        assert callable(getattr(ctx.core, name)), name


# ---------------------------------------------------------------------------
# Парсинг инвентаризации и дрейф
# ---------------------------------------------------------------------------

def test_parse_inventory_keeps_secrets_out():
    files = {
        "/etc/web-proxy-panel/connections.json": json.dumps({"schema": 1, "connections": [
            {"id": "vless-direct", "name": "VLESS XHTTP", "protocol": "vless", "enabled": True,
             "config": {"route": "direct", "port": 443, "advanced": {"secret": "SHOULD_NOT_IMPORT"}}},
            {"id": "hysteria-primary", "name": "Hysteria2", "protocol": "hysteria", "config": {"port": 8443, "transport": "udp"}},
            {"id": "awg20-primary", "name": "AmneziaWG 2.0", "protocol": "awg20", "config": {"port": 52000}},
        ]}),
        "/etc/web-proxy-panel/users.json": json.dumps({"users": [
            {"id": "u1", "name": "alice", "protocol": "vless", "enabled": True, "traffic_limit_bytes": 50 * 1024 ** 3,
             "secret": "UUID-SECRET", "connection_id": "vless-direct", "subscription_id": "s1"},
            {"id": "u2", "name": "bob", "protocol": "awg20", "disabled": True},
        ], "subscriptions": [
            {"id": "s1", "name": "Team", "enabled": True, "max_devices": 3, "token": "SUB-SECRET",
             "connections": [{"id": "vless-direct", "protocol": "vless"}],
             "devices": [{"revoked": False}, {"revoked": True}], "profile_ids": ["u1"]},
        ]}),
        "/var/lib/tproxy-panel/nodes.json": json.dumps([
            {"id": "n1", "url": "https://node.example.com", "token": "NODE-SECRET-TOKEN", "name": "Node 1", "country_name": "Finland", "enabled": True},
        ]),
        "/var/lib/tproxy-panel/data.json": json.dumps({"admin": {"user": "admin", "hash": "x"}, "panel": {"domain": "panel.example.com"}}),
    }
    inv = parse_inventory(files)
    blob = json.dumps(inv, ensure_ascii=False)
    for secret in ("SHOULD_NOT_IMPORT", "UUID-SECRET", "SUB-SECRET", "NODE-SECRET-TOKEN"):
        assert secret not in blob
    assert inv["domain"] == "panel.example.com"
    protocols = {p["code"]: p for p in inv["protocols"]}
    assert set(protocols) >= {"vless_xhttp", "hysteria2", "awg20"}
    assert protocols["hysteria2"]["port"] == 8443 and protocols["hysteria2"]["transport"] == "udp"
    users = {u["name"]: u for u in inv["users"]}
    assert users["alice"]["traffic_limit_gb"] == 50.0 and users["alice"]["subscription_id"] == "s1"
    assert users["bob"]["status"] == "disabled"
    assert inv["subscriptions"][0]["max_devices"] == 3 and inv["subscriptions"][0]["device_count"] == 1
    assert inv["subscriptions"][0]["token"] == ""
    assert inv["nodes"][0]["domain"] == "node.example.com"


def test_parse_inventory_maps_wpp_traffic_counters():
    gib = 1024 ** 3
    files = {
        "/etc/web-proxy-panel/users.json": json.dumps({
            "users": [
                {"id": "u-direct", "name": "direct", "protocol": "vless", "enabled": True,
                 "traffic_limit_bytes": 50 * gib, "secret": "UUID-SECRET"},
                {"id": "u-sub-a", "name": "sub-a", "protocol": "vless", "enabled": True,
                 "subscription_id": "sub-team", "traffic_limit_bytes": 10 * gib},
                {"id": "u-sub-b", "name": "sub-b", "protocol": "hysteria", "enabled": True,
                 "subscription_id": "sub-team"},
                {"id": "u-off", "name": "disabled", "protocol": "awg20", "disabled": True},
            ],
            "subscriptions": [
                {"id": "sub-team", "name": "Team", "enabled": True, "max_devices": 3,
                 "profile_ids": ["u-sub-a", "u-sub-b"], "traffic_limit_bytes": 20 * gib,
                 "devices": [{"revoked": False}, {"revoked": True}]},
                {"id": "sub-guest", "name": "Guest", "enabled": True, "profile_ids": ["u-missing"],
                 "traffic_used_gb": 7.5, "devices": []},
            ],
        }),
        "/var/lib/tproxy-panel/traffic.json": json.dumps({
            "u-direct": {"up": 2 * gib, "down": int(3.5 * gib), "protocol": "vless"},
            "u-sub-a": {"up": 1 * gib, "down": 2 * gib, "protocol": "vless"},
            "u-sub-b": {"up": 0, "down": 512 * 1024 ** 2, "protocol": "hysteria"},
            "stale-profile": {"up": 100 * gib, "down": 0, "protocol": "vless"},
        }),
    }
    inv = parse_inventory(files)
    assert "UUID-SECRET" not in json.dumps(inv, ensure_ascii=False)
    users = {user["name"]: user for user in inv["users"]}
    assert users["direct"]["traffic_used_gb"] == 5.5
    assert users["direct"]["traffic_limit_gb"] == 50.0
    assert users["sub-a"]["traffic_used_gb"] == 3.0
    assert users["sub-a"]["traffic_limit_gb"] == 10.0
    assert users["sub-b"]["traffic_used_gb"] == 0.5
    assert users["disabled"]["traffic_used_gb"] == 0.0
    subscriptions = {sub["name"]: sub for sub in inv["subscriptions"]}
    assert subscriptions["Team"]["traffic_used_gb"] == 3.5
    assert subscriptions["Team"]["traffic_limit_gb"] == 20.0
    assert subscriptions["Team"]["device_count"] == 1
    assert subscriptions["Guest"]["traffic_used_gb"] == 7.5


def test_scan_uses_panel_domain_and_path_from_systemd_env():
    files = {
        "/etc/systemd/system/tproxy-panel.service": (
            "Environment=WEBPROXY_DOMAIN=panel.example.com\n"
            "Environment=WEBPROXY_PANEL_PATH=/panel-test\n"
        ),
        "/etc/systemd/system/caddy.service.d/tproxy.conf": "Environment=TPROXY_HOSTNAME=panel.example.com\n",
        "/etc/web-proxy-panel/connections.json": json.dumps({"connections": []}),
        "/etc/web-proxy-panel/users.json": json.dumps({"users": [], "subscriptions": []}),
    }
    inv = parse_inventory(files)
    assert inv["domain"] == "panel.example.com"
    assert inv["panel_host"] == "panel.example.com"
    assert inv["panel_path"] == "/panel-test"

    outputs = {
        "ssh": "hostname=panel01\nuser=root\nuid=0\narch=x86_64\nkernel=Linux 6.8\n",
        "os": "os_id=ubuntu\nos_name=Ubuntu 24.04 LTS\nos_version_id=24.04\ntools=curl git python3\n",
        "wpp": "installed=1\nversion=3.0.3\n",
        "services": "", "firewall": "", "disk": "",
    }
    scan = parse_remote_scan("203.0.113.9", outputs, files)
    assert scan["domain"] == "panel.example.com"
    assert scan["panel_url"] == "https://panel.example.com/panel-test"

    # IP-режим: domain остаётся пустым, но ссылка ведёт на IP с путём панели.
    ip_files = {
        **files,
        "/etc/systemd/system/tproxy-panel.service": (
            'Environment="WEBPROXY_DOMAIN=203.0.113.9" "WEBPROXY_PANEL_PATH=/panel-ip"\n'
        ),
        "/etc/systemd/system/caddy.service.d/tproxy.conf": "",
    }
    ip_scan = parse_remote_scan("203.0.113.9", outputs, ip_files)
    assert ip_scan["domain"] == ""
    assert ip_scan["panel_url"] == "https://203.0.113.9/panel-ip"


def test_diff_snapshots_versions_protocols_users():
    old = sample_scan()
    new = sample_scan(extra_drift=True)
    drift = diff_snapshots(old, new)
    assert any(d["kind"] == "protocol_changed" and "Mieru" in d["title"] for d in drift)
    assert any(d["kind"] == "user_added" and "external-admin" in d["title"] for d in drift)
    old2 = copy.deepcopy(old)
    old2["wpp_version"] = "v3.0.2"
    old2["domain"] = "old.example.com"
    drift2 = diff_snapshots(old2, old)
    assert any(d["kind"] == "version" for d in drift2)
    assert any(d["kind"] == "domain" for d in drift2)
    assert os_supported("ubuntu", "22.04") and os_supported("debian", "12") and not os_supported("ubuntu", "20.04")


# ---------------------------------------------------------------------------
# Безопасность подключения существующего VPS
# ---------------------------------------------------------------------------

def test_connect_existing_imports_by_ssh_and_respects_readonly(ctx):
    core = ctx.core
    scan = sample_scan()
    sid = core.connect_existing(
        {"name": "Существующий", "host": "203.0.113.42", "password": TEST_PASSWORD},
        scan, management_mode="monitor", import_items=ALL_ITEMS,
    )
    server = core.server(sid)
    assert server["kind"] == "existing" and server["management_mode"] == "readonly"
    assert server["wpp_version"] == "v2.9.1"
    assert len(core.db.protocols(sid)) == len(scan["protocols"])
    assert len(core.db.users(sid)) == len(scan["users"])
    assert len(core.db.subscriptions(sid)) == 2 and len(core.db.nodes(sid)) == 1
    assert len(core.db.cascades(sid)) == 1
    # install.sh не запускался: истории установки нет, бэкапов нет.
    assert not any(h["kind"] == "install" for h in core.db.update_history(sid))
    assert core.db.backups() == []
    with pytest.raises(SafeGuardError):
        core.install_panel(sid, target="panel.example.com", email="a@example.com", admin_user="admin",
                           admin_password=TEST_PANEL_PASSWORD, allow_reinstall=True)
    with pytest.raises(SafeGuardError):
        core.update_panel(sid, core.latest_stable())
    with pytest.raises(SafeGuardError):
        core.remove_panel(sid)
    assert core.db.backups() == []
    # Повторный адрес не добавляется.
    with pytest.raises(OperationError) as info:
        core.connect_existing({"name": "dup", "host": "203.0.113.42", "password": TEST_PASSWORD}, scan)
    assert info.value.code == "duplicate"
    # Отвязка локальная и восстанавливаемая.
    core.unlink_server_local(sid)
    assert core.server(sid)["linked"] == 0
    core.relink_server_local(sid)
    assert core.server(sid)["linked"] == 1


def test_connect_existing_can_skip_import_items(ctx):
    core = ctx.core
    sid = core.connect_existing(
        {"name": "Только мониторинг", "host": "203.0.113.43", "password": TEST_PASSWORD},
        sample_scan("203.0.113.43"), management_mode="manage", import_items=(),
    )
    assert core.db.protocols(sid) == [] and core.db.users(sid) == []
    assert core.server(sid)["snapshot"]["wpp_version"] == "v2.9.1"
    # Синхронизация дрейфа подтягивает снимок в инвентаризацию.
    assert core.synchronize_server(sid) == 0
    assert len(core.db.protocols(sid)) == len(sample_scan("203.0.113.43")["protocols"])


def test_scan_server_tracks_drift_and_keeps_inventory_until_sync(ctx, monkeypatch):
    core = ctx.core
    sid = connect_fixture_server(core)
    before_users = len(core.db.users(sid))
    old = sample_scan()
    drifted = sample_scan(extra_drift=True)
    assert [u["name"] for u in old["users"]] == ["alex", "maria", "dev-team", "test"]
    monkeypatch.setattr("wpp_desktop.core.live_scan", lambda *args, **kwargs: copy.deepcopy(drifted))
    fake = FakeSSHClient()
    core.ssh_client_factory = lambda cfg: fake

    scan = core.scan_server(sid)
    drift = core.apply_scan(sid, scan, import_data=False)
    assert any(d["kind"] == "protocol_changed" and "Mieru" in d["title"] for d in drift)
    assert any(d["kind"] == "user_added" for d in drift)
    server = core.server(sid)
    assert server["drift"] and server["snapshot"]["users"][-1]["name"] == "external-admin"
    # Локальная инвентаризация не изменилась до явной синхронизации.
    assert len(core.db.users(sid)) == before_users
    mieru = next(p for p in core.db.protocols(sid) if p["code"] == "mieru")
    assert not mieru["enabled"]

    count = core.synchronize_server(sid)
    assert count == len(drift)
    assert core.server(sid)["drift"] == []
    assert len(core.db.users(sid)) == before_users + 1
    mieru = next(p for p in core.db.protocols(sid) if p["code"] == "mieru")
    assert mieru["enabled"]

    # Повторное сканирование без изменений не создаёт дрейф; импорт сбрасывает его.
    same = core.apply_scan(sid, copy.deepcopy(drifted), import_data=False)
    assert same == []
    changed = core.apply_scan(sid, copy.deepcopy(old), import_data=True, first=True)
    assert changed == [] and len(core.db.users(sid)) == before_users


def test_rescan_refreshes_traffic_without_reimporting_inventory(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    scan = sample_scan()
    traffic = {"alex": 100.25, "maria": 50.5, "dev-team": 0.0, "test": 7.75}
    for user in scan["users"]:
        user["traffic_used_gb"] = traffic[user["name"]]
    scan["subscriptions"][0]["traffic_used_gb"] = 321.5
    users_before = len(core.db.users(sid))
    protocols_before = [(row["id"], row["enabled"]) for row in core.db.protocols(sid)]

    core.apply_scan(sid, scan, import_data=False)

    assert len(core.db.users(sid)) == users_before
    assert [(row["id"], row["enabled"]) for row in core.db.protocols(sid)] == protocols_before
    users = {row["name"]: row for row in core.db.users(sid)}
    for name, expected in traffic.items():
        assert users[name]["traffic_used_gb"] == expected
    subscriptions = {row["name"]: row for row in core.db.subscriptions(sid)}
    assert subscriptions["Команда"]["traffic_used_gb"] == 321.5
    assert core.server(sid)["traffic_today"] == round(sum(traffic.values()), 2)


def test_test_connection_and_scan_with_fields_use_injected_client(ctx):
    core = ctx.core
    fake = FakeSSHClient()
    core.ssh_client_factory = lambda cfg: fake
    result = core.test_connection({"host": "203.0.113.50", "ssh_port": 22, "ssh_user": "root",
                                   "auth_type": "password", "password": TEST_PASSWORD})
    assert result["ok"] is True
    assert any(c["id"] == "ssh" and c["status"] == "ok" for c in result["checks"])
    assert fake.calls[0]["command"].startswith("printf 'WPP_SSH_OK")
    with pytest.raises(OperationError):
        core.test_connection({"host": "bad host; rm -rf /", "password": "x"})


# ---------------------------------------------------------------------------
# Бэкапы, обновление, откат, /tmp-обход, удаление, переустановка
# ---------------------------------------------------------------------------

def test_backup_is_gzip_and_can_be_exported(ctx, tmp_path):
    core = ctx.core
    sid = connect_fixture_server(core)
    fake = FakeSSHClient(backup_payload=b"backup-body")
    core.ssh_client_factory = lambda cfg: fake
    backup = core.create_backup(sid, kind="manual")
    path = Path(backup["path"])
    assert path.suffix == ".gz" and path.name.endswith(".tar.gz")
    assert gzip.decompress(path.read_bytes()) == b"backup-body"
    assert backup["size"] == path.stat().st_size
    dest = tmp_path / "exported.tar.gz"
    saved = core.export_backup(backup["id"], dest)
    assert dest.is_file() and Path(saved) == dest
    with pytest.raises(OperationError):
        core.export_backup("missing", tmp_path / "x.tar.gz")


def test_full_backup_transfers_profile_secrets_and_local_backups(tmp_path):
    source = Core(tmp_path / "source")
    target = None
    try:
        sid = connect_fixture_server(source)
        source.secrets.set("ai_api_key", "app", "sk-full-backup-secret")
        source.secrets.set("telegram_token", "app", "123456:telegram-secret")
        source.secrets.set("panel_password", sid, "panel-secret-full")
        source.db.set_setting("profile_name", "Перенос")
        source.db.set_setting("theme", "light")
        source.db.set_setting("language", "en")
        source.db.set_setting("notifications_telegram", True)
        source.db.set_setting("telegram_chat", "123456")
        source.db.add_assistant_message("user", "Переносимый чат")
        source.db.add_assistant_message("assistant", "Ответ из старого профиля")
        source.log("Контрольная запись", details="Для проверки переноса")
        source.ssh_client_factory = lambda cfg: FakeSSHClient(backup_payload=b"local-backup-body")
        local_backup = source.create_backup(sid, kind="manual")
        (source.data_dir / "known_hosts").write_text(
            "source.example.com ssh-ed25519 AAAASOURCEKEY\n", encoding="utf-8"
        )
        source_counts = {
            "protocols": len(source.db.protocols(sid)),
            "users": len(source.db.users(sid)),
            "subscriptions": len(source.db.subscriptions(sid)),
            "nodes": len(source.db.nodes(sid)),
            "cascades": len(source.db.cascades(sid)),
        }
        source_server = source.server(sid)
        destination = tmp_path / "exports" / "profile.wppbackup"
        created = source.create_full_backup(destination, "backup-pass-1234")
        assert created["servers"] == 1
        assert created["secrets"] == 4
        assert created["backup_files"] == 1
        assert created["path"] == str(destination.resolve())
        raw = destination.read_bytes()
        for value in (
            TEST_PASSWORD, "sk-full-backup-secret", "123456:telegram-secret",
            "panel-secret-full", "local-backup-body", "Переносимый чат",
        ):
            assert value.encode("utf-8") not in raw

        source.db.close()
        shutil.rmtree(source.data_dir)
        assert not Path(local_backup["path"]).exists()

        target = Core(tmp_path / "target")
        target.db.set_setting("profile_name", "Старое имя")
        target.secrets.set("ai_api_key", "app", "old-target-key")
        target.db.add_log("Старый журнал")
        target.db.add_assistant_message("user", "Старый чат")
        (target.data_dir / "known_hosts").write_text(
            "target.example.com ssh-rsa AAAAOLDKEY\n", encoding="utf-8"
        )

        restored = target.restore_full_backup(destination, "backup-pass-1234")
        assert restored["servers"] == 1 and restored["secrets"] == 4
        assert restored["backup_files"] == 1
        assert restored["source_had_master_password"] is False

        server = target.server(sid)
        assert server["name"] == source_server["name"]
        assert server["host"] == source_server["host"]
        for table, expected in source_counts.items():
            assert len(getattr(target.db, table)(sid)) == expected

        assert target.secrets.get("ssh_password", sid) == TEST_PASSWORD
        assert target.secrets.get("ai_api_key", "app") == "sk-full-backup-secret"
        assert target.secrets.get("telegram_token", "app") == "123456:telegram-secret"
        assert target.secrets.get("panel_password", sid) == "panel-secret-full"
        assert target.secrets.has_master_password is False
        assert target.setting("profile_name") == "Перенос"
        assert target.setting("theme") == "light" and target.setting("language") == "en"
        assert target.setting("notifications_telegram") is True

        logs = target.db.logs(1000)
        actions = [row["action"] for row in logs]
        assert "Контрольная запись" in actions
        assert any("Профиль восстановлен из полной копии" in action for action in actions)
        assert "Старый журнал" not in actions
        messages = [row["content"] for row in target.db.assistant_messages()]
        assert messages == ["Переносимый чат", "Ответ из старого профиля"]

        backup_rows = target.db.backups()
        assert len(backup_rows) == 1 and backup_rows[0]["id"] == local_backup["id"]
        restored_path = Path(backup_rows[0]["path"])
        assert restored_path.is_file()
        assert gzip.decompress(restored_path.read_bytes()) == b"local-backup-body"
        assert target.data_dir.resolve() in restored_path.resolve().parents
        assert restored_path.name == Path(local_backup["path"]).name
        assert str(restored_path) != str(Path(local_backup["path"]))

        known_hosts = (target.data_dir / "known_hosts").read_text(encoding="utf-8")
        assert "source.example.com ssh-ed25519 AAAASOURCEKEY" in known_hosts
        assert "target.example.com ssh-rsa AAAAOLDKEY" in known_hosts

        raw_secret = target.db.one(
            "SELECT value FROM secrets WHERE name=? AND owner_id=?",
            ("ssh_password", sid),
        )["value"]
        assert TEST_PASSWORD.encode("utf-8") not in bytes(raw_secret)
        assert bytes(raw_secret)[:1] == b"S"

        profile_dir = target.data_dir
        target.db.close()
        target = Core(profile_dir)
        assert target.secrets.get("ai_api_key", "app") == "sk-full-backup-secret"
        assert target.secrets.get("ssh_password", sid) == TEST_PASSWORD
        assert target.server(sid)["name"] == source_server["name"]
    finally:
        if target is not None:
            target.db.close()
        try:
            source.db.close()
        except Exception:
            pass


def test_full_backup_rejects_bad_password_damage_and_nonempty_target(tmp_path):
    source = Core(tmp_path / "source")
    locked = None
    target = None
    try:
        connect_fixture_server(source)
        source.secrets.set("ai_api_key", "app", "secret-for-validation")
        destination = tmp_path / "profile.wppbackup"
        with pytest.raises(OperationError) as info:
            source.create_full_backup(destination, "short")
        assert info.value.code == "validation" and not destination.exists()
        with pytest.raises(OperationError) as info:
            source.create_full_backup(source.data_dir / "backups" / "inside.wppbackup", "backup-pass-1234")
        assert info.value.code == "validation"
        assert not (source.data_dir / "backups" / "inside.wppbackup").exists()
        source.create_full_backup(destination, "backup-pass-1234")
        valid = destination.read_bytes()

        target = Core(tmp_path / "target")
        with pytest.raises(OperationError) as info:
            target.restore_full_backup(destination, "wrong-password")
        assert info.value.code == "decrypt_failed" and target.servers() == []
        with pytest.raises(OperationError) as info:
            target.restore_full_backup(destination, "")
        assert info.value.code == "validation" and target.servers() == []

        truncated = tmp_path / "truncated.wppbackup"
        truncated.write_bytes(valid[:-12])
        with pytest.raises(OperationError) as info:
            target.restore_full_backup(truncated, "backup-pass-1234")
        assert info.value.code == "decrypt_failed" and target.servers() == []

        damaged = tmp_path / "damaged.wppbackup"
        broken = bytearray(valid)
        broken[-1] ^= 0x40
        damaged.write_bytes(bytes(broken))
        with pytest.raises(OperationError) as info:
            target.restore_full_backup(damaged, "backup-pass-1234")
        assert info.value.code == "decrypt_failed" and target.servers() == []

        not_backup = tmp_path / "not-a-backup.wppbackup"
        not_backup.write_bytes(b"not a backup file")
        with pytest.raises(OperationError) as info:
            target.restore_full_backup(not_backup, "backup-pass-1234")
        assert info.value.code == "invalid_format" and target.servers() == []

        existing_id = connect_fixture_server(target, name="Существующий", host="203.0.113.43")
        with pytest.raises(OperationError) as info:
            target.restore_full_backup(destination, "backup-pass-1234")
        assert info.value.code == "not_empty"
        assert target.server(existing_id)["host"] == "203.0.113.43"
        assert target.secrets.get("ssh_password", existing_id) == TEST_PASSWORD

        locked = Core(tmp_path / "locked-target")
        locked.secrets.set("ssh_password", "srv-locked", "locked-secret")
        locked.secrets.set_master_password("target-master-1234")
        with pytest.raises(OperationError) as info:
            locked.restore_full_backup(destination, "backup-pass-1234")
        assert info.value.code == "master_password_set"
        assert locked.servers() == [] and locked.secrets.has_master_password is True
    finally:
        if target is not None:
            target.db.close()
        if locked is not None:
            locked.db.close()
        source.db.close()


def test_full_backup_can_be_saved_next_to_profile_and_uses_local_temp(tmp_path):
    source = Core(tmp_path / "profile")
    target = None
    try:
        sid = connect_fixture_server(source)
        source.secrets.set("ai_api_key", "app", "next-to-exe-secret")
        destination = source.data_dir / "wpp-full-backup.wppbackup"
        created = source.create_full_backup(destination, "backup-pass-1234")
        assert destination.is_file()
        assert created["path"] == str(destination.resolve())
        work_dir = source.data_dir / ".tmp"
        assert work_dir.is_dir() and list(work_dir.iterdir()) == []

        target = Core(tmp_path / "target")
        target.restore_full_backup(destination, "backup-pass-1234")
        assert target.server(sid)["host"] == "203.0.113.42"
        assert target.secrets.get("ai_api_key", "app") == "next-to-exe-secret"
        target_work_dir = target.data_dir / ".tmp"
        assert target_work_dir.is_dir() and list(target_work_dir.iterdir()) == []
    finally:
        if target is not None:
            target.db.close()
        try:
            source.db.close()
        except Exception:
            pass


def test_full_backup_transfers_ssh_keys_without_source_master_password(tmp_path):
    source = Core(tmp_path / "source")
    target = None
    key_source = tmp_path / "outside-keys" / "id_ed25519"
    key_source.parent.mkdir(parents=True)
    key_content = "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEYMATERIAL\n-----END OPENSSH PRIVATE KEY-----\n"
    key_source.write_text(key_content, encoding="utf-8")
    try:
        sid = connect_fixture_server(source)
        server = source.server(sid)
        source.update_server_record(
            sid, name=server["name"], host=server["host"], ssh_port=server["ssh_port"],
            ssh_user=server["ssh_user"], auth_type="key", key_path=str(key_source),
            passphrase="key-passphrase-123", management_mode="manage",
        )
        source.secrets.set("ai_api_key", "app", "sk-key-profile")
        source.secrets.set_master_password("source-master-1234")
        source.secrets._password_key = None
        with pytest.raises(OperationError) as info:
            source.create_full_backup(tmp_path / "locked.wppbackup", "backup-pass-1234")
        assert info.value.code == "locked"
        assert source.secrets.verify_password("source-master-1234")

        missing_key = tmp_path / "id_ed25519.missing"
        key_source.rename(missing_key)
        with pytest.raises(OperationError) as info:
            source.create_full_backup(tmp_path / "missing.wppbackup", "backup-pass-1234")
        assert info.value.code == "missing_ssh_key"
        assert not (tmp_path / "missing.wppbackup").exists()
        missing_key.rename(key_source)

        destination = tmp_path / "with-key.wppbackup"
        created = source.create_full_backup(destination, "backup-pass-1234")
        assert created["source_had_master_password"] is True and created["ssh_keys"] == 1
        assert key_content.encode("utf-8") not in destination.read_bytes()

        source.db.close()
        shutil.rmtree(source.data_dir)
        key_source.unlink()

        target = Core(tmp_path / "target")
        restored = target.restore_full_backup(destination, "backup-pass-1234")
        assert restored["source_had_master_password"] is True
        assert restored["ssh_keys"] == 1
        assert target.secrets.has_master_password is False
        restored_server = target.server(sid)
        assert restored_server["auth_type"] == "key"
        restored_key = Path(restored_server["key_path"])
        assert restored_key.is_file()
        assert target.data_dir.resolve() in restored_key.resolve().parents
        assert restored_key.read_text(encoding="utf-8") == key_content
        assert target.secrets.get("ssh_key_passphrase", sid) == "key-passphrase-123"
        assert target.secrets.get("ai_api_key", "app") == "sk-key-profile"
    finally:
        if target is not None:
            target.db.close()
        try:
            source.db.close()
        except Exception:
            pass


def test_full_backup_restore_rolls_back_on_secret_encryption_failure(tmp_path, monkeypatch):
    source = Core(tmp_path / "source")
    target = None
    try:
        sid = connect_fixture_server(source)
        source.secrets.set("ai_api_key", "app", "sk-rollback-profile")
        source.ssh_client_factory = lambda cfg: FakeSSHClient(backup_payload=b"rollback-local-backup")
        source.create_backup(sid, kind="manual")
        destination = tmp_path / "rollback.wppbackup"
        source.create_full_backup(destination, "backup-pass-1234")
        source.db.close()

        target = Core(tmp_path / "target")
        target.db.set_setting("profile_name", "Не менять")
        target.db.add_log("Старый журнал")
        target.secrets.set("ai_api_key", "app", "old-target-key")
        original_set = target.secrets.set
        calls = {"count": 0}

        def failing_set(name, owner_id, value):
            calls["count"] += 1
            if calls["count"] == 2:
                raise RuntimeError("simulated secret encryption failure")
            return original_set(name, owner_id, value)

        monkeypatch.setattr(target.secrets, "set", failing_set)
        with pytest.raises(OperationError) as info:
            target.restore_full_backup(destination, "backup-pass-1234")
        assert info.value.code == "restore_failed"
        assert target.servers() == []
        assert target.db.backups() == []
        assert target.setting("profile_name") == "Не менять"
        assert target.secrets.get("ai_api_key", "app") == "old-target-key"
        assert any("Старый журнал" in row["action"] for row in target.db.logs(100))
        assert list((target.data_dir / "backups").rglob("*.tar.gz")) == []
    finally:
        if target is not None:
            target.db.close()
        try:
            source.db.close()
        except Exception:
            pass


@pytest.mark.parametrize("plain,expected", [
    ("NO_WPP_DATA\n", "не найдены каталоги"),
    ("bm90LWd6aXA=\n", "повреждённый архив"),
])
def test_backup_rejects_missing_or_corrupt_archives(ctx, plain, expected):
    core = ctx.core
    sid = connect_fixture_server(core)
    before = core.db.backups(sid)
    core.ssh_client_factory = lambda cfg: FakeSSHClient(backup_plain_output=plain)
    with pytest.raises(OperationError) as info:
        core.create_backup(sid, kind="manual")
    assert info.value.code == "backup_failed"
    assert expected in str(info.value)
    assert core.db.backups(sid) == before
    # В хранилище не осталось файла от неудачной попытки.
    assert list((core.data_dir / "backups" / sid).glob("*.tar.gz")) == []


def test_failed_backup_aborts_destructive_operations(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    core.ssh_client_factory = lambda cfg: FakeSSHClient(fail_backup=True)
    before = core.db.backups(sid)
    with pytest.raises(OperationError):
        core.update_panel(sid, "v3.0.3")
    assert core.server(sid)["wpp_version"] == "v2.9.1"
    assert core.db.backups(sid) == before
    with pytest.raises(OperationError):
        core.remove_panel(sid)
    assert core.server(sid)["wpp_installed"] == 1
    with pytest.raises(OperationError):
        core.install_panel(sid, tag="v3.0.3", target="panel.new.example.com",
                           email="admin@example.com", admin_user="admin",
                           admin_password=TEST_PANEL_PASSWORD, allow_reinstall=True)
    assert core.server(sid)["wpp_version"] == "v2.9.1"
    assert core.db.backups(sid) == before


def test_existing_server_cannot_be_reinstalled_without_flag(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    before = core.db.backups(sid)
    with pytest.raises(SafeGuardError):
        core.install_panel(sid, target="panel.example.com", email="a@example.com",
                           admin_user="admin", admin_password=TEST_PANEL_PASSWORD)
    assert core.db.backups(sid) == before


def test_update_creates_backup_and_rollback(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    fake = FakeSSHClient()
    core.ssh_client_factory = lambda cfg: fake
    before = len(core.db.backups(sid))
    result = core.update_panel(sid, "v3.0.3")
    assert result["status"] == "done" and result["from_version"] == "v2.9.1"
    assert core.server(sid)["wpp_version"] == "v3.0.3"
    assert len(core.db.backups(sid)) == before + 1
    history = core.db.update_history(sid)
    assert history[0]["kind"] == "update" and history[0]["status"] == "done" and history[0]["backup_id"]
    # Первой выполняется команда бэкапа, затем штатное обновление.
    assert "wpp-desktop-backup" in fake.calls[0]["command"]
    assert "--ref v3.0.3" in fake.calls[1]["command"]
    # Повторная установка той же версии — ошибка без нового бэкапа.
    with pytest.raises(OperationError):
        core.update_panel(sid, "v3.0.3")
    assert len(core.db.backups(sid)) == before + 1
    rollback = core.rollback_panel(sid, "v2.9.1")
    assert rollback["to_version"] == "v2.9.1" and core.server(sid)["wpp_version"] == "v2.9.1"
    with pytest.raises(OperationError):
        core.rollback_panel(sid, "v9.9.9")


def test_tmp_full_offers_workaround_and_retry_reuses_backup(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    fake = FakeSSHClient(temp_fail_once=True)
    core.ssh_client_factory = lambda cfg: fake
    before = len(core.db.backups(sid))
    with pytest.raises(TmpSpaceError) as info:
        core.update_panel(sid, "v3.0.3")
    assert info.value.code == "tmp_full"
    assert "mktemp -d /var/tmp/wpp-upgrade.XXXXXX" in info.value.retry_command
    assert core.server(sid)["wpp_version"] == "v2.9.1"
    assert len(core.db.backups(sid)) == before + 1  # бэкап уже создан до попытки
    assert core.db.update_history(sid)[0]["status"] == "failed"
    result = core.retry_update_workaround(sid, "v3.0.3")
    assert result["to_version"] == "v3.0.3" and core.server(sid)["wpp_version"] == "v3.0.3"
    assert len(core.db.backups(sid)) == before + 1  # повторно не плодим копии
    assert core.db.update_history(sid)[0]["status"] == "done"
    assert any("update.sh" in c["command"] for c in fake.calls)
    # Команда обхода соответствует README.
    assert "raw.githubusercontent.com/POLESNIESOVETI12/web-panel-proxy/v3.0.3/update.sh" in info.value.retry_command
    assert "--ref v3.0.3" in info.value.retry_command


def test_retry_workaround_requires_existing_backup(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    core.ssh_client_factory = lambda cfg: FakeSSHClient()
    with pytest.raises(SafeGuardError):
        core.retry_update_workaround(sid, "v3.0.3")


def test_remove_panel_requires_backup_and_clears_inventory(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    core.ssh_client_factory = lambda cfg: FakeSSHClient()
    before = len(core.db.backups(sid))
    result = core.remove_panel(sid)
    assert result["old_version"] == "v2.9.1"
    server = core.server(sid)
    assert server["wpp_installed"] == 0 and server["wpp_version"] == ""
    assert core.db.protocols(sid) == [] and core.db.users(sid) == []
    assert len(core.db.backups(sid)) == before + 1
    assert core.db.update_history(sid)[0]["kind"] == "uninstall"
    assert not core.secrets.has("panel_password", sid)
    with pytest.raises(OperationError):
        core.remove_panel(sid)


def test_reinstall_creates_backup_clears_inventory_and_hides_panel_password(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    fake = FakeSSHClient()
    core.ssh_client_factory = lambda cfg: fake
    before = len(core.db.backups(sid))
    result = core.install_panel(
        sid, tag="v3.0.3", target="panel.new.example.com", target_mode="domain",
        email="admin@example.com", admin_user="admin", admin_password=TEST_PANEL_PASSWORD,
        allow_reinstall=True,
    )
    assert result["backup_id"] and len(core.db.backups(sid)) == before + 1
    server = core.server(sid)
    assert server["wpp_version"] == "v3.0.3" and server["domain"] == "panel.new.example.com"
    assert core.db.users(sid) == [] and core.db.protocols(sid) == []
    assert server["snapshot"] == {} and server["ports"] == []
    assert core.secrets.get("panel_password", sid) == TEST_PANEL_PASSWORD
    assert core.db.update_history(sid)[0]["kind"] == "reinstall"
    install_calls = [c for c in fake.calls if "install.sh" in c["command"]]
    assert len(install_calls) == 1
    assert TEST_PANEL_PASSWORD not in install_calls[0]["command"]
    assert install_calls[0]["stdin"] == f"admin\n{TEST_PANEL_PASSWORD}\n"
    assert install_calls[0]["pty"] is False
    logs_text = json.dumps(core.db.logs(200), ensure_ascii=False)
    assert TEST_PANEL_PASSWORD not in logs_text


def test_install_validation_ip_mode_and_secret_redaction(ctx):
    core = ctx.core
    sid = core.create_server(name="Новый", host="203.0.113.55", password="ssh-only-secret", kind="new")
    fake = FakeSSHClient()
    core.ssh_client_factory = lambda cfg: fake
    with pytest.raises(OperationError) as info:
        core.install_panel(sid, tag="v2.9.1", target="203.0.113.55", target_mode="ip",
                           email="admin@example.com", admin_user="admin", admin_password=TEST_PANEL_PASSWORD)
    assert "v3.0.0" in str(info.value)
    assert fake.calls == []
    result = core.install_panel(sid, tag="v3.0.3", target="203.0.113.55", target_mode="ip",
                                email="admin@example.com", admin_user="rootadmin",
                                admin_password=TEST_PANEL_PASSWORD)
    assert result["panel_url"] == "https://203.0.113.55"
    server = core.server(sid)
    assert server["wpp_installed"] == 1 and server["panel_url"] == "https://203.0.113.55"
    assert core.secrets.get("panel_password", sid) == TEST_PANEL_PASSWORD
    logs_text = json.dumps(core.db.logs(100), ensure_ascii=False)
    assert TEST_PANEL_PASSWORD not in logs_text
    assert "ssh-only-secret" not in logs_text
    assert core.db.protocols(sid) == [] and core.db.users(sid) == []
    # После успешной установки повторный запуск без allow_reinstall запрещён.
    with pytest.raises(SafeGuardError):
        core.install_panel(sid, tag="v3.0.3", target="203.0.113.55", target_mode="ip",
                           email="admin@example.com", admin_user="admin", admin_password=TEST_PANEL_PASSWORD)


def test_install_tmp_full_then_workaround(ctx):
    core = ctx.core
    sid = core.create_server(name="Новый", host="203.0.113.56", password=TEST_PASSWORD, kind="new")
    fake = FakeSSHClient(temp_fail_once=True)
    core.ssh_client_factory = lambda cfg: fake
    with pytest.raises(TmpSpaceError):
        core.install_panel(sid, tag="v3.0.3", target="panel.example.com", target_mode="domain",
                           email="admin@example.com", admin_user="admin",
                           admin_password=TEST_PANEL_PASSWORD)
    assert core.server(sid)["wpp_installed"] == 0
    assert core.db.update_history(sid)[0]["status"] == "failed"
    result = core.install_panel(sid, tag="v3.0.3", target="panel.example.com", target_mode="domain",
                                email="admin@example.com", admin_user="admin",
                                admin_password=TEST_PANEL_PASSWORD, tmp_workaround=True)
    assert result["version"] == "v3.0.3"
    assert core.server(sid)["wpp_installed"] == 1
    assert any("TMPDIR=/var/tmp" in c["command"] for c in fake.calls)


def test_management_mode_switch(ctx):
    core = ctx.core
    sid = connect_fixture_server(core, management_mode="manage")
    core.set_management_mode(sid, "readonly")
    assert core.server(sid)["management_mode"] == "readonly"
    with pytest.raises(SafeGuardError):
        core.update_panel(sid, "v3.0.3")
    core.set_management_mode(sid, "manage")
    assert core.server(sid)["management_mode"] == "manage"
    with pytest.raises(OperationError):
        core.set_management_mode(sid, "bogus")


# ---------------------------------------------------------------------------
# AI-планировщик и безопасность инструментов
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("text,intent,tools", [
    ("Подключи существующий VPS 203.0.113.42, там уже стоит панель", "connect_existing", ["open_connect_wizard"]),
    ("Импортируй пользователей с панели https://panel.example.com", "connect_existing", ["open_connect_wizard"]),
    ("Проверь, не сломалось ли что-то на сервере после моих правок", "drift", ["scan_server", "drift_report"]),
    ("Почему не работает AmneziaWG?", "diagnostics", ["scan_server", "analyze_protocol"]),
    ("Обнови панель до v3.0.3", "update", ["backup", "update_panel"]),
    ("Сделай бэкап и удали панель с VPS №2", "uninstall", ["backup", "uninstall_panel"]),
    ("Отвяжи VPS №3, он недоступен", "unlink", ["unlink_server"]),
    ("Установи панель на 203.0.113.50 с доменом example.com", "install", ["open_install_wizard"]),
    ("Создай пользователя", "open_panel", ["open_panel"]),
    ("Сделай бэкап", "backup", ["backup"]),
])
def test_local_ai_plan_intents(ctx, text, intent, tools):
    core = ctx.core
    connect_fixture_server(core)
    plan = core.ai_plan_local(text)
    assert plan["intent"] == intent
    assert [s["tool"] for s in plan["steps"]] == tools
    if intent in ("update", "uninstall", "unlink", "rollback", "open_panel"):
        if intent != "open_panel":
            assert plan["requires_confirmation"] is True
        assert any(s["tool"] == "backup" for s in plan["steps"]) or intent in ("unlink", "open_panel")
    if intent == "connect_existing":
        step = plan["steps"][0]
        assert step["args"]["mode"] == "A"
        assert "panel_url" not in step["args"]


def test_local_ai_import_explains_limitation(ctx):
    core = ctx.core
    plan = core.ai_plan_local("Импортируй пользователей с панели https://panel.example.com")
    assert [s["tool"] for s in plan["steps"]] == ["open_connect_wizard"]
    assert plan["steps"][0]["args"]["mode"] == "A"
    assert "не поддерживается" in plan["reply"]


def test_local_ai_protocol_and_user_commands_open_panel(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    plan = core.ai_plan_local("Настрой Hysteria2 на 443/udp и создай пользователя test с лимитом 50 ГБ")
    assert plan["intent"] == "open_panel"
    assert [s["tool"] for s in plan["steps"]] == ["open_panel"]
    assert plan["steps"][0]["args"]["server_id"] == sid
    assert "веб-панели" in plan["reply"].lower()
    # Никаких фиктивных изменений в плане нет.
    assert "configure_protocol" not in plan["reply"]
    # Команды установки на существующий VPS не запускают переустановку.
    plan2 = core.ai_plan_local("Установи панель на 203.0.113.42 с доменом example.com")
    assert plan2["steps"][0]["tool"] == "open_install_wizard"
    assert "не буду переустанавливать" in plan2["reply"].lower()


def test_ai_plan_update_default_target_is_latest(ctx):
    core = ctx.core
    connect_fixture_server(core)
    plan = core.ai_plan_local("Обнови панель до последней версии")
    update = next(s for s in plan["steps"] if s["tool"] == "update_panel")
    assert update["args"]["tag"] == core.latest_stable()
    assert plan["steps"][0]["tool"] == "backup"


def test_sanitize_llm_plan_and_destructive_guards(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)
    raw = {
        "reply": "Готово", "title": "Тест", "requires_confirmation": False,
        "steps": [
            {"tool": "update_panel", "title": "Обновить", "args": {"server_id": sid, "tag": "v3.0.3"}},
            {"tool": "run_shell", "title": "rm -rf", "args": {"cmd": "rm -rf /"}},
            {"tool": "configure_protocol", "title": "Включить", "args": {"server_id": sid, "code": "hysteria2"}},
            {"tool": "create_user", "title": "Создать", "args": {"server_id": sid, "name": "hacker"}},
            {"tool": "uninstall_panel", "title": "Удалить", "args": {"server_id": sid}},
            {"tool": "analyze_protocol", "title": "Неверный код", "args": {"server_id": sid, "code": "evil"}},
            {"tool": "open_connect_wizard", "title": "Мастер", "args": {"mode": "B", "panel_url": "javascript:alert(1)"}},
        ],
    }
    plan = sanitize_llm_plan(raw, core)
    assert plan is not None
    tools = [s["tool"] for s in plan["steps"]]
    assert tools == ["backup", "update_panel", "uninstall_panel", "open_connect_wizard"]
    assert "run_shell" not in tools and "analyze_protocol" not in tools
    assert "configure_protocol" not in tools and "create_user" not in tools
    assert plan["requires_confirmation"] is True
    wizard_step = next(s for s in plan["steps"] if s["tool"] == "open_connect_wizard")
    assert wizard_step["args"]["mode"] == "A"
    assert "panel_url" not in wizard_step["args"]
    # Невалидные id и теги отбрасываются, kind нормализуется.
    bad = sanitize_llm_plan({"reply": "x", "steps": [
        {"tool": "update_panel", "args": {"server_id": "not-a-server", "tag": "v3.0.3"}},
        {"tool": "backup", "args": {"server_id": sid, "kind": "arbitrary"}},
    ]}, core)
    assert bad and [s["tool"] for s in bad["steps"]] == ["backup"]
    assert bad["steps"][0]["args"]["kind"] == "manual"


# ---------------------------------------------------------------------------
# Конфигурация и команды WPP
# ---------------------------------------------------------------------------

def test_config_export_import_excludes_secrets(ctx, tmp_path):
    core = ctx.core
    sid = core.create_server(
        name="Реальный тест", host="198.51.100.200", ssh_port=22, ssh_user="root",
        auth_type="password", password="Very-Secret-SSH-Password", kind="new",
    )
    payload = core.db.export_config()
    text = json.dumps(payload, ensure_ascii=False)
    assert payload["secrets_included"] is False
    assert "Very-Secret-SSH-Password" not in text
    assert "ai_api_key" not in text and "telegram_token" not in text
    assert any(s["id"] == sid for s in payload["servers"])
    # Импорт в чистый профиль: демо-серверы не появляются, секреты не переносятся.
    other = Core(tmp_path / "imported")
    try:
        result = other.db.import_config(payload)
        assert result["credentials_required"] is True and result["servers_imported"] == 1
        imported = other.server(sid)
        assert imported and not imported["has_ssh_password"] and imported["host"] == "198.51.100.200"
        assert [s["id"] for s in other.servers()] == [sid]
        with pytest.raises(ValueError):
            other.db.import_config({"format": "wrong"})
    finally:
        other.db.close()


def test_config_import_never_restores_demo_and_replace_clears_old_secrets(ctx, tmp_path):
    core = ctx.core
    real_id = core.create_server(name="Реальный", host="198.51.100.50", password="old-ssh-secret")
    demo_id = core.create_server(name="Демо", host="203.0.113.99", password="demo-secret")
    core.db.update_server(demo_id, demo=1)
    exported = core.db.export_config()
    assert all(s["id"] != demo_id for s in exported["servers"])
    assert all("demo" not in s for s in exported["servers"])

    payload = {
        "format": "wpp-desktop-config", "version": 1, "secrets_included": False,
        "servers": [
            {"id": "srv-legacy-demo", "name": "Старое демо", "host": "203.0.113.98", "demo": 1},
            {"id": "srv-imported-real", "name": "Импортированный", "host": "198.51.100.51", "demo": 0},
        ],
        "inventory": {}, "settings": {}, "update_history": [],
    }
    other = Core(tmp_path / "import-legacy")
    try:
        result = other.db.import_config(payload)
        assert result["servers_imported"] == 1
        assert other.server("srv-legacy-demo") is None
        assert other.server("srv-imported-real")["demo"] == 0
    finally:
        other.db.close()

    # Замена сервера с тем же id не должна оставлять старые SSH-секреты
    # для нового хоста.
    replacement = {
        "format": "wpp-desktop-config", "version": 1, "secrets_included": False,
        "servers": [{"id": real_id, "name": "Замена", "host": "198.51.100.201", "demo": 0}],
        "inventory": {}, "settings": {}, "update_history": [],
    }
    core.db.import_config(replacement, mode="replace")
    assert not core.secrets.has("ssh_password", real_id)
    assert core.server(real_id)["host"] == "198.51.100.201"


def test_update_server_record_edits_vps_and_invalidates_on_host_change(ctx, tmp_path):
    core = ctx.core
    sid = connect_fixture_server(core, name="Старое имя")
    before_users = len(core.db.users(sid))
    result = core.update_server_record(
        sid, name="Новое имя", host="203.0.113.42", ssh_port=2222, ssh_user="root",
        auth_type="password", password="new-ssh-password", tags="основной, production, основной",
        environment="staging", management_mode="readonly",
    )
    assert result["name"] == "Новое имя" and result["ssh_port"] == 2222
    assert result["tags"] == "основной,production" and result["environment"] == "staging"
    assert result["management_mode"] == "readonly"
    assert core.secrets.get("ssh_password", sid) == "new-ssh-password"
    assert len(core.db.users(sid)) == before_users
    key = tmp_path / "id_ed25519"
    key.write_text("dummy-key-file", encoding="ascii")
    result = core.update_server_record(
        sid, name="Новое имя", host="203.0.113.42", ssh_port=2222, ssh_user="root",
        auth_type="key", password="", key_path=str(key), passphrase="key-phrase",
        tags="основной,production", environment="staging", management_mode="readonly",
    )
    assert result["auth_type"] == "key" and result["key_path"] == str(key)
    assert not core.secrets.has("ssh_password", sid)
    assert core.secrets.get("ssh_key_passphrase", sid) == "key-phrase"
    assert len(core.db.users(sid)) == before_users
    other = connect_fixture_server(core, name="Другой", host="203.0.113.43")
    with pytest.raises(OperationError) as info:
        core.update_server_record(
            other, name="Другой", host="203.0.113.42", ssh_port=2222, ssh_user="root",
            auth_type="password", password="p", tags="", environment="production", management_mode="manage",
        )
    assert info.value.code == "duplicate"
    result = core.update_server_record(
        sid, name="Новый адрес", host="203.0.113.44", ssh_port=22, ssh_user="root",
        auth_type="password", password="p", tags="", environment="production", management_mode="manage",
    )
    assert result["host"] == "203.0.113.44" and result["wpp_installed"] == 0
    assert result["status"] == "unknown" and result["panel_url"] == "" and result["snapshot"] == {}
    assert core.db.users(sid) == [] and core.db.protocols(sid) == []


def test_update_server_record_manual_panel_url_survives_scan(ctx, monkeypatch):
    core = ctx.core
    sid = connect_fixture_server(core)
    server = core.server(sid)
    result = core.update_server_record(
        sid, name=server["name"], host=server["host"], ssh_port=22, ssh_user="root",
        auth_type="password", panel_url="https://panel.example.com/my-panel",
    )
    assert result["panel_url"] == "https://panel.example.com/my-panel"
    assert result["panel_url_manual"] == "https://panel.example.com/my-panel"

    scan = sample_scan(server["host"], domain="auto.example.com")
    scan["panel_url"] = "https://auto.example.com/auto-path"
    core.apply_scan(sid, scan, import_data=True)
    current = core.server(sid)
    assert current["panel_url"] == "https://panel.example.com/my-panel"
    assert current["panel_url_auto"] == "https://auto.example.com/auto-path"

    core.update_server_record(
        sid, name=server["name"], host=server["host"], ssh_port=22, ssh_user="root",
        auth_type="password", panel_url="",
    )
    assert core.server(sid)["panel_url"] == "https://auto.example.com/auto-path"

    with pytest.raises(OperationError) as info:
        core.update_server_record(
            sid, name=server["name"], host=server["host"], ssh_port=22, ssh_user="root",
            auth_type="password", panel_url="javascript:alert(1)",
        )
    assert info.value.code == "validation"

    changed = core.update_server_record(
        sid, name=server["name"], host="203.0.113.99", ssh_port=22, ssh_user="root",
        auth_type="password", panel_url="https://auto.example.com/auto-path",
    )
    assert changed["domain"] == "" and changed["panel_url"] == ""
    assert changed["panel_url_manual"] == "" and changed["wpp_installed"] == 0


def test_panel_crud_sends_real_wpp_forms_and_resyncs(ctx, monkeypatch):
    core = ctx.core
    sid = connect_fixture_server(core)
    calls: list[tuple[str, dict]] = []

    def fake_remote(server_id, request, progress=None, timeout=240):
        calls.append((server_id, copy.deepcopy(request)))
        return {"ok": True}

    monkeypatch.setattr(core, "_panel_remote", fake_remote)
    monkeypatch.setattr(core, "scan_server", lambda server_id, progress=None: sample_scan())

    result = core.save_connection(
        sid, name="Новый VLESS", protocol="vless", route="cdn", provider="selectel",
        public_host="cdn.example.com", fingerprint="chrome",
    )
    assert result["resynced"] is True
    endpoint = calls[-1][1]
    assert endpoint["action"] == "post" and endpoint["endpoint"] == "/connection-action"
    form = endpoint["form"]
    assert form["operation"] == "save" and form["id"] == "" and form["name"] == "Новый VLESS"
    assert form["protocol"] == "vless" and form["route"] == "cdn" and form["provider"] == "selectel"
    assert form["public_host"] == "cdn.example.com" and "advanced" not in form

    core.save_connection(
        sid, connection_id="hysteria-primary", name="Hysteria2", protocol="hysteria", port=8443,
    )
    form = calls[-1][1]["form"]
    assert form["id"] == "hysteria-primary" and form["port"] == "8443" and "advanced" not in form
    core.save_connection(sid, name="Новая Hysteria2", protocol="hysteria")
    assert calls[-1][1]["form"]["port"] == "8443"
    core.toggle_connection(sid, "vless-direct")
    assert calls[-1][1]["form"] == {"operation": "toggle", "id": "vless-direct"}
    core.delete_connection(sid, "vless-direct")
    assert calls[-1][1]["form"] == {"operation": "delete", "id": "vless-direct"}

    core.create_subscription(
        sid, name="Семья", max_devices=3, connection_ids=["vless-direct", "hysteria-primary"],
        failover_enabled=False,
    )
    form = calls[-1][1]["form"]
    assert calls[-1][1]["endpoint"] == "/subscription-action"
    assert form["operation"] == "create" and form["name"] == "Семья" and form["max_devices"] == "3"
    assert form["failover_enabled"] == "0"
    assert form["connection_vless-direct"] == "1" and form["connection_hysteria-primary"] == "1"

    core.update_subscription(
        sid, subscription_id="sub-main", name="Семья 2", max_devices=2,
        connection_ids=["hysteria-primary"], failover_enabled=True,
    )
    form = calls[-1][1]["form"]
    assert form["operation"] == "update" and form["id"] == "sub-main"
    assert form["connections_present"] == "1" and form["failover_present"] == "1"
    assert form["failover_enabled"] == "1" and form["connection_hysteria-primary"] == "1"
    core.subscription_action(sid, "sub-main", "rotate")
    assert calls[-1][1]["endpoint"] == "/subscription-action"
    assert calls[-1][1]["form"] == {"operation": "rotate", "id": "sub-main"}
    with pytest.raises(OperationError):
        core.subscription_action(sid, "sub-main", "revoke")
    with pytest.raises(OperationError):
        core.create_subscription(sid, name="Пустая", connection_ids=[])

    core.create_direct_account(
        sid, name="Телефон", protocol="hysteria", connection_id="hysteria-primary",
        devices=2, traffic_limit_gb=5.5,
    )
    data = calls[-1][1]
    assert data["endpoint"] == "/create-account"
    form = data["form"]
    assert form["kind"] == "hysteria" and form["name"] == "Телефон"
    assert form["connection_id"] == "hysteria-primary"
    assert form["direct_devices"] == "2" and form["traffic_limit_gb"] == "5.5"
    core.set_direct_account_enabled(sid, "u-1", False)
    assert calls[-1][1]["endpoint"] == "/client-action"
    assert calls[-1][1]["form"] == {
        "kind": "direct", "id": "u-1", "operation": "state", "enabled": "0",
    }
    core.rename_direct_account(sid, "u-1", "Новое имя")
    assert calls[-1][1]["form"]["operation"] == "rename" and calls[-1][1]["form"]["name"] == "Новое имя"
    core.delete_direct_account(sid, "u-1")
    assert calls[-1][1]["endpoint"] == "/delete-user" and calls[-1][1]["form"] == {"id": "u-1"}
    with pytest.raises(OperationError):
        core.create_direct_account(sid, name="Без подключения", protocol="vless")
    node_id = "0123456789abcdef"
    core.save_cascade(sid, connection_id="vless-direct", connection_name="VLESS", mode="two", node_ids=[node_id])
    data = calls[-1][1]
    assert data["endpoint"] == "/cascade-action"
    assert data["form"]["operation"] == "save" and data["form"]["id"] == "vless-direct"
    assert json.loads(data["form"]["cascade"]) == {"mode": "two", "nodes": [node_id]}
    with pytest.raises(OperationError):
        core.save_cascade(sid, connection_id="vless-direct", connection_name="VLESS", mode="two")
    with pytest.raises(OperationError):
        core.save_cascade(sid, connection_id="vless-direct", connection_name="VLESS", mode="three", node_ids=[node_id, node_id])

    token = "wppnode1_SUPER_SECRET_NODE_TOKEN"
    core.add_node(sid, token)
    data = calls[-1][1]
    assert data["endpoint"] == "/node-action"
    assert data["form"] == {"operation": "add", "connection_token": token}
    logs_text = json.dumps(core.db.logs(200), ensure_ascii=False)
    assert token not in logs_text
    core.delete_node(sid, "node-1")
    assert calls[-1][1]["form"] == {"operation": "delete", "id": "node-1"}
    core.set_node_location(sid, "de", "Германия", "Германия")
    assert calls[-1][1]["form"]["operation"] == "location" and calls[-1][1]["form"]["country_code"] == "de"


def test_panel_extra_methods_use_real_endpoints(ctx, monkeypatch, tmp_path):
    core = ctx.core
    sid = connect_fixture_server(core, domain="")
    calls: list[dict] = []
    attached = {"done": False}

    def fake_scan(server_id, progress=None):
        return sample_scan(domain="panel.example.com" if attached["done"] else "")

    def fake_remote(server_id, request, progress=None, timeout=240):
        calls.append(copy.deepcopy(request))
        action = request.get("action")
        if action == "domain_status":
            attached["done"] = True
            return {"ok": True, "job": {
                "state": "done", "message": "Домен подключён", "id": "job1",
                "domain": "panel.example.com",
            }}
        if action == "download_backup":
            return {
                "ok": True, "filename": "wpp-settings-test.zip", "size": 4,
                "content_b64": base64.b64encode(b"PK\x03\x04").decode("ascii"),
            }
        if action == "restore_backup":
            return {"ok": True, "data": {"ok": True, "files": 3}}
        return {"ok": True}

    monkeypatch.setattr(core, "_panel_remote", fake_remote)
    monkeypatch.setattr(core, "scan_server", fake_scan)

    domain_result = core.attach_panel_domain(sid, "panel.example.com")
    assert domain_result["domain"] == "panel.example.com" and domain_result["resynced"] is True
    assert any(
        call.get("endpoint") == "/domain-action" and call.get("form") == {"domain": "panel.example.com"}
        for call in calls
    )
    assert core.server(sid)["domain"] == "panel.example.com"

    core.change_panel_password(sid, "NewPass123")
    assert calls[-1]["endpoint"] == "/password" and calls[-1]["form"] == {"a": "NewPass123"}
    assert core.secrets.get("panel_password", sid) == "NewPass123"

    core.save_openflux(sid, url="https://docs.example.com/d", ios_compatible=True)
    assert calls[-1]["endpoint"] == "/openflux"
    assert calls[-1]["form"] == {
        "operation": "save", "url": "https://docs.example.com/d", "ios_compatible": "1",
    }
    core.openflux_action(sid, "rotate")
    assert calls[-1]["form"] == {"operation": "rotate"}
    core.save_openflux_profile(
        sid, name="Профиль", url="https://docs.example.com/p", platform="ios", transport="telemost",
    )
    assert calls[-1]["endpoint"] == "/openflux-profile"
    assert calls[-1]["form"]["operation"] == "create" and calls[-1]["form"]["name"] == "Профиль"
    core.openflux_profile_action(sid, "0123456789abcdef", "delete")
    assert calls[-1]["form"] == {"operation": "delete", "id": "0123456789abcdef"}

    core.run_cdn_doctor(sid, "u-1", repair=True)
    assert calls[-1]["endpoint"] == "/cdn-doctor-repair" and calls[-1]["form"] == {"id": "u-1"}

    core.save_routing(
        sid, "vless-direct", "add-selected", protocol="vless", flags=["ru_direct"],
        direct_domains="example.ru",
    )
    assert calls[-1]["endpoint"] == "/routing-action"
    assert calls[-1]["form"]["operation"] == "add-selected"
    assert calls[-1]["form"]["select_ru_direct"] == "1"
    assert calls[-1]["form"]["direct_domains_delta"] == "example.ru"
    core.save_routing(
        sid, "awg31-primary", "remove-selected", protocol="awg31", allowed_ips="203.0.113.0/24",
    )
    assert calls[-1]["form"]["allowed_ips_delta"] == "203.0.113.0/24"
    with pytest.raises(OperationError):
        core.save_routing(sid, "vless-direct", "add-selected", protocol="vless")

    node_token = "wppnode1_NEW_NODE_SECRET"
    core.restore_node_token(sid, "0123456789abcdef", node_token)
    assert calls[-1]["endpoint"] == "/node-action"
    assert calls[-1]["form"] == {
        "operation": "replace-token", "id": "0123456789abcdef", "connection_token": node_token,
    }

    destination = tmp_path / "wpp-backup.zip"
    downloaded = core.download_panel_backup(sid, destination)
    assert destination.read_bytes() == b"PK\x03\x04" and downloaded["size"] == 4
    assert calls[-1]["action"] == "download_backup"

    source = tmp_path / "restore.zip"
    source.write_bytes(b"PK\x03\x04restore")
    restored = core.restore_panel_backup(sid, source)
    assert restored["files"] == 3 and restored["resynced"] is True
    assert calls[-1]["action"] == "restore_backup"
    assert base64.b64decode(calls[-1]["content_b64"]) == b"PK\x03\x04restore"

    logs_text = json.dumps(core.db.logs(500), ensure_ascii=False)
    assert "NewPass123" not in logs_text
    assert node_token not in logs_text


def test_panel_mutations_are_blocked_in_readonly_mode(ctx, monkeypatch):
    core = ctx.core
    sid = connect_fixture_server(core, management_mode="monitor")
    calls = []
    monkeypatch.setattr(core, "_panel_remote", lambda *args, **kwargs: calls.append((args, kwargs)) or {"ok": True})
    with pytest.raises(SafeGuardError):
        core.save_connection(sid, name="Нельзя", protocol="web")
    with pytest.raises(SafeGuardError):
        core.create_subscription(sid, name="Нельзя", connection_ids=["vless-direct"])
    assert calls == []


def test_server_admin_methods_run_over_ssh_and_keep_secrets_out(ctx):
    core = ctx.core
    sid = connect_fixture_server(core)

    class AdminSSH:
        def __init__(self):
            self.calls: list[dict] = []

        def run(self, command, timeout=15, retries=1, on_line=None, stdin_data=None,
                pty=False, redact_output=True):
            self.calls.append({
                "command": command, "stdin": stdin_data, "on_line": bool(on_line),
                "redact_output": redact_output,
            })
            if "systemctl list-units" in command:
                return "caddy.service loaded active running Caddy\n● broken.service loaded failed failed Broken\n"
            if "systemctl is-active" in command:
                return "active\n"
            if "systemctl --no-ask-password" in command:
                return ""
            if "journalctl" in command:
                return "2027-01-01T00:00:00+0000 host caddy[1]: log line\n"
            if "python3 -" in command:
                script = stdin_data or ""
                if "os.scandir" in script:
                    return "WPP_FS_LIST:" + json.dumps([
                        {"name": "file.txt", "is_dir": False, "size": 4, "mtime": 1},
                        {"name": "sub", "is_dir": True, "size": 0, "mtime": 1},
                    ])
                if "WPP_FS_FILE" in script:
                    return "WPP_FS_FILE:" + base64.b64encode(b"hello").decode("ascii")
            if "cp -p" in command:
                return "WPP_BACKUP_OK\n"
            if "base64 -d >" in command:
                return ""
            if "ufw status verbose" in command:
                return "Status: active\n"
            if "ufw --force allow" in command:
                return "Rule added\n"
            if "ufw --force delete" in command:
                return "Rule deleted\n"
            if on_line and "echo" in command:
                on_line("stream line")
                return "stream line\n"
            return ""

    fake = AdminSSH()
    core.ssh_client_factory = lambda cfg: fake

    services = core.server_services(sid)
    assert [item["unit"] for item in services] == ["caddy.service", "broken.service"]
    assert services[1]["active"] == "failed"

    action = core.server_service_action(sid, "caddy.service", "restart")
    assert action["state"] == "active"
    assert "systemctl --no-ask-password restart" in fake.calls[-2]["command"]
    with pytest.raises(OperationError):
        core.server_service_action(sid, "caddy.service; rm -rf /", "restart")

    logs = core.server_service_logs(sid, "caddy.service", 50)
    assert "log line" in logs
    directory = core.server_list_directory(sid, "/etc/web-proxy-panel")
    assert [item["name"] for item in directory["entries"]] == ["file.txt", "sub"]
    file_bytes = core.server_read_file(sid, "/etc/web-proxy-panel/connections.json")
    assert file_bytes == b"hello"
    assert fake.calls[-1]["redact_output"] is False

    written = core.server_write_file(
        sid, "/etc/web-proxy-panel/connections.json", b"new configuration content",
    )
    assert Path(written["backup"]).name.startswith("connections.json.bak-")
    write_call = next(call for call in fake.calls if "base64 -d >" in call["command"])
    assert base64.b64decode(write_call["stdin"]) == b"new configuration content"

    firewall = core.server_firewall_status(sid)
    assert "Status: active" in firewall
    allow = core.server_firewall_action(sid, "allow", 8443, "tcp")
    assert allow["port"] == 8443 and "Rule added" in allow["output"]
    with pytest.raises(OperationError):
        core.server_firewall_action(sid, "delete", 22, "tcp")

    streamed: list[str] = []
    console = core.ssh_console(sid, "echo hello", progress=streamed.append)
    assert console["ok"] is True and console["output"] == "stream line\n"
    assert streamed == ["stream line"]
    logs_text = json.dumps(core.db.logs(500), ensure_ascii=False)
    assert "new configuration content" not in logs_text
    assert "echo hello" not in logs_text


def test_server_admin_mutations_are_blocked_in_readonly(ctx):
    core = ctx.core
    sid = connect_fixture_server(core, management_mode="monitor")

    class NoopSSH:
        def run(self, *args, **kwargs):
            return ""

    core.ssh_client_factory = lambda cfg: NoopSSH()
    with pytest.raises(SafeGuardError):
        core.ssh_console(sid, "echo hello")
    with pytest.raises(SafeGuardError):
        core.server_service_action(sid, "caddy.service", "restart")
    with pytest.raises(SafeGuardError):
        core.server_write_file(sid, "/etc/web-proxy-panel/connections.json", b"x")
    with pytest.raises(SafeGuardError):
        core.server_firewall_action(sid, "allow", 8443, "tcp")
    with pytest.raises(SafeGuardError):
        core.save_openflux(sid, url="https://docs.example.com/d")


def test_panel_remote_helper_signs_session_and_calls_loopback(tmp_path):
    key = b"K" * 32
    key_path = tmp_path / "session.key"
    key_path.write_bytes(key)
    service = tmp_path / "tproxy-panel.service"
    service.write_text(
        "Environment=WEBPROXY_PANEL_PATH=/panel-test\nEnvironment=WEBPROXY_DOMAIN=panel.example.com\n",
        encoding="utf-8",
    )
    captured = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, code, payload):
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw_bytes = self.rfile.read(length)
            if self.path.endswith("/backup-restore"):
                captured.append({
                    "path": self.path, "cookie": self.headers.get("Cookie", ""),
                    "csrf": self.headers.get("X-WPP-CSRF", ""), "raw": raw_bytes,
                })
                if raw_bytes[:2] == b"PK":
                    self._json(200, {"ok": True, "files": 2})
                else:
                    self._json(400, {"ok": False, "message": "bad archive"})
                return
            raw = raw_bytes.decode("utf-8")
            form = {k: v[-1] for k, v in urllib.parse.parse_qs(raw).items()}
            captured.append({
                "path": self.path, "cookie": self.headers.get("Cookie", ""),
                "async": self.headers.get("X-WPP-Async", ""), "form": form,
            })
            operation = form.get("operation", "")
            if operation == "bad":
                self._json(400, {"ok": False, "message": "Отказ панели"})
                return
            if operation == "login":
                self.send_response(303)
                self.send_header("Location", "/panel-test/login")
                self.end_headers()
                return
            if self.path.endswith("/password"):
                self.send_response(303)
                self.send_header("Location", "/panel-test/login")
                self.send_header("Set-Cookie", "sid=; Path=/panel-test; Max-Age=0; HttpOnly")
                self.end_headers()
                return
            if self.path.endswith("/node-action"):
                self.send_response(303)
                self.send_header("Location", "/panel-test/nodes")
                self.end_headers()
                return
            self._json(200, {"ok": True, "echo": "done"})

        def do_GET(self):
            if self.path == "/wpp-api/v1/profiles" and self.headers.get("Authorization") == "Bearer api-secret":
                self._json(200, {"ok": True, "profiles": [{
                    "id": "u-1", "name": "Александр", "protocol": "vless",
                    "enabled": True, "link": "vless://secret-profile-link",
                }]})
                return
            if self.path == "/panel-test/backup-download":
                if not self.headers.get("Cookie", "").startswith("sid="):
                    self.send_response(302)
                    self.send_header("Location", "/panel-test/login")
                    self.end_headers()
                    return
                payload = b"PK\x03\x04backup"
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", 'attachment; filename="wpp-settings-test.zip"')
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self._json(404, {"ok": False})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def run(request):
        request = {**request, "key_file": str(key_path), "service_file": str(service), "base_url": base}
        result = subprocess.run(
            [sys.executable, "-"], input=build_remote_script(request),
            text=True, encoding="utf-8", capture_output=True, timeout=30,
        )
        assert result.returncode == 0, result.stderr
        return parse_remote_output(result.stdout)

    try:
        response = run({"action": "post", "endpoint": "/subscription-action",
                        "form": {"operation": "toggle", "id": "sub-1"}})
        assert response["ok"] is True
        cap = captured[-1]
        assert cap["path"] == "/panel-test/subscription-action" and cap["async"] == "1"
        assert cap["cookie"].startswith("sid=")
        sid = cap["cookie"][4:]
        token, _, signature = sid.rpartition(".")
        assert signature == hmac.new(key, token.encode(), hashlib.sha256).hexdigest()
        assert cap["form"]["csrf"] == hmac.new(key, b"csrf:" + sid.encode(), hashlib.sha256).hexdigest()
        assert cap["form"]["operation"] == "toggle" and cap["form"]["id"] == "sub-1"

        error = run({"action": "post", "endpoint": "/client-action", "form": {"operation": "bad"}})
        assert error["ok"] is False and "Отказ панели" in error["message"]
        redirect = run({"action": "post", "endpoint": "/node-action", "form": {"operation": "add"}})
        assert redirect["ok"] is True and redirect["status"] == 303 and redirect["location"] == "/panel-test/nodes"
        login = run({"action": "post", "endpoint": "/node-action", "form": {"operation": "login"}})
        assert login["ok"] is False and "авторизоваться" in login["message"]

        users = tmp_path / "users.json"
        users.write_text(json.dumps({
            "users": [{
                "id": "u-direct", "name": "Александр", "protocol": "vless", "enabled": True,
                "secret": "TOP-SECRET", "connection_id": "vless-direct", "device_secrets": ["x"],
                "server_private_key": "AWG-PRIVATE-SECRET", "preshared_key": "PSK-SECRET",
            }, {
                "id": "u-sub", "name": "Профиль подписки", "protocol": "vless", "enabled": True,
                "secret": "SUB-PROFILE-SECRET", "subscription_id": "sub-1",
                "connection_id": "vless-direct",
            }],
            "subscriptions": [{
                "id": "sub-1", "name": "Семья", "enabled": True, "token": "SUB-TOKEN-SECRET",
                "max_devices": 2, "custom_id": "team",
                "profile_ids": ["u-sub"],
                "connections": [{"id": "vless-direct", "name": "VLESS", "protocol": "vless"}],
                "devices": [{"id": "d1", "name": "iPhone", "revoked": False, "hwid_hash": "HWID-SECRET"}],
            }],
        }, ensure_ascii=False), encoding="utf-8")
        connections = tmp_path / "connections.json"
        connections.write_text(json.dumps({"connections": [{
            "id": "vless-direct", "name": "VLESS", "protocol": "vless", "enabled": True,
            "config": {"route": "direct", "port": 443},
            "advanced": {"server": {"privateKey": "ADV-SECRET"}},
        }]}), encoding="utf-8")
        nodes = tmp_path / "nodes.json"
        nodes.write_text(json.dumps([{
            "id": "n1", "name": "Нода", "url": "https://node.example.com", "token": "NODE-TOKEN", "enabled": True,
        }]), encoding="utf-8")
        cascades = tmp_path / "cascades.json"
        cascades.write_text(json.dumps({"entries": {"c1": {"name": "Cascade", "password": "CASCADE-SECRET"}}}), encoding="utf-8")
        traffic = tmp_path / "traffic.json"
        traffic.write_text(json.dumps({
            "u-direct": {"up": 2 * 1024 ** 3, "down": 3 * 1024 ** 3, "protocol": "vless"},
            "u-sub": {"up": 512 * 1024 ** 2, "down": 1536 * 1024 ** 2, "protocol": "vless"},
        }), encoding="utf-8")
        state = run({
            "action": "state", "users_file": str(users), "connections_file": str(connections),
            "nodes_file": str(nodes), "cascades_file": str(cascades),
            "traffic_file": str(traffic),
        })
        blob = json.dumps(state, ensure_ascii=False)
        for secret in ("TOP-SECRET", "SUB-TOKEN-SECRET", "HWID-SECRET", "ADV-SECRET", "NODE-TOKEN",
                       "CASCADE-SECRET", "AWG-PRIVATE-SECRET", "PSK-SECRET", "SUB-PROFILE-SECRET"):
            assert secret not in blob
        assert state["domain"] == "panel.example.com"
        assert state["connections"][0]["name"] == "VLESS" and "advanced" not in state["connections"][0]
        assert state["subscriptions"][0]["devices"][0]["name"] == "iPhone"
        assert state["subscriptions"][0]["traffic_used_gb"] == 2.0
        state_users = {item["id"]: item for item in state["users"]}
        assert state_users["u-direct"]["traffic_used_gb"] == 5.0
        assert state_users["u-sub"]["traffic_used_gb"] == 2.0
        assert state["traffic"]["u-direct"]["up"] == 2 * 1024 ** 3
        assert state["nodes"][0]["name"] == "Нода"

        api_key = tmp_path / "api.key"
        api_key.write_text("api-secret", encoding="ascii")
        links = run({"action": "links", "users_file": str(users), "api_key_file": str(api_key)})
        assert links["subscriptions"][0]["url"] == "https://panel.example.com/wpp-sub/team/SUB-TOKEN-SECRET"
        assert links["profiles"]["u-1"]["link"] == "vless://secret-profile-link"

        job_file = tmp_path / "domain-job.json"
        job_file.write_text(json.dumps({
            "id": "job1", "domain": "panel.example.com", "previous": "203.0.113.1",
            "state": "running", "message": "Проверяем DNS", "started": 123,
        }), encoding="utf-8")
        status = run({"action": "domain_status", "domain_state_file": str(job_file)})
        assert status["job"]["state"] == "running" and status["job"]["message"] == "Проверяем DNS"

        password = run({"action": "post", "endpoint": "/password", "form": {"a": "test-password"}})
        assert password["ok"] is True and password["status"] == 303
        assert captured[-1]["path"].endswith("/password")

        backup = run({"action": "download_backup"})
        assert backup["ok"] is True and backup["filename"] == "wpp-settings-test.zip"
        assert base64.b64decode(backup["content_b64"]) == b"PK\x03\x04backup"

        restore = run({
            "action": "restore_backup",
            "content_b64": base64.b64encode(b"PK\x03\x04data").decode("ascii"),
        })
        assert restore["ok"] is True and restore["data"]["files"] == 2
        assert captured[-1]["raw"] == b"PK\x03\x04data" and captured[-1]["csrf"]

        routing = tmp_path / "routing.json"
        routing.write_text(json.dumps({
            "profiles": {"vless-direct": {"ru_direct": True, "direct_domains": ["example.ru"]}},
            "awg_profiles": {"awg31-primary": {"mode": "custom", "allowed_ips": ["203.0.113.0/24"]}},
        }), encoding="utf-8")
        openflux = tmp_path / "openflux"
        (openflux / "profiles" / "0123456789abcdef").mkdir(parents=True)
        (openflux / "config.json").write_text(json.dumps({
            "url": "https://docs.example.com/doc", "key": "OPENFLUX-KEY-SECRET",
            "enabled": True, "ios_compatible": False,
        }), encoding="utf-8")
        (openflux / "profiles" / "0123456789abcdef" / "config.json").write_text(json.dumps({
            "id": "0123456789abcdef", "name": "Профиль", "url": "https://docs.example.com/p",
            "key": "OPENFLUX-PROFILE-KEY", "enabled": True,
        }), encoding="utf-8")
        extra = run({
            "action": "state", "users_file": str(users), "connections_file": str(connections),
            "routing_file": str(routing), "openflux_dir": str(openflux),
            "traffic_file": str(traffic),
        })
        extra_blob = json.dumps(extra, ensure_ascii=False)
        assert "OPENFLUX-KEY-SECRET" not in extra_blob and "OPENFLUX-PROFILE-KEY" not in extra_blob
        assert extra["routing"]["profiles"]["vless-direct"]["ru_direct"] is True
        assert extra["routing"]["awg_profiles"]["awg31-primary"]["mode"] == "custom"
        assert extra["openflux"]["url"] == "https://docs.example.com/doc"
        assert extra["openflux_profiles"][0]["name"] == "Профиль"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_ssh_output_redaction_is_optional_for_panel_links(tmp_path, monkeypatch):
    key = tmp_path / "id_test"
    key.write_text("dummy-key", encoding="ascii")
    client = SSHClient(
        SSHConfig(host="127.0.0.1", user="root", auth_type="key", key_path=str(key)),
        tmp_path,
    )
    token = "a" * 64
    line = json.dumps({
        "url": "https://panel.example.com/wpp-sub/" + token,
        "link": "vless://profile-secret",
    })
    script = "print(" + repr(line) + ")"
    monkeypatch.setattr(
        client, "build_args",
        lambda command, pty=False: [sys.executable, "-c", script],
    )

    masked = client.run("ignored-command", retries=1)
    assert token not in masked and "wpp-sub/***" in masked

    raw = client.run("ignored-command", retries=1, redact_output=False)
    assert token in raw and "vless://profile-secret" in raw


def test_panel_links_request_does_not_redact_helper_output(ctx, monkeypatch):
    core = ctx.core
    sid = connect_fixture_server(core)
    token = "b" * 64
    payload = {
        "ok": True,
        "subscriptions": [{
            "id": "sub-1", "name": "Семья",
            "url": "https://panel.example.com/wpp-sub/" + token,
        }],
        "profiles": {"u-1": {"link": "vless://profile-secret"}},
    }

    class LinksSSH:
        def __init__(self):
            self.kwargs = {}

        def run(self, command, **kwargs):
            self.kwargs = kwargs
            return "WPP_PANEL_RESULT:" + json.dumps(payload)

    fake = LinksSSH()
    monkeypatch.setattr(core, "ssh_client_factory", lambda cfg: fake)
    links = core.panel_links(sid)

    assert links["subscriptions"][0]["url"].endswith("/" + token)
    assert links["profiles"]["u-1"]["link"] == "vless://profile-secret"
    assert fake.kwargs.get("redact_output") is False


def test_wpp_commands_match_readme():
    assert install_command() == (
        "wpp=$(curl -fsSL https://raw.githubusercontent.com/POLESNIESOVETI12/web-panel-proxy/main/install.sh) && bash -c \"$wpp\" --"
    )
    assert install_command("v3.0.3").endswith("-- v3.0.3")
    assert update_command("3.0.3") == "/usr/local/sbin/web-panel-proxy-update --ref v3.0.3"
    workaround = update_workaround_command("v3.0.3")
    assert "/var/tmp/wpp-upgrade.XXXXXX" in workaround
    assert "raw.githubusercontent.com/POLESNIESOVETI12/web-panel-proxy/v3.0.3/update.sh" in workaround
    assert workaround.endswith("bash \"$wpp_dir/update.sh\" --ref v3.0.3")
    with pytest.raises(ValueError):
        update_command("v3.0.3; rm -rf /")
    assert normalize_tag("3.0.3") == "v3.0.3"


def test_release_cache_offline_fallback(ctx, monkeypatch):
    import urllib.request
    core = ctx.core

    def boom(*args, **kwargs):
        raise OSError("network disabled in test")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    result = core.fetch_releases()
    assert result["error"]
    assert result["latest"] == "v3.0.3"
    assert len(result["releases"]) >= 5
    assert core.cached_releases()["builtin"] is True
    plan = core.ai_plan("Сделай бэкап")
    assert plan["intent"] == "backup"


def test_openai_compatible_plan_does_not_leak_secrets(ctx, monkeypatch):
    import urllib.request
    core = ctx.core
    sid = connect_fixture_server(core, password=TEST_PASSWORD)
    # Сохраним отдельный «секрет панели», который не должен попасть в LLM.
    core.secrets.set("panel_password", sid, TEST_PANEL_PASSWORD)
    captured = {}
    plan_json = {
        "reply": "Сделаю бэкап по плану модели.", "title": "Бэкап", "requires_confirmation": False,
        "steps": [{"tool": "backup", "title": "Бэкап", "detail": "Сохранить настройки",
                   "args": {"server_id": sid, "kind": "manual"}}],
    }

    class FakeResponse:
        def __init__(self, payload):
            self.payload = payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps(self.payload).encode("utf-8")

    def fake_urlopen(request, timeout=45):
        captured["url"] = request.full_url
        captured["auth"] = request.headers.get("Authorization") or request.headers.get("authorization")
        captured["body"] = request.data.decode("utf-8")
        return FakeResponse({"choices": [{"message": {"content": json.dumps(plan_json, ensure_ascii=False)}}]})

    core.save_ai_settings("openai", "https://api.example.com/v1", "test-model", "sk-secret-key")
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    plan = core.ai_plan("Сделай бэкап")
    assert plan["intent"] == "llm" and plan["steps"][0]["tool"] == "backup"
    assert captured["url"] == "https://api.example.com/v1/chat/completions"
    assert captured["auth"] == "Bearer sk-secret-key"
    assert "sk-secret-key" not in captured["body"]
    # В LLM не уходят секреты серверов, пароль панели и само слово demo.
    assert TEST_PASSWORD not in captured["body"]
    assert TEST_PANEL_PASSWORD not in captured["body"]
    assert "demo" not in captured["body"].lower()
    # Ollama-совместимый вызов: локальный endpoint, без Authorization.
    def fake_ollama(request, timeout=45):
        captured["ollama_url"] = request.full_url
        return FakeResponse({"message": {"content": json.dumps(plan_json, ensure_ascii=False)}})

    core.save_ai_settings("ollama", "http://127.0.0.1:11434", "llama3.1:8b", None)
    monkeypatch.setattr(urllib.request, "urlopen", fake_ollama)
    plan2 = core.ai_plan("Сделай бэкап")
    assert plan2["intent"] == "llm" and captured["ollama_url"] == "http://127.0.0.1:11434/api/chat"
    # Ошибка сети не ломает ассистента: используется локальный план с пометкой fallback.
    def broken(*args, **kwargs):
        raise OSError("network down")

    core.save_ai_settings("openai", "https://api.example.com/v1", "test-model", None)
    monkeypatch.setattr(urllib.request, "urlopen", broken)
    plan3 = core.ai_plan("Сделай бэкап")
    assert plan3["fallback"] is True and plan3["intent"] == "backup"


def test_ssh_client_refused_error_is_friendly(tmp_path):
    import shutil
    if not shutil.which("ssh"):
        pytest.skip("OpenSSH client is not installed")
    from wpp_desktop.ssh import SSHClient, SSHConfig, SSHError
    key = tmp_path / "id_test"
    key.write_text("dummy-key", encoding="ascii")
    client = SSHClient(SSHConfig(host="127.0.0.1", port=1, user="root", auth_type="key", key_path=str(key), timeout=3), tmp_path / "app")
    args = client.build_args("echo ok")
    assert not any("LogLevel=ERROR" == a for a in args)
    with pytest.raises(SSHError) as info:
        client.run("echo ok", timeout=8, retries=1)
    text = str(info.value).lower()
    assert "отклонено" in text or "время ожидания" in text or "недоступен" in text


def test_askpass_helper_in_frozen_mode_never_launches_app(monkeypatch, tmp_path):
    """Регрессия: в PyInstaller-сборке askpass не должен запускать сам exe приложения.

    Раньше помощник вызывал sys.executable (который в onefile-сборке является
    WPP Desktop Manager.exe) и в windowed-режиме показывал диалог
    «Failed to start embedded python interpreter!».
    """
    import os
    import subprocess
    import sys as _sys
    import wpp_desktop.ssh as ssh_module
    from wpp_desktop.ssh import SSHClient, SSHConfig
    monkeypatch.setattr(ssh_module.sys, "frozen", True, raising=False)
    client = SSHClient(SSHConfig(host="203.0.113.1", password="x", timeout=3), tmp_path / "app")
    helper = client._prepare_askpass()
    content = helper.read_text(encoding="ascii" if _sys.platform.startswith("win") else "utf-8")
    assert "python" not in content.lower()
    password = "P@ss&|<>!тест 123 $HOME `x`"
    env = os.environ.copy()
    env["WPP_SSH_PASSWORD"] = password
    if _sys.platform.startswith("win"):
        assert helper.suffix == ".cmd"
        assert "powershell.exe" in content
        result = subprocess.run(["cmd.exe", "/c", str(helper)], capture_output=True, env=env, timeout=20)
    else:
        assert helper.suffix == ".sh"
        result = subprocess.run([str(helper)], capture_output=True, env=env, timeout=20)
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode("utf-8").rstrip("\r\n") == password
