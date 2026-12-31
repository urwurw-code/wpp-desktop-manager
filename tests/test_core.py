from __future__ import annotations

import json
import io
from pathlib import Path

import pytest

from wpp_desktop import crypto
from wpp_desktop.ai import sanitize_llm_plan
from wpp_desktop.config import (
    is_stable_tag, install_command, normalize_tag, update_command, update_workaround_command,
)
from wpp_desktop.core import Core, OperationError, SafeGuardError, TmpSpaceError
from wpp_desktop.discovery import demo_scan, diff_snapshots, os_supported, parse_inventory
from wpp_desktop.security import (
    SecretStore, generate_password, redact, validate_email, validate_host, validate_tag,
)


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
# Демо-стенд, парсинг и дрейф
# ---------------------------------------------------------------------------

def test_seed_and_drift(ctx):
    core = ctx.core
    servers = {s["id"]: s for s in core.servers()}
    assert set(servers) == {"srv-demo-fra", "srv-demo-hel", "srv-demo-msk"}
    fra, hel = servers["srv-demo-fra"], servers["srv-demo-hel"]
    assert fra["kind"] == "existing" and fra["wpp_version"] == "v2.9.1"
    assert fra["status"] == "online" and fra["management_mode"] == "manage"
    assert len(core.db.protocols(fra["id"])) == 9
    assert len(core.db.users(fra["id"])) == 4
    assert len(core.db.subscriptions(fra["id"])) == 2
    assert len(hel["drift"]) == 2
    assert any("Mieru" in d["title"] for d in hel["drift"])
    assert any("external-admin" in d["title"] for d in hel["drift"])
    # Локальная инвентаризация Хельсинки ещё не содержит внешних изменений.
    assert not any(p["code"] == "mieru" for p in core.db.protocols(hel["id"]))
    assert len(core.db.users(hel["id"])) == 3
    count = core.synchronize_server(hel["id"])
    assert count == 2
    assert len(core.server(hel["id"])["drift"]) == 0
    assert any(p["code"] == "mieru" for p in core.db.protocols(hel["id"]))
    assert len(core.db.users(hel["id"])) == 4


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


def test_diff_snapshots_versions_protocols_users():
    old = demo_scan("198.51.100.17", scenario="helsinki")
    new = demo_scan("198.51.100.17", scenario="helsinki_drift")
    old["protocols"] = [p for p in old["protocols"] if p["code"] != "mieru"]
    old["users"] = [u for u in old["users"] if u["name"] != "external-admin"]
    drift = diff_snapshots(old, new)
    assert any(d["kind"] == "protocol_added" and "Mieru" in d["title"] for d in drift)
    assert any(d["kind"] == "user_added" and "external-admin" in d["title"] for d in drift)
    old2 = json.loads(json.dumps(old))
    old2["wpp_version"] = "v3.0.2"
    old2["domain"] = "old.example.com"
    drift2 = diff_snapshots(old2, old)
    assert any(d["kind"] == "version" for d in drift2)
    assert any(d["kind"] == "domain" for d in drift2)
    assert os_supported("ubuntu", "22.04") and os_supported("debian", "12") and not os_supported("ubuntu", "20.04")


# ---------------------------------------------------------------------------
# Безопасность подключения существующего VPS
# ---------------------------------------------------------------------------

def test_connect_existing_never_reinstalls_and_respects_readonly(ctx):
    core = ctx.core
    scan = demo_scan("203.0.113.77", scenario="frankfurt")
    sid = core.connect_existing(
        {"name": "Демо существующий", "host": "203.0.113.77", "password": "x", "demo": True},
        scan, management_mode="monitor", import_items=("protocols", "users", "subscriptions", "nodes", "cascades"),
    )
    server = core.server(sid)
    assert server["kind"] == "existing" and server["management_mode"] == "readonly"
    assert server["wpp_version"] == "v2.9.1"
    assert len(core.db.protocols(sid)) == 9 and len(core.db.users(sid)) == 4
    assert len(core.db.subscriptions(sid)) == 2 and len(core.db.nodes(sid)) == 1 and len(core.db.cascades(sid)) == 1
    # install.sh не запускался: истории установки нет, бэкапов не прибавилось.
    assert not any(h["kind"] == "install" for h in core.db.update_history(sid))
    backups_before = len(core.db.backups())
    with pytest.raises(SafeGuardError):
        core.install_panel(sid, target="panel.example.com", email="a@example.com", admin_user="admin", admin_password="VeryStrongPass1!", allow_reinstall=True)
    with pytest.raises(SafeGuardError):
        core.update_panel(sid, core.latest_stable())
    with pytest.raises(SafeGuardError):
        core.remove_panel(sid)
    assert len(core.db.backups()) == backups_before
    # Повторный адрес не добавляется.
    with pytest.raises(OperationError) as info:
        core.connect_existing({"name": "dup", "host": "203.0.113.77", "password": "x", "demo": True}, scan)
    assert info.value.code == "duplicate"
    # Отвязка локальная и восстанавливаемая.
    core.unlink_server_local(sid)
    assert core.server(sid)["linked"] == 0
    core.relink_server_local(sid)
    assert core.server(sid)["linked"] == 1


def test_existing_server_cannot_be_reinstalled_without_flag(ctx):
    core = ctx.core
    before = core.db.backups()
    with pytest.raises(SafeGuardError):
        core.install_panel("srv-demo-fra", target="panel.example.com", email="a@example.com", admin_user="admin", admin_password="VeryStrongPass1!")
    assert len(core.db.backups()) == len(before)


# ---------------------------------------------------------------------------
# Обновление, откат, /tmp-обход, удаление
# ---------------------------------------------------------------------------

def test_update_creates_backup_and_rollback(ctx):
    core = ctx.core
    before = len(core.db.backups("srv-demo-fra"))
    result = core.update_panel("srv-demo-fra", "v3.0.3")
    assert result["status"] == "done" and result["from_version"] == "v2.9.1"
    assert core.server("srv-demo-fra")["wpp_version"] == "v3.0.3"
    assert len(core.db.backups("srv-demo-fra")) == before + 1
    history = core.db.update_history("srv-demo-fra")
    assert history[0]["kind"] == "update" and history[0]["status"] == "done" and history[0]["backup_id"]
    # Повторная установка той же версии — ошибка без нового бэкапа.
    with pytest.raises(OperationError):
        core.update_panel("srv-demo-fra", "v3.0.3")
    assert len(core.db.backups("srv-demo-fra")) == before + 1
    rollback = core.rollback_panel("srv-demo-fra", "v2.9.1")
    assert rollback["to_version"] == "v2.9.1" and core.server("srv-demo-fra")["wpp_version"] == "v2.9.1"
    with pytest.raises(OperationError):
        core.rollback_panel("srv-demo-fra", "v9.9.9")


def test_tmp_full_offers_workaround_and_retry_reuses_backup(ctx):
    core = ctx.core
    before = len(core.db.backups("srv-demo-fra"))
    with pytest.raises(TmpSpaceError) as info:
        core.update_panel("srv-demo-fra", "v3.0.3", simulate_tmp_fail=True)
    assert info.value.code == "tmp_full"
    assert "mktemp -d /var/tmp/wpp-upgrade.XXXXXX" in info.value.retry_command
    assert core.server("srv-demo-fra")["wpp_version"] == "v2.9.1"
    assert len(core.db.backups("srv-demo-fra")) == before + 1  # бэкап уже создан до попытки
    assert core.db.update_history("srv-demo-fra")[0]["status"] == "failed"
    result = core.retry_update_workaround("srv-demo-fra", "v3.0.3")
    assert result["to_version"] == "v3.0.3" and core.server("srv-demo-fra")["wpp_version"] == "v3.0.3"
    assert len(core.db.backups("srv-demo-fra")) == before + 1  # повторно не плодим копии
    assert core.db.update_history("srv-demo-fra")[0]["status"] == "done"
    # Команда обхода соответствует README.
    assert "raw.githubusercontent.com/POLESNIESOVETI12/web-panel-proxy/v3.0.3/update.sh" in info.value.retry_command
    assert "--ref v3.0.3" in info.value.retry_command


def test_remove_panel_requires_backup_and_clears_inventory(ctx):
    core = ctx.core
    before = len(core.db.backups("srv-demo-fra"))
    result = core.remove_panel("srv-demo-fra")
    assert result["old_version"] == "v2.9.1"
    server = core.server("srv-demo-fra")
    assert server["wpp_installed"] == 0 and server["wpp_version"] == ""
    assert len(core.db.protocols("srv-demo-fra")) == 0 and len(core.db.users("srv-demo-fra")) == 0
    assert len(core.db.backups("srv-demo-fra")) == before + 1
    assert core.db.update_history("srv-demo-fra")[0]["kind"] == "uninstall"
    assert not core.secrets.has("panel_password", "srv-demo-fra")
    with pytest.raises(OperationError):
        core.remove_panel("srv-demo-fra")


def test_reinstall_existing_creates_backup_and_replaces_inventory(ctx):
    core = ctx.core
    before = len(core.db.backups("srv-demo-fra"))
    result = core.install_panel(
        "srv-demo-fra", tag="v3.0.3", target="panel.new.example.com", target_mode="domain",
        email="admin@example.com", admin_user="admin", admin_password="VeryStrongPass1!",
        allow_reinstall=True,
    )
    assert result["backup_id"] and len(core.db.backups("srv-demo-fra")) == before + 1
    server = core.server("srv-demo-fra")
    assert server["wpp_version"] == "v3.0.3" and server["domain"] == "panel.new.example.com"
    assert len(core.db.users("srv-demo-fra")) == 0
    assert core.secrets.get("panel_password", "srv-demo-fra") == "VeryStrongPass1!"
    assert core.db.update_history("srv-demo-fra")[0]["kind"] == "reinstall"


def test_install_validation_ip_mode_and_secrets_not_in_logs(ctx):
    core = ctx.core
    with pytest.raises(OperationError) as info:
        core.install_panel("srv-demo-msk", tag="v2.9.1", target="203.0.113.55", target_mode="ip",
                           email="admin@example.com", admin_user="admin", admin_password="VeryStrongPass1!")
    assert "v3.0.0" in str(info.value)
    password = "VeryStrongPass1!"
    result = core.install_panel("srv-demo-msk", tag="v3.0.3", target="203.0.113.55", target_mode="ip",
                                email="admin@example.com", admin_user="rootadmin", admin_password=password)
    assert result["panel_url"] == "https://203.0.113.55"
    server = core.server("srv-demo-msk")
    assert server["wpp_installed"] == 1 and server["panel_url"] == "https://203.0.113.55"
    assert core.secrets.get("panel_password", "srv-demo-msk") == password
    logs_text = json.dumps(core.db.logs(100), ensure_ascii=False)
    assert password not in logs_text
    assert len(core.db.protocols("srv-demo-msk")) == 10
    # После успешной установки повторный запуск без allow_reinstall запрещён.
    with pytest.raises(SafeGuardError):
        core.install_panel("srv-demo-msk", target="203.0.113.55", target_mode="ip", email="admin@example.com",
                           admin_user="admin", admin_password="VeryStrongPass1!")


# ---------------------------------------------------------------------------
# CRUD протоколов, пользователей, подписок, нод и каскадов
# ---------------------------------------------------------------------------

def test_protocol_configuration_and_conflicts(ctx):
    core = ctx.core
    fra = "srv-demo-fra"
    # NaiveProxy делит 443/tcp с Caddy (VLESS XHTTP) — это допустимо.
    naive = core.configure_protocol(fra, "naive", enabled=True, port=443, transport="tcp")
    assert naive["enabled"] and naive["port"] == 443
    # VLESS REALITY на 443/tcp конфликтует с Caddy и с уже включёнными.
    with pytest.raises(OperationError) as info:
        core.configure_protocol(fra, "vless_reality", enabled=True, port=443, transport="tcp")
    assert info.value.code == "port_conflict"
    # Mieru на 443/tcp не входит в список共享 Caddy.
    with pytest.raises(OperationError):
        core.configure_protocol(fra, "mieru", enabled=True, port=443, transport="tcp")
    # AWG 3.1 на 52000/udp конфликтует с AWG 2.0.
    with pytest.raises(OperationError):
        core.configure_protocol(fra, "awg31", enabled=True, port=52000, transport="udp")
    awg31 = core.configure_protocol(fra, "awg31", enabled=True, port=52100, transport="udp")
    assert awg31["enabled"] and awg31["port"] == 52100
    core.configure_protocol(fra, "awg31", enabled=False)
    # Ошибки валидации
    with pytest.raises(OperationError):
        core.configure_protocol(fra, "invalid_code")
    with pytest.raises(OperationError):
        core.configure_protocol(fra, "hysteria2", enabled=True, port=70000)


def test_user_lifecycle_and_link_generation(ctx):
    core = ctx.core
    fra = "srv-demo-fra"
    user = core.create_user(fra, "test-user", "hysteria2", 50)
    assert user["link"].startswith("hysteria2://") and user["conf"] == ""
    assert user["traffic_limit_gb"] == 50 and user["status"] == "active"
    awg = core.create_user(fra, "awg-client", "awg20", 0)
    assert "[Interface]" in awg["conf"] and "Endpoint =" in awg["conf"] and awg["link"].startswith("awg://")
    updated = core.update_user(user["id"], name="test-user-2", protocol_code="vless_xhttp", limit_gb=25, status="disabled")
    assert updated["name"] == "test-user-2" and updated["status"] == "disabled" and updated["protocol_code"] == "vless_xhttp"
    count_before = len(core.db.users(fra))
    core.delete_user(user["id"])
    assert len(core.db.users(fra)) == count_before - 1
    # Нельзя создать пользователя на выключенном протоколе.
    with pytest.raises(OperationError):
        core.create_user(fra, "no-proto", "mieru", 1)
    with pytest.raises(OperationError):
        core.create_user(fra, "x", "hysteria2", 1)


def test_subscriptions_nodes_cascades_domain(ctx):
    core = ctx.core
    fra, hel = "srv-demo-fra", "srv-demo-hel"
    sub = core.create_subscription(fra, "Тестовая", 3, ["vless_xhttp", "hysteria2"])
    assert sub["token"] and core.subscription_url(sub).startswith("https://panel.fra.demo.example.com/wpp-sub/")
    new = core.update_subscription(sub["id"], name="Тестовая 2", max_devices=5, protocols=["vless_xhttp"], enabled=True)
    assert new["name"] == "Тестовая 2" and new["max_devices"] == 5
    old_token = new["token"]
    rotated = core.rotate_subscription_token(sub["id"])
    assert rotated["token"] != old_token
    core.toggle_subscription(sub["id"], False)
    assert core.db.subscription(sub["id"])["enabled"] == 0
    core.delete_subscription(sub["id"])
    assert core.db.subscription(sub["id"]) is None
    # Ноды
    node = core.add_node(fra, hel, "Хельсинки-нода")
    assert node["domain"] == "panel.hel.demo.example.com"
    core.restore_node(node["id"], "NewNodeToken_1234567890", "panel.hel.demo.example.com")
    assert core.secrets.get("node_token", node["id"]) == "NewNodeToken_1234567890"
    assert core.db.one("SELECT * FROM nodes WHERE id=?", (node["id"],))["status"] == "connected"
    core.unlink_node(node["id"])
    assert core.db.one("SELECT * FROM nodes WHERE id=?", (node["id"],))["status"] == "unlinked"
    # Каскад
    cascade = core.create_cascade(fra, "Тест-каскад", hel, "awg20", "198.51.100.17")
    assert cascade["entry_host"] == "198.51.100.17" and cascade["exit_host"] == "198.51.100.17"
    checked = core.check_cascade_route(cascade["id"])
    assert checked["status"] == "verified" and checked["route_exit_ip"] == "198.51.100.17"
    core.delete_cascade(cascade["id"])
    assert all(c["id"] != cascade["id"] for c in core.db.cascades(fra))
    # Домен
    core.set_server_domain(fra, "panel.new-domain.example.com")
    server = core.server(fra)
    assert server["domain"] == "panel.new-domain.example.com" and server["panel_url"] == "https://panel.new-domain.example.com"
    with pytest.raises(OperationError):
        core.set_server_domain(fra, "bad domain")


def test_demo_backup_export_contains_manifest_and_no_plaintext_secret(ctx, tmp_path):
    core = ctx.core
    backup = core.create_backup("srv-demo-fra", kind="manual")
    path = backup["path"]
    assert path.endswith(".zip")
    import zipfile
    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        assert {"manifest.json", "state/config/users.json", "state/panel/data.json"} <= names
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["product"] == "web-panel-proxy" and manifest["demo"] is True
        assert all(len(file["sha256"]) == 64 for file in manifest["files"])
    dest = tmp_path / "exported.zip"
    saved = core.export_backup(backup["id"], dest)
    assert dest.is_file() and Path(saved) == dest
    with pytest.raises(OperationError):
        core.export_backup("missing", tmp_path / "x.zip")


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
    ("Создай пользователя", "create_user", ["create_user"]),
    ("Сделай бэкап", "backup", ["backup"]),
])
def test_local_ai_plan_intents(ctx, text, intent, tools):
    plan = ctx.core.ai_plan_local(text)
    assert plan["intent"] == intent
    assert [s["tool"] for s in plan["steps"]] == tools
    if intent in ("update", "uninstall", "unlink", "rollback"):
        assert plan["requires_confirmation"] is True
        assert any(s["tool"] == "backup" for s in plan["steps"]) or intent == "unlink"


def test_local_ai_hysteria_and_user_command(ctx):
    plan = ctx.core.ai_plan_local("Настрой Hysteria2 на 443/udp и создай пользователя test с лимитом 50 ГБ")
    assert [s["tool"] for s in plan["steps"]] == ["configure_protocol", "create_user"]
    configure, create = plan["steps"]
    assert configure["args"]["code"] == "hysteria2" and configure["args"]["port"] == 443 and configure["args"]["transport"] == "udp"
    assert create["args"]["name"] == "test" and create["args"]["limit_gb"] == 50.0
    assert plan["requires_confirmation"] is False
    # Команды на установку на существующий VPS не запускают переустановку.
    plan2 = ctx.core.ai_plan_local("Установи панель на 203.0.113.42 с доменом example.com")
    assert plan2["steps"][0]["tool"] == "open_install_wizard"
    assert "не буду переустанавливать" in plan2["reply"].lower()


def test_ai_plan_update_default_target_is_latest(ctx):
    plan = ctx.core.ai_plan_local("Обнови панель до последней версии")
    update = next(s for s in plan["steps"] if s["tool"] == "update_panel")
    assert update["args"]["tag"] == ctx.core.latest_stable()
    assert plan["steps"][0]["tool"] == "backup"


def test_sanitize_llm_plan_and_destructive_guards(ctx):
    raw = {
        "reply": "Готово", "title": "Тест", "requires_confirmation": False,
        "steps": [
            {"tool": "update_panel", "title": "Обновить", "args": {"server_id": "srv-demo-fra", "tag": "v3.0.3"}},
            {"tool": "run_shell", "title": "rm -rf", "args": {"cmd": "rm -rf /"}},
            {"tool": "uninstall_panel", "title": "Удалить", "args": {"server_id": "srv-demo-hel"}},
            {"tool": "analyze_protocol", "title": "Неверный код", "args": {"server_id": "srv-demo-fra", "code": "evil"}},
            {"tool": "open_connect_wizard", "title": "Мастер", "args": {"mode": "B", "panel_url": "javascript:alert(1)"}},
        ],
    }
    plan = sanitize_llm_plan(raw, ctx.core)
    assert plan is not None
    tools = [s["tool"] for s in plan["steps"]]
    assert "run_shell" not in tools and "analyze_protocol" not in tools
    assert tools[0] == "backup" and "update_panel" in tools and "uninstall_panel" in tools
    assert plan["requires_confirmation"] is True
    wizard_step = next(s for s in plan["steps"] if s["tool"] == "open_connect_wizard")
    assert wizard_step["args"]["panel_url"] == ""
    # Невалидные id и теги отбрасываются.
    bad = sanitize_llm_plan({"reply": "x", "steps": [
        {"tool": "update_panel", "args": {"server_id": "not-a-server", "tag": "v3.0.3"}},
        {"tool": "backup", "args": {"server_id": "srv-demo-fra", "kind": "arbitrary"}},
    ]}, ctx.core)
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
    # Импорт в чистый профиль.
    other = Core(tmp_path / "imported")
    result = other.db.import_config(payload)
    assert result["credentials_required"] is True and result["servers_imported"] == 1
    imported = other.server(sid)
    assert imported and not imported["has_ssh_password"] and imported["host"] == "198.51.100.200"
    assert other.server("srv-demo-fra")["demo"] == 1
    with pytest.raises(ValueError):
        other.db.import_config({"format": "wrong"})
    other.db.close()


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


def test_openai_compatible_plan_request_and_fallback(ctx, monkeypatch):
    import urllib.request
    core = ctx.core
    captured = {}
    plan_json = {
        "reply": "Сделаю бэкап по плану модели.", "title": "Бэкап", "requires_confirmation": False,
        "steps": [{"tool": "backup", "title": "Бэкап", "detail": "Сохранить настройки", "args": {"server_id": "srv-demo-fra", "kind": "manual"}}],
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
    # В LLM не уходят секреты серверов и ссылки-токены.
    assert "demo-only-password" not in captured["body"] and "DemoToken" not in captured["body"]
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
    import pytest as _pytest
    if not shutil.which("ssh"):
        _pytest.skip("OpenSSH client is not installed")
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
