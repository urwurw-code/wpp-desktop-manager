from __future__ import annotations

import copy
import json

from tests.conftest import settle, wait_until
from tests.factories import (
    FakeSSHClient,
    connect_fixture_server,
    probe_output,
    sample_scan,
)
from wpp_desktop.config import PORT_SPECS
from wpp_desktop.dialogs import EditServerDialog
from wpp_desktop.discovery import connection_checks
from wpp_desktop.pages.assistant import AssistantPage
from wpp_desktop.pages.install import InstallPage
from wpp_desktop.panel_dialogs import (
    AccessLinkDialog, CascadeDialog, ConnectionDialog, DirectAccountDialog, NodeAddDialog, SubscriptionDialog,
)
from wpp_desktop.panel_extras import OpenFluxProfileDialog, PanelExtrasDialog
from wpp_desktop.server_admin import ServerAdminDialog
from wpp_desktop.theme import palette
from wpp_desktop.wizard_connect import ConnectWizard


class ImmediateOperationDialog:
    """Синхронный двойник OperationDialog для проверки UI-обвязки без потока."""

    def __init__(self, parent, *, fn, on_success=None, **kwargs):
        self.fn = fn
        self.on_success = on_success
        self.result = None
        self.error_code = ""

    def exec(self):
        try:
            self.result = self.fn(lambda *_: None)
        except Exception as exc:  # noqa: BLE001 - тестовая заглушка
            self.error_code = getattr(exc, "code", "error")
        if self.on_success:
            self.on_success(self.result)
        return 1


def _ok_checks() -> list[dict]:
    return [dict(item) for item in connection_checks(probe_output())]


def _patch_wizard_network(core, monkeypatch, version: str = "v2.9.1") -> None:
    """Подменяет только сетевые вызовы мастера; логика мастера остаётся реальной."""
    monkeypatch.setattr(
        core, "test_connection",
        lambda fields: {"ok": True, "checks": _ok_checks(), "output": "WPP_SSH_OK"},
    )

    def fake_scan(fields, progress=None):
        if progress:
            progress("ssh", "SSH: тестовое подключение")
        scan = sample_scan(fields["host"], version=version)
        if fields.get("name"):
            scan["hostname"] = fields["name"]
        return scan

    monkeypatch.setattr(core, "scan_with_fields", fake_scan)


def _fill_password_form(wizard, host: str, password: str = "test-ssh-password") -> None:
    wizard.fields_a["name"].setText("Существующий тест")
    wizard.fields_a["host"].setText(host)
    wizard.fields_a["password"].setText(password)


def _reach_step3(wizard, qapp, host: str, password: str = "test-ssh-password") -> None:
    wizard.show()
    settle(qapp, rounds=2)
    _fill_password_form(wizard, host, password)
    settle(qapp, rounds=1)
    wizard._check_connection()
    assert wait_until(qapp, lambda: wizard.connection_ok and not wizard._busy, timeout=8.0), "проверка подключения не завершилась"
    settle(qapp, rounds=2)
    wizard._next()
    assert wizard.step == 1
    assert wait_until(qapp, lambda: wizard.scan is not None and not wizard._busy, timeout=10.0), "сканирование не завершилось"
    settle(qapp, rounds=2)
    assert wizard.map_widget.tree.topLevelItemCount() == 1
    wizard._next()
    assert wizard.step == 2
    wizard.confirm_map_check.setChecked(True)
    settle(qapp, rounds=1)
    wizard._next()
    assert wizard.step == 3


def test_all_pages_navigate_on_empty_profile(window, ctx, qapp):
    assert ctx.core.servers() == []
    for name, title_part in (
        ("dashboard", "Дашборд"), ("servers", "Серверы"), ("install", "Установка"), ("panel", "Панель"),
        ("assistant", "AI-ассистент"), ("updates", "Обновления"), ("logs", "Логи"), ("settings", "Настройки"),
    ):
        window.navigate(name, {})
        settle(qapp, rounds=2)
        assert window.stack.currentWidget() is window.pages[name]
        assert title_part in window.top_title.text()
    panel = window.pages["panel"]
    # 7 вкладок есть, но при пустом профиле показывается пустое состояние.
    assert panel.tabs.count() == 7
    assert panel.current_server() is None
    assert not panel.empty_page.isHidden() and panel.tabs.isHidden()
    # После реального подключения (фикстура, без сети) панель заполняется.
    sid = connect_fixture_server(ctx.core)
    window.navigate("panel", {})
    settle(qapp, rounds=3)
    assert panel.current_server()["id"] == sid
    assert not panel.tabs.isHidden()
    for i in range(7):
        panel.tabs.setCurrentIndex(i)
        settle(qapp, rounds=2)
    assert panel.empty_page.isHidden()


def test_panel_control_inventory_and_actions(window, ctx, qapp):
    sid = connect_fixture_server(ctx.core)
    window.navigate("panel", {})
    settle(qapp, rounds=3)
    page = window.pages["panel"]
    assert page.current_server()["id"] == sid
    assert page.proto_table.rowCount() == len(ctx.core.db.protocols(sid)) == 9
    assert page.users_table.rowCount() == 4
    assert page.subs_table.rowCount() == 2
    assert page.cascade_table.rowCount() == 1
    assert page.ports_table.rowCount() == len(PORT_SPECS)
    for name in ("add_connection_button", "add_user_button", "add_sub_button", "add_node_button"):
        assert hasattr(page, name), name
        assert getattr(page, name).isEnabled(), name
    assert hasattr(page, "more_button") and page.more_button.menu() is not None
    assert not hasattr(page, "fill_demo_button")
    assert page.proto_hint.text() == "Изменения применяются панелью WPP"
    assert page.proto_summary.text() == "5 включено из 9"
    assert page.users_table.columnCount() == 7 and page.subs_table.columnCount() == 7


def test_panel_readonly_disables_mutations(window, ctx, qapp):
    connect_fixture_server(ctx.core, management_mode="monitor")
    window.navigate("panel", {})
    settle(qapp, rounds=3)
    page = window.pages["panel"]
    for name in ("add_connection_button", "add_user_button", "add_sub_button", "add_node_button"):
        assert hasattr(page, name) and not getattr(page, name).isEnabled(), name
    assert page._is_editable(page.current_server()) is False
    # Ссылки/ключи остаются доступными для чтения; кнопки изменения не показываются.
    assert not hasattr(page, "fill_demo_button")


SAMPLE_CONNECTIONS = [
    {"id": "vless-direct", "name": "VLESS XHTTP · напрямую", "protocol": "vless", "enabled": True,
     "config": {"route": "direct", "provider": "custom", "fingerprint": "chrome", "public_host": "", "sni": "", "host_header": ""}},
    {"id": "hysteria-primary", "name": "Hysteria2 · основной", "protocol": "hysteria", "enabled": True,
     "config": {"port": 8443}},
    {"id": "awg31-primary", "name": "AWG 3.1", "protocol": "awg31", "enabled": True, "config": {"port": 0}},
    {"id": "web-primary", "name": "Web Proxy", "protocol": "web", "enabled": True, "config": {"port": 0}},
]


def test_panel_dialogs_collect_real_wpp_parameters(qapp, ctx):
    dialog = ConnectionDialog(None)
    dialog.name_edit.setText("Новый VLESS")
    dialog.protocol_combo.setCurrentIndex(dialog.protocol_combo.findData("vless"))
    dialog.route_combo.setCurrentIndex(dialog.route_combo.findData("cdn"))
    dialog.provider_combo.setCurrentIndex(dialog.provider_combo.findData("selectel"))
    dialog.public_host_edit.setText("cdn.example.com")
    values = dialog.values()
    assert values["connection_id"] == "" and values["protocol"] == "vless"
    assert values["route"] == "cdn" and values["provider"] == "selectel"
    assert values["public_host"] == "cdn.example.com" and values["port"] is None

    editing = ConnectionDialog(None, connection=dict(SAMPLE_CONNECTIONS[0]))
    assert not editing.protocol_combo.isEnabled()
    assert editing.values()["connection_id"] == "vless-direct"
    assert editing.values()["route"] == "direct"
    hysteria = ConnectionDialog(None, connection=dict(SAMPLE_CONNECTIONS[1]))
    assert hysteria.values()["protocol"] == "hysteria" and hysteria.values()["port"] == 8443

    subscription = {"id": "sub-1", "name": "Семья", "max_devices": 3, "enabled": True,
                    "failover_enabled": False, "connections": [{"id": "vless-direct"}]}
    edit_sub = SubscriptionDialog(None, connections=SAMPLE_CONNECTIONS, subscription=subscription)
    values = edit_sub.values()
    assert values["subscription_id"] == "sub-1" and values["name"] == "Семья"
    assert values["max_devices"] == 3 and values["connection_ids"] == ["vless-direct"]
    assert values["failover_enabled"] is False
    new_sub = SubscriptionDialog(None, connections=SAMPLE_CONNECTIONS)
    assert set(new_sub.values()["connection_ids"]) == {"vless-direct", "hysteria-primary"}
    manual_sub = SubscriptionDialog(
        None, connections=SAMPLE_CONNECTIONS,
        subscription={"id": "sub-2", "name": "Ручные", "max_devices": 0, "enabled": True,
                      "connections": [{"id": "vless-direct"}, {"id": "web-primary"}]},
    )
    assert set(manual_sub.values()["connection_ids"]) == {"vless-direct", "web-primary"}

    account = DirectAccountDialog(None, connections=SAMPLE_CONNECTIONS)
    account.name_edit.setText("Телефон")
    account.protocol_combo.setCurrentIndex(account.protocol_combo.findData("hysteria"))
    assert account.values()["protocol"] == "hysteria"
    assert account.values()["connection_id"] == "hysteria-primary"
    account.protocol_combo.setCurrentIndex(account.protocol_combo.findData("web"))
    assert account.values()["connection_id"] == ""

    sid = connect_fixture_server(ctx.core)
    server = ctx.core.server(sid)
    edit_server = EditServerDialog(None, server=server)
    edit_server.name_edit.setText("Переименованный VPS")
    edit_server.tags_edit.setText("основной, test")
    edit_server.mode_combo.setCurrentIndex(edit_server.mode_combo.findData("readonly"))
    edit_server.panel_url_edit.setText("https://panel.example.com/custom-panel")
    values = edit_server.values()
    assert values["name"] == "Переименованный VPS" and values["tags"] == "основной, test"
    assert values["management_mode"] == "readonly" and values["host"] == server["host"]
    assert values["panel_url"] == "https://panel.example.com/custom-panel"

    node = NodeAddDialog(None)
    node.token_edit.setText("wppnode1-token")
    assert node.values() == {"connection_token": "wppnode1-token"}

    awg_config = (
        "[Interface]\nPrivateKey = test-private-key\n"
        "[Peer]\nPresharedKey = test-preshared-key\nEndpoint = panel.example.com:52000\n"
    )
    awg_dialog = AccessLinkDialog(
        None, title="Ключ пользователя WPP", name="AWG", link=awg_config,
    )
    assert hasattr(awg_dialog.link_edit, "toPlainText")
    assert awg_dialog.link_edit.toPlainText() == awg_config
    short_link = "https://panel.example.com/wpp-sub/" + "a" * 64
    link_dialog = AccessLinkDialog(
        None, title="Ссылка подписки WPP", name="Семья", link=short_link,
    )
    assert link_dialog.link_edit.text() == short_link

    flux = OpenFluxProfileDialog(None, profile={
        "id": "0123456789abcdef", "name": "OpenFlux", "url": "https://docs.example.com/p",
        "platform": "ios", "transport": "telemost",
    })
    flux_values = flux.values()
    assert flux_values["profile_id"] == "0123456789abcdef"
    assert flux_values["platform"] == "ios" and flux_values["transport"] == "telemost"

    cascade_connections = [{
        "id": "vless-direct", "name": "VLESS", "protocol": "vless", "enabled": True,
        "config": {"cascade": {"mode": "two", "nodes": ["node-1"]}},
    }]
    cascade_nodes = [{"id": "node-1", "name": "Финляндия", "domain": "node.example.com", "enabled": True}]
    cascade = CascadeDialog(None, connections=cascade_connections, nodes=cascade_nodes)
    values = cascade.values()
    assert values["connection_id"] == "vless-direct" and values["connection_name"] == "VLESS"
    assert values["mode"] == "two" and values["node_ids"] == ["node-1"]
    cascade.mode_combo.setCurrentIndex(cascade.mode_combo.findData("three"))
    cascade.middle_combo.setCurrentIndex(0)
    cascade.exit_combo.setCurrentIndex(0)
    assert cascade.values()["node_ids"] == ["node-1", "node-1"]  # _save отклонит одинаковые ноды


def test_panel_page_actions_wire_dialogs_to_core(window, ctx, qapp, monkeypatch):
    import wpp_desktop.pages.panel as panel_module
    from types import SimpleNamespace
    core = ctx.core
    connect_fixture_server(core)
    window.navigate("panel", {})
    settle(qapp, rounds=3)
    page = window.pages["panel"]
    requests = []

    def fake_remote(server_id, request, progress=None, timeout=240):
        requests.append(request)
        return {"ok": True}

    monkeypatch.setattr(core, "_panel_remote", fake_remote)
    monkeypatch.setattr(core, "scan_server", lambda server_id, progress=None: sample_scan())
    monkeypatch.setattr(core, "panel_state", lambda server_id: {
        "connections": SAMPLE_CONNECTIONS, "nodes": [{"id": "node-1", "name": "Финляндия", "domain": "node.example.com", "enabled": True}],
    })

    class FakeOperationDialog:
        def __init__(self, parent, *, fn, success_text, **kwargs):
            self.fn = fn
            self.result = None

        def exec(self):
            self.result = self.fn(lambda *_: None)
            return 1

    monkeypatch.setattr(panel_module, "OperationDialog", FakeOperationDialog)

    class FakeDialog:
        DialogCode = SimpleNamespace(Accepted=1)
        payload: dict = {}

        def __init__(self, *args, **kwargs):
            pass

        def exec(self):
            return 1

        def values(self):
            return dict(self.payload)

    class FakeConnection(FakeDialog):
        payload = {
            "connection_id": "", "name": "API VLESS", "protocol": "vless", "route": "direct",
            "provider": "custom", "public_host": "", "sni": "", "host_header": "",
            "fingerprint": "chrome", "port": None, "extra_transport": "",
        }

    class FakeUser(FakeDialog):
        payload = {"name": "API user", "protocol": "web", "connection_id": "", "devices": 1,
                   "traffic_limit_gb": 0.0, "mtproto_port": None}

    class FakeSubscription(FakeDialog):
        payload = {"subscription_id": "", "name": "API subscription", "max_devices": 2,
                   "connection_ids": ["vless-direct"], "failover_enabled": True}

    class FakeCascade(FakeDialog):
        payload = {"connection_id": "vless-direct", "connection_name": "VLESS", "mode": "two",
                   "node_ids": ["0123456789abcdef"]}

    class FakeNode(FakeDialog):
        payload = {"connection_token": "wppnode1-token"}

    monkeypatch.setattr(panel_module, "ConnectionDialog", FakeConnection)
    monkeypatch.setattr(panel_module, "DirectAccountDialog", FakeUser)
    monkeypatch.setattr(panel_module, "SubscriptionDialog", FakeSubscription)
    monkeypatch.setattr(panel_module, "CascadeDialog", FakeCascade)
    monkeypatch.setattr(panel_module, "NodeAddDialog", FakeNode)

    page._add_connection()
    assert requests[-1]["endpoint"] == "/connection-action"
    assert requests[-1]["form"]["name"] == "API VLESS"
    page._add_user()
    assert requests[-1]["endpoint"] == "/create-account"
    assert requests[-1]["form"]["kind"] == "web"
    page._add_subscription()
    assert requests[-1]["endpoint"] == "/subscription-action"
    assert requests[-1]["form"]["operation"] == "create"
    page._configure_cascade()
    assert requests[-1]["endpoint"] == "/cascade-action"
    assert json.loads(requests[-1]["form"]["cascade"]) == {"mode": "two", "nodes": ["0123456789abcdef"]}
    page._add_node()
    assert requests[-1]["endpoint"] == "/node-action"
    assert requests[-1]["form"]["connection_token"] == "wppnode1-token"
    assert "wppnode1-token" not in json.dumps(ctx.core.db.logs(200), ensure_ascii=False)


def test_panel_page_uses_remote_ids_for_imported_rows(window, ctx, qapp, monkeypatch):
    import wpp_desktop.pages.panel as panel_module
    from types import SimpleNamespace

    core = ctx.core
    sid = connect_fixture_server(core)
    window.navigate("panel", {})
    settle(qapp, rounds=3)
    page = window.pages["panel"]
    requests = []

    def fake_remote(server_id, request, progress=None, timeout=240):
        requests.append(request)
        return {"ok": True}

    monkeypatch.setattr(core, "_panel_remote", fake_remote)
    monkeypatch.setattr(core, "scan_server", lambda server_id, progress=None: sample_scan())

    user = next(u for u in core.db.users(sid) if not u.get("subscription_id"))
    sub = core.db.subscriptions(sid)[0]
    remote_user = page._remote_row_id(user)
    remote_sub = page._remote_row_id(sub)
    assert ":imported:" in user["id"] and ":imported:" in sub["id"]
    assert remote_user and remote_user != user["id"]
    assert remote_sub and remote_sub != sub["id"]

    class FakeOperationDialog:
        def __init__(self, parent, *, fn, success_text, **kwargs):
            self.fn = fn
            self.result = None

        def exec(self):
            self.result = self.fn(lambda *_: None)
            return 1

    monkeypatch.setattr(panel_module, "OperationDialog", FakeOperationDialog)
    monkeypatch.setattr(
        panel_module.QInputDialog, "getText",
        staticmethod(lambda *args, **kwargs: ("Новое имя", True)),
    )
    monkeypatch.setattr(page, "confirm", lambda *args, **kwargs: True)

    page._edit_direct_user(user)
    assert requests[-1]["endpoint"] == "/client-action"
    assert requests[-1]["form"] == {
        "kind": "direct", "id": remote_user, "operation": "rename", "name": "Новое имя",
    }
    page._toggle_direct_user(user)
    assert requests[-1]["form"]["operation"] == "state" and requests[-1]["form"]["id"] == remote_user
    page._delete_direct_user(user)
    assert requests[-1]["endpoint"] == "/delete-user" and requests[-1]["form"] == {"id": remote_user}

    state = {
        "connections": SAMPLE_CONNECTIONS, "nodes": [], "users": [],
        "subscriptions": [{
            "id": remote_sub, "name": sub["name"], "max_devices": sub.get("max_devices", 0),
            "enabled": True, "connections": [], "failover_enabled": True,
        }],
    }
    monkeypatch.setattr(core, "panel_state", lambda server_id: state)

    class FakeSubscriptionDialog:
        DialogCode = SimpleNamespace(Accepted=1)

        def __init__(self, parent, *, connections, subscription=None):
            self.subscription = subscription

        def exec(self):
            return 1

        def values(self):
            return {
                "subscription_id": "", "name": "Новая подписка", "max_devices": 1,
                "connection_ids": ["vless-direct"], "failover_enabled": True,
            }

    monkeypatch.setattr(panel_module, "SubscriptionDialog", FakeSubscriptionDialog)
    page._edit_subscription(sub)
    assert requests[-1]["endpoint"] == "/subscription-action"
    assert requests[-1]["form"]["operation"] == "update"
    assert requests[-1]["form"]["id"] == remote_sub

    page._toggle_subscription(sub)
    assert requests[-1]["form"]["operation"] == "toggle" and requests[-1]["form"]["id"] == remote_sub
    page._rotate_subscription(sub)
    assert requests[-1]["form"]["operation"] == "rotate" and requests[-1]["form"]["id"] == remote_sub
    page._delete_subscription(sub)
    assert requests[-1]["form"]["operation"] == "delete" and requests[-1]["form"]["id"] == remote_sub

    links = {
        "subscriptions": [{"id": remote_sub, "url": "https://panel.example.com/wpp-sub/SUB-TOKEN"}],
        "profiles": {remote_user: {"link": "vless://remote-profile-link"}},
    }
    monkeypatch.setattr(core, "panel_links", lambda server_id: links)

    class FakeLinkDialog:
        captured: list[dict] = []
        DialogCode = SimpleNamespace(Accepted=1)

        def __init__(self, parent, **kwargs):
            self.kwargs = kwargs
            FakeLinkDialog.captured.append(kwargs)

        def exec(self):
            return 1

    monkeypatch.setattr(panel_module, "AccessLinkDialog", FakeLinkDialog)
    page._show_direct_link(user)
    assert FakeLinkDialog.captured[-1]["link"] == "vless://remote-profile-link"
    page._show_subscription_link(sub)
    assert FakeLinkDialog.captured[-1]["link"] == "https://panel.example.com/wpp-sub/SUB-TOKEN"


def test_operation_success_callbacks_toast_without_error(window, ctx, qapp, monkeypatch):
    import wpp_desktop.pages.base as base_module
    import wpp_desktop.pages.updates as updates_module

    core = ctx.core
    sid = connect_fixture_server(core)
    monkeypatch.setattr(core, "latest_stable", lambda *args, **kwargs: "v3.0.4")
    toasts = []
    ctx.toast.connect(lambda message, tone="success": toasts.append((message, tone)))

    class FakeOperationDialog:
        def __init__(self, parent, *, fn, on_success=None, **kwargs):
            self.on_success = on_success

        def exec(self):
            if self.on_success:
                self.on_success({
                    "path": "C:\\backups\\wpp-backup-1.tar.gz",
                    "from_version": "v3.0.3", "to_version": "v3.0.4",
                })
            return 1

    window.navigate("servers", {})
    settle(qapp, rounds=2)
    servers_page = window.pages["servers"]
    monkeypatch.setattr(base_module, "OperationDialog", FakeOperationDialog)
    servers_page.start_backup(sid)
    assert toasts and toasts[-1][0].startswith("Бэкап создан:")
    assert toasts[-1][1] == "success"

    window.navigate("updates", {})
    settle(qapp, rounds=2)
    updates_page = window.pages["updates"]
    monkeypatch.setattr(updates_module, "OperationDialog", FakeOperationDialog)
    toasts.clear()
    updates_page._run_update(sid, "v3.0.4", backup_first=False, confirmed=True, specific_kind="update")
    assert toasts and "Версия WPP изменена: v3.0.3 → v3.0.4" in toasts[-1][0]
    assert toasts[-1][1] == "success"


def test_server_admin_dialog_loads_tabs_and_console(qapp, ctx, monkeypatch):
    core = ctx.core
    sid = connect_fixture_server(core)
    server = core.server(sid)
    monkeypatch.setattr(core, "server_services", lambda server_id: [
        {"unit": "caddy.service", "active": "active", "sub": "running", "description": "Caddy"},
        {"unit": "xray.service", "active": "inactive", "sub": "dead", "description": "Xray"},
    ])
    monkeypatch.setattr(core, "server_service_logs", lambda *args, **kwargs: "log line")
    monkeypatch.setattr(core, "server_list_directory", lambda server_id, path: {
        "path": path,
        "entries": [{"name": "connections.json", "is_dir": False, "size": 3, "mtime": 1}],
        "roots": [],
    })
    monkeypatch.setattr(core, "server_firewall_status", lambda server_id: "Status: active\n")

    def fake_console(server_id, command, progress=None, timeout=120):
        if progress:
            progress("console line")
        return {"ok": True, "code": 0, "output": "console line\n", "error": ""}

    monkeypatch.setattr(core, "ssh_console", fake_console)
    dialog = ServerAdminDialog(None, ctx, server)
    assert dialog.tabs.count() == 5
    assert dialog.services_table.rowCount() == 2
    dialog.tabs.setCurrentIndex(1)
    settle(qapp, rounds=1)
    assert "log line" in dialog.logs_view.toPlainText()
    dialog.tabs.setCurrentIndex(2)
    settle(qapp, rounds=1)
    assert dialog.file_list.count() == 1
    dialog.tabs.setCurrentIndex(3)
    settle(qapp, rounds=1)
    assert "Status: active" in dialog.firewall_view.toPlainText()
    dialog.tabs.setCurrentIndex(4)
    settle(qapp, rounds=1)
    dialog.console_input.setText("echo test")
    dialog._run_console()
    assert wait_until(qapp, lambda: dialog._console_worker is None, timeout=5.0)
    console_text = dialog.console_view.toPlainText()
    assert "$ echo test" in console_text and "console line" in console_text
    dialog.close()


def test_panel_extras_dialog_state_and_routing_mode(qapp, ctx):
    sid = connect_fixture_server(ctx.core)
    server = ctx.core.server(sid)
    state = {
        "version": "v3.0.3", "domain": "203.0.113.9", "panel_path": "/panel-ip",
        "connections": [
            {"id": "vless-direct", "name": "VLESS", "protocol": "vless", "enabled": True},
            {"id": "awg31-primary", "name": "AWG", "protocol": "awg31", "enabled": True},
        ],
        "users": [{"id": "u-cdn", "name": "CDN user", "protocol": "vless", "cdn": {"enabled": True}}],
        "openflux": {"url": "https://docs.example.com/doc", "enabled": True, "ios_compatible": False},
        "openflux_profiles": [{
            "id": "0123456789abcdef", "name": "Профиль", "platform": "android",
            "enabled": True, "transport": "yandex",
        }],
        "routing": {
            "profiles": {"vless-direct": {
                "enabled": True, "ru_direct": True, "direct_domains": ["example.ru"],
            }},
            "awg_profiles": {"awg31-primary": {
                "mode": "custom", "allowed_ips": ["203.0.113.0/24"],
            }},
        },
    }
    dialog = PanelExtrasDialog(None, ctx, server, state)
    assert dialog.tabs.count() == 6
    assert not dialog.domain_attach_box.isHidden()
    assert dialog.domain_url.text() == "https://203.0.113.9/panel-ip"
    assert dialog.openflux_table.rowCount() == 1
    assert dialog.routing_combo.count() == 2
    assert "Российские сайты напрямую" in dialog.routing_current.text()
    assert "example.ru" in dialog.routing_current.text()
    assert dialog.cdn_combo.count() == 1
    awg_index = dialog.routing_combo.findData("awg31-primary")
    dialog.routing_combo.setCurrentIndex(awg_index)
    settle(qapp, rounds=1)
    assert not dialog.routing_awg_box.isHidden()
    assert dialog.routing_rules_box.isHidden()
    assert "203.0.113.0/24" in dialog.routing_current.text()
    dialog.close()

    readonly_server = dict(server, management_mode="readonly")
    readonly = PanelExtrasDialog(None, ctx, readonly_server, state)
    assert not readonly.domain_attach_button.isEnabled()
    assert not readonly.openflux_save.isEnabled()
    assert not readonly.routing_add.isEnabled()
    readonly.close()


def test_connect_existing_wizard_auto_flow(ctx, qapp, monkeypatch):
    core = ctx.core
    _patch_wizard_network(core, monkeypatch)
    backups_before = len(core.db.backups())
    history_before = len(core.db.update_history())
    wizard = ConnectWizard(None, ctx, {})
    assert set(wizard.mode_buttons) == {"A", "C"}
    assert "demo" not in wizard.fields_a
    _reach_step3(wizard, qapp, "203.0.113.77")
    assert wizard.scan["wpp_installed"] is True and wizard.scan["wpp_version"] == "v2.9.1"
    assert wizard.management_intent == "manage" and wizard.mode_radios["manage"].isChecked()
    assert all(c.isChecked() for c in wizard.import_checks.values())
    wizard._next()
    assert wizard.step == 4 and wizard.server_id, wizard.save_error.text_label.text()
    settle(qapp, rounds=2)
    server = core.server(wizard.server_id)
    assert server["kind"] == "existing" and server["host"] == "203.0.113.77"
    assert server["wpp_version"] == "v2.9.1" and server["management_mode"] == "manage"
    assert len(core.db.protocols(server["id"])) == 9
    assert len(core.db.users(server["id"])) == 4
    assert len(core.db.subscriptions(server["id"])) == 2
    assert len(core.db.nodes(server["id"])) == 1 and len(core.db.cascades(server["id"])) == 1
    # install.sh не запускался: новых бэкапов и установок нет.
    assert len(core.db.backups()) == backups_before
    assert len(core.db.update_history()) == history_before
    assert "существующий" in wizard.done_subtitle.text().lower()
    wizard.close()
    settle(qapp, rounds=2)


def test_connect_wizard_readonly_is_saved(ctx, qapp, monkeypatch):
    core = ctx.core
    _patch_wizard_network(core, monkeypatch)
    wizard = ConnectWizard(None, ctx, {})
    _reach_step3(wizard, qapp, "203.0.113.78")
    wizard.mode_radios["readonly"].setChecked(True)
    settle(qapp, rounds=2)
    assert wizard.management_intent == "readonly"
    wizard._next()
    settle(qapp, rounds=3)
    assert wizard.step == 4 and wizard.server_id
    server = core.server(wizard.server_id)
    assert server["management_mode"] == "readonly" and server["wpp_version"] == "v2.9.1"
    wizard.close()
    settle(qapp, rounds=2)


def test_connect_wizard_reinstall_requires_ack_and_does_not_run(ctx, qapp, monkeypatch):
    core = ctx.core
    _patch_wizard_network(core, monkeypatch)
    wizard = ConnectWizard(None, ctx, {})
    _reach_step3(wizard, qapp, "203.0.113.79")
    wizard.mode_radios["reinstall"].setChecked(True)
    settle(qapp, rounds=2)
    assert wizard.management_intent == "reinstall" and not wizard.reinstall_ack.isHidden()
    wizard._next()
    assert wizard.step == 3, "без подтверждения переустановки шаг не должен смениться"
    wizard.reinstall_ack.setChecked(True)
    settle(qapp, rounds=1)
    wizard._next()
    settle(qapp, rounds=3)
    assert wizard.step == 4 and wizard.server_id
    server = core.server(wizard.server_id)
    # Мастер только подключает существующий VPS; переустановка — отдельным подтверждением.
    assert server["wpp_version"] == "v2.9.1"
    assert not any(h["kind"] == "reinstall" for h in core.db.update_history(wizard.server_id))
    wizard.close()
    settle(qapp, rounds=2)


def test_connect_existing_mode_c_manual(ctx, qapp):
    wizard = ConnectWizard(None, ctx, {"mode": "C"})
    wizard.show()
    settle(qapp, rounds=2)
    assert wizard.mode == "C" and wizard.access_stack.currentIndex() == 1
    wizard.fields_c["name"].setText("Ручной VPS")
    wizard.fields_c["host"].setText("203.0.113.88")
    wizard.fields_c["password"].setText("manual-ssh-password")
    settle(qapp, rounds=1)
    wizard._next()  # сразу к ручной карте
    settle(qapp, rounds=2)
    assert wizard.step == 2 and wizard.scan is not None and wizard.scan["source"] == "manual"
    wizard.manual_version.setText("v3.0.0")
    wizard.manual_domain.setText("manual.example.com")
    wizard.manual_installed.setChecked(True)
    wizard._apply_manual()
    settle(qapp, rounds=2)
    assert wizard.scan["wpp_version"] == "v3.0.0" and wizard.scan["domain"] == "manual.example.com"
    assert any(p["code"] == "vless_reality" for p in wizard.scan["protocols"])
    wizard.confirm_map_check.setChecked(True)
    settle(qapp, rounds=1)
    wizard._next()
    assert wizard.step == 3
    wizard._next()
    settle(qapp, rounds=3)
    assert wizard.step == 4 and wizard.server_id
    server = ctx.core.server(wizard.server_id)
    assert server["wpp_version"] == "v3.0.0" and server["domain"] == "manual.example.com"
    assert server["management_mode"] == "manage"
    wizard.close()
    settle(qapp, rounds=2)


def test_new_server_wizard_adds_and_navigates_to_install(ctx, qapp, window, monkeypatch):
    _patch_wizard_network(ctx.core, monkeypatch)
    wizard = ConnectWizard(None, ctx, {"new_server": True, "host": "203.0.113.90"})
    wizard.show()
    settle(qapp, rounds=2)
    assert not wizard.stepper.isVisible()
    assert wizard.fields_a["host"].text() == "203.0.113.90"
    wizard.fields_a["name"].setText("Новый тест")
    wizard.fields_a["password"].setText("new-ssh-password")
    settle(qapp, rounds=2)
    wizard._check_connection()
    assert wait_until(qapp, lambda: wizard.connection_ok and not wizard._busy, timeout=8.0)
    settle(qapp, rounds=2)
    wizard._next()  # добавляет сервер и эмитит navigate('install')
    settle(qapp, rounds=4)
    found = [s for s in ctx.core.servers() if s["host"] == "203.0.113.90"]
    assert len(found) == 1 and found[0]["kind"] == "new" and not found[0]["wpp_installed"]
    assert wait_until(qapp, lambda: window.current_page_name == "install", timeout=4.0)
    page: InstallPage = window.pages["install"]
    assert page.selected_server_id == found[0]["id"]
    wizard.close()
    settle(qapp, rounds=2)


def test_install_page_real_new_server_flow(window, ctx, qapp):
    core = ctx.core
    sid = core.create_server(name="Новый VPS", host="192.0.2.88", password="ssh-install-secret", kind="new")
    fake = FakeSSHClient()
    core.ssh_client_factory = lambda cfg: fake
    window.navigate("install", {"server_id": sid})
    settle(qapp, rounds=3)
    page: InstallPage = window.pages["install"]
    assert page.selected_server_id == sid and page.step == 0
    page._next()  # версия
    settle(qapp, rounds=2)
    assert page.step == 1 and page.version_latest_radio.isChecked()
    page._next()  # параметры
    settle(qapp, rounds=2)
    assert page.step == 2
    assert page.target_mode_combo.currentData() == "ip" and page.ip_edit.text() == "192.0.2.88"
    page.email_edit.setText("admin@example.com")
    password = page.password_edit.text()
    assert len(password) >= 12
    page._next()  # предпросмотр команды
    settle(qapp, rounds=2)
    assert page.step == 3
    command = page.command_code.toPlainText()
    assert "WEB_PANEL_PROXY_DOMAIN=" in command and "192.0.2.88" in command
    assert "WEB_PANEL_PROXY_ACME_EMAIL=" in command and "admin@example.com" in command
    assert "bash -c \"$wpp\" -- v3.0.3" in command
    assert password not in command and password not in page.command_summary.toPlainText()
    assert "WEB_PANEL_PROXY_DOMAIN" not in page.command_canonical.toPlainText()  # README-команда без переменных
    page.command_confirm.setChecked(True)
    settle(qapp, rounds=1)
    page._next()  # старт установки
    assert wait_until(qapp, lambda: page.step == 5 and page.result is not None, timeout=15.0), "установка не завершилась"
    settle(qapp, rounds=2)
    result = page.result
    server = ctx.core.server(sid)
    assert server["wpp_installed"] == 1 and server["wpp_version"] == "v3.0.3"
    assert server["panel_url"] == "https://192.0.2.88" and server["domain"] == ""
    assert result["version"] == "v3.0.3" and result["login"] == "admin"
    assert ctx.core.secrets.get("panel_password", sid) == password
    assert password not in "\n".join(l["details"] for l in ctx.core.db.logs(200))
    assert any(h["kind"] == "install" and h["status"] == "done" and h["server_id"] == sid for h in ctx.core.db.update_history(sid))
    # После чистой установки локальная инвентаризация пуста до пересканирования.
    assert ctx.core.db.protocols(sid) == [] and ctx.core.db.users(sid) == []


def test_install_existing_requires_confirmation_and_does_not_start(ctx, qapp):
    sid = connect_fixture_server(ctx.core)
    page = InstallPage(ctx)
    page._payload = {"server_id": sid, "reinstall": True}
    page._go_step(0)
    settle(qapp, rounds=2)
    assert page.selected_server_id == sid
    assert not page.reinstall_ack.isHidden()
    assert not page.next_button.isEnabled(), "без подтверждения переустановки нельзя идти дальше"
    page.reinstall_ack.setChecked(True)
    settle(qapp, rounds=1)
    assert page.next_button.isEnabled()
    page.close()
    settle(qapp, rounds=2)


def test_assistant_ui_executes_backup_and_does_not_auto_run_destructive(window, ctx, qapp):
    core = ctx.core
    sid = connect_fixture_server(core)
    core.ssh_client_factory = lambda cfg: FakeSSHClient()
    window.navigate("assistant", {})
    settle(qapp, rounds=3)
    page: AssistantPage = window.pages["assistant"]
    page._send_text("Сделай бэкап")
    assert wait_until(qapp, lambda: page.current_plan is not None and [s["tool"] for s in page.current_plan.get("steps", [])] == ["backup"], timeout=5.0)
    settle(qapp, rounds=2)
    plan = page.current_plan
    assert plan is not None and plan["requires_confirmation"] is False
    page._execute_plan(skip_confirm=True)
    assert wait_until(qapp, lambda: not page._plan_running and page.current_plan and all(s["status"] == "done" for s in page.current_plan["steps"]), timeout=10.0), page._plan_error
    settle(qapp, rounds=2)
    backups = core.db.backups(sid)
    assert len(backups) == 1
    # Опасный план требует подтверждения и автоматически не выполняется.
    page._send_text("Сделай бэкап и удали панель с VPS №1")
    assert wait_until(qapp, lambda: page.current_plan is not None and page.current_plan.get("intent") == "uninstall", timeout=5.0)
    settle(qapp, rounds=2)
    plan = page.current_plan
    assert plan["requires_confirmation"] is True
    assert [s["tool"] for s in plan["steps"]] == ["backup", "uninstall_panel"]
    assert plan["server_id"] == sid
    assert not page.plan_warning.isHidden()
    assert len(core.db.backups(sid)) == 1
    assert core.server(sid)["wpp_installed"] == 1
    page._set_plan(None)
    settle(qapp, rounds=1)


def test_assistant_ui_protocol_change_plan_opens_panel_only(window, ctx, qapp):
    core = ctx.core
    sid = connect_fixture_server(core)
    window.navigate("assistant", {})
    settle(qapp, rounds=3)
    page: AssistantPage = window.pages["assistant"]
    page._send_text("Создай пользователя test-ai")
    assert wait_until(qapp, lambda: page.current_plan is not None and page.current_plan.get("intent") == "open_panel", timeout=5.0)
    settle(qapp, rounds=2)
    plan = page.current_plan
    assert [s["tool"] for s in plan["steps"]] == ["open_panel"]
    assert plan["steps"][0]["args"]["server_id"] == sid
    assert "веб-панели" in plan["reply"].lower()
    # Никакой локальной «имитации» создания пользователя не произошло.
    assert all(u["name"] != "test-ai" for u in core.db.users(sid))


def test_assistant_ui_diagnostics_plan_executes_scan_and_drift(window, ctx, qapp, monkeypatch):
    core = ctx.core
    connect_fixture_server(core)
    core.ssh_client_factory = lambda cfg: FakeSSHClient()
    monkeypatch.setattr("wpp_desktop.core.live_scan", lambda *args, **kwargs: copy.deepcopy(sample_scan(extra_drift=True)))
    window.navigate("assistant", {})
    settle(qapp, rounds=2)
    page: AssistantPage = window.pages["assistant"]
    page._send_text("Проверь, не сломалось ли что-то на сервере после моих правок")
    assert wait_until(qapp, lambda: page.current_plan is not None and page.current_plan.get("intent") == "drift", timeout=5.0)
    settle(qapp, rounds=2)
    page._execute_plan(skip_confirm=True)
    assert wait_until(qapp, lambda: not page._plan_running and page.current_plan and all(s["status"] == "done" for s in page.current_plan["steps"]), timeout=15.0), page._plan_error
    settle(qapp, rounds=2)
    assert page._plan_error is None


def test_updates_page_offer_and_history(window, ctx, qapp):
    core = ctx.core
    sid = connect_fixture_server(core, version="v2.9.1")
    fake = FakeSSHClient()
    core.ssh_client_factory = lambda cfg: fake
    core.update_panel(sid, "v3.0.2")
    core.rollback_panel(sid, "v2.9.1")
    sid2 = connect_fixture_server(core, name="Хельсинки", host="203.0.113.45", version="v3.0.3",
                                  domain="panel.hel.example.com")
    window.navigate("updates", {"server_id": sid})
    settle(qapp, rounds=3)
    page = window.pages["updates"]
    assert page.current_server_id == sid
    assert "v3.0.3" in page.action_button.text()
    assert page.history_table.rowCount() >= 2
    assert page.backups_table.rowCount() >= 2
    servers = [page.server_combo.itemData(i) for i in range(page.server_combo.count())]
    assert sid in servers and sid2 in servers
    page.server_combo.setCurrentIndex(page.server_combo.findData(sid2))
    settle(qapp, rounds=2)
    assert page.current_version_label.text() == "v3.0.3"
    assert page.current_server_id == sid2


def test_logs_export_ui_free(window, ctx, qapp, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog
    core = ctx.core
    sid = connect_fixture_server(core)
    core.ssh_client_factory = lambda cfg: FakeSSHClient()
    core.create_backup(sid, note="Тестовая копия для журнала")
    window.navigate("logs", {})
    settle(qapp, rounds=3)
    page = window.pages["logs"]
    assert page.table.rowCount() >= 3
    page.search.edit.setText("резервная копия")
    settle(qapp, rounds=2)
    assert page.table.rowCount() >= 1 and all("резервная копия" in (r["action"].lower() + r["details"].lower()) for r in page._filtered)
    target = tmp_path / "logs.csv"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), "CSV (*.csv)"))
    page._export("csv")
    settle(qapp, rounds=2)
    assert target.is_file()
    content = target.read_text(encoding="utf-8-sig")
    assert "Время (UTC)" in content
    assert "Создана резервная копия" in content
    page._reset_filters()
    settle(qapp, rounds=2)
    assert page.table.rowCount() >= 3


def test_settings_master_password_dialog_and_ai_save(window, ctx, qapp):
    window.navigate("settings", {})
    settle(qapp, rounds=3)
    page = window.pages["settings"]
    assert page.master_badge.text() == "Не задан"
    page.profile_edit.setText("Тестовый Админ")
    page._save_profile()
    settle(qapp, rounds=2)
    assert ctx.core.setting("profile_name") == "Тестовый Админ"
    # AI: включаем OpenAI, сохраняем ключ.
    page = window.pages["settings"]
    page.ai_provider.setCurrentIndex(page.ai_provider.findData("openai"))
    settle(qapp, rounds=1)
    page.ai_base.setText("https://api.example.com/v1")
    page.ai_model.setText("test-model")
    page.ai_key.setText("sk-test-secret-123456")
    page._save_ai()
    settle(qapp, rounds=2)
    assert ctx.core.setting("ai_provider") == "openai" and ctx.core.setting("ai_model") == "test-model"
    assert ctx.core.secrets.get("ai_api_key", "app") == "sk-test-secret-123456"
    # Переключаем обратно на локальный планировщик, чтобы не делать сетевых вызовов.
    page = window.pages["settings"]
    page.ai_provider.setCurrentIndex(page.ai_provider.findData("off"))
    page._save_ai()
    settle(qapp, rounds=2)
    assert ctx.core.setting("ai_provider") == "off"
    # Смена темы через настройки перестраивает окно.
    page = window.pages["settings"]
    page.theme_combo.setCurrentIndex(page.theme_combo.findData("light"))
    page.lang_combo.setCurrentIndex(page.lang_combo.findData("en"))
    page._save_appearance()
    assert wait_until(qapp, lambda: palette()["name"] == "light", timeout=3.0)
    settle(qapp, rounds=4)
    assert palette()["name"] == "light" and window.current_page_name == "settings"
    assert ctx.core.setting("language") == "en"
    # Возвращаем тёмную тему и русский язык для следующих тестов.
    ctx.core.db.set_setting("theme", "dark")
    ctx.core.db.set_setting("language", "ru")
    ctx.language = "ru"
    from wpp_desktop.i18n import set_language
    set_language("ru")
    window._rebuild_for_settings()
    settle(qapp, rounds=4)
    assert palette()["name"] == "dark"
    assert window.current_page_name == "settings"


def test_backup_password_dialog_validation(qapp):
    from PySide6.QtWidgets import QDialog
    from wpp_desktop.pages.settings import BackupPasswordDialog

    create = BackupPasswordDialog(None, restore=False)
    assert create.confirm_edit is not None
    create.password_edit.setText("short")
    create.confirm_edit.setText("short")
    create._save()
    assert create.result() != QDialog.DialogCode.Accepted
    assert "не менее 8" in create.error_label.text()

    create.password_edit.setText("long-enough-pass")
    create.confirm_edit.setText("different-pass")
    create._save()
    assert create.result() != QDialog.DialogCode.Accepted
    assert "не совпадают" in create.error_label.text()

    create.confirm_edit.setText("long-enough-pass")
    create._save()
    assert create.result() == QDialog.DialogCode.Accepted
    assert create.password() == "long-enough-pass"
    create.close()

    restore = BackupPasswordDialog(None, restore=True)
    assert restore.confirm_edit is None
    restore.password_edit.setText("restore-pass-123")
    restore._save()
    assert restore.result() == QDialog.DialogCode.Accepted
    assert restore.password() == "restore-pass-123"
    restore.close()


def test_settings_full_backup_create_wiring(window, ctx, qapp, monkeypatch, tmp_path):
    from pathlib import Path
    import wpp_desktop.pages.settings as settings_module
    from PySide6.QtWidgets import QFileDialog

    core = ctx.core
    connect_fixture_server(core)
    core.secrets.set("ai_api_key", "app", "sk-ui-create-secret")
    window.navigate("settings", {})
    settle(qapp, rounds=2)
    page = window.pages["settings"]
    assert page.create_full_backup_button.isEnabled()
    assert page.restore_full_backup_button.isEnabled()
    assert "резервную копию" in page.create_full_backup_button.text()
    assert "Восстановить" in page.restore_full_backup_button.text()
    default_backup = Path(page._full_backup_default_path())
    assert default_backup.parent.resolve() == core.data_dir.resolve()
    assert default_backup.name.startswith("wpp-desktop-full-backup-")
    assert default_backup.suffix == ".wppbackup"

    destination_without_extension = tmp_path / "ui-full-backup"
    password_calls = []
    messages = []
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName",
        lambda *args, **kwargs: (str(destination_without_extension), "Полная резервная копия"),
    )
    monkeypatch.setattr(
        page, "_ask_backup_password",
        lambda *, restore: password_calls.append(restore) or "backup-pass-1234",
    )
    monkeypatch.setattr(
        page, "message",
        lambda *args, **kwargs: messages.append((args, kwargs)) or 0,
    )
    monkeypatch.setattr(settings_module, "OperationDialog", ImmediateOperationDialog)

    page._create_full_backup()
    destination = tmp_path / "ui-full-backup.wppbackup"
    assert destination.is_file()
    assert password_calls == [False]
    assert messages and messages[-1][0][0] == "Полная резервная копия создана"
    assert "Серверов: 1" in messages[-1][0][1]
    assert "backup-pass-1234" not in destination.read_bytes().decode("latin-1", errors="ignore")
    assert any(
        "Создана полная резервная копия профиля" in row["action"]
        for row in core.db.logs(100)
    )


def test_settings_full_backup_restore_wiring(window, ctx, qapp, monkeypatch, tmp_path):
    import wpp_desktop.pages.settings as settings_module
    from PySide6.QtWidgets import QFileDialog
    from wpp_desktop.context import AppContext

    source_core = ctx.core
    sid = connect_fixture_server(source_core)
    source_core.secrets.set("ai_api_key", "app", "sk-ui-restore-secret")
    source_core.db.set_setting("profile_name", "UI-перенос")
    destination = tmp_path / "ui-restore.wppbackup"
    source_core.create_full_backup(destination, "backup-pass-1234")

    target_ctx = AppContext(tmp_path / "target-ui-profile")
    page = settings_module.SettingsPage(target_ctx)
    messages = []
    confirm_calls = []
    password_calls = []
    events = []
    target_ctx.data_changed.connect(lambda topic: events.append(topic))
    try:
        monkeypatch.setattr(
            QFileDialog, "getOpenFileName",
            lambda *args, **kwargs: (str(destination), "Полная резервная копия"),
        )
        monkeypatch.setattr(
            page, "confirm",
            lambda *args, **kwargs: confirm_calls.append((args, kwargs)) or True,
        )
        monkeypatch.setattr(
            page, "_ask_backup_password",
            lambda *, restore: password_calls.append(restore) or "backup-pass-1234",
        )
        monkeypatch.setattr(
            page, "message",
            lambda *args, **kwargs: messages.append((args, kwargs)) or 0,
        )
        monkeypatch.setattr(settings_module, "OperationDialog", ImmediateOperationDialog)

        page._restore_full_backup()
        assert target_ctx.core.server(sid) is not None
        assert target_ctx.core.setting("profile_name") == "UI-перенос"
        assert target_ctx.core.secrets.get("ai_api_key", "app") == "sk-ui-restore-secret"
        assert password_calls == [True]
        assert confirm_calls and confirm_calls[0][1]["require_text"] == "ВОССТАНОВИТЬ"
        assert messages and messages[-1][0][0] == "Профиль восстановлен"
        body = messages[-1][0][1]
        assert "Перезапустите приложение" in body
        assert "Мастер-пароль" in body
        assert events == ["servers", "logs", "backups", "updates", "dashboard", "settings"]

        errors = []
        monkeypatch.setattr(page, "error", lambda title, message: errors.append((title, message)))
        page._restore_full_backup()
        assert errors and errors[-1][0] == "Восстановление недоступно"
        assert "серверов" in errors[-1][1]
        assert "удалите серверы" in errors[-1][1] and "отвяжите" not in errors[-1][1]
    finally:
        page.close()
        target_ctx.close()
