from __future__ import annotations

import copy

from tests.conftest import settle, wait_until
from tests.factories import (
    FakeSSHClient,
    connect_fixture_server,
    probe_output,
    sample_scan,
)
from wpp_desktop.config import PORT_SPECS, PROTOCOL_CATALOG
from wpp_desktop.discovery import connection_checks
from wpp_desktop.pages.assistant import AssistantPage
from wpp_desktop.pages.install import InstallPage
from wpp_desktop.theme import palette
from wpp_desktop.wizard_connect import ConnectWizard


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


def test_panel_is_readonly_inventory(window, ctx, qapp):
    sid = connect_fixture_server(ctx.core)
    window.navigate("panel", {})
    settle(qapp, rounds=3)
    page = window.pages["panel"]
    assert page.current_server()["id"] == sid
    assert page.proto_table.rowCount() == len(PROTOCOL_CATALOG)
    assert page.users_table.rowCount() == 4
    assert page.subs_table.rowCount() == 2
    assert page.cascade_table.rowCount() == 1
    assert page.ports_table.rowCount() == len(PORT_SPECS)
    # На странице больше нет кнопок создания/редактирования данных панели.
    for name in ("add_user_button", "add_sub_button", "add_node_button", "add_cascade_button", "fill_demo_button"):
        assert not hasattr(page, name), name
    assert page.proto_hint.text() == "Только просмотр · изменения в веб-панели"
    assert page.proto_summary.text().endswith(f"из {len(PROTOCOL_CATALOG)}")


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
