from __future__ import annotations

import time

from PySide6.QtCore import Qt

from conftest import settle, wait_until
from wpp_desktop.pages.assistant import AssistantPage
from wpp_desktop.pages.install import InstallPage
from wpp_desktop.theme import palette
from wpp_desktop.wizard_connect import ConnectWizard


def test_all_pages_navigate(window, qapp):
    for name, title_part in (
        ("dashboard", "Дашборд"), ("servers", "Серверы"), ("install", "Установка"), ("panel", "Панель"),
        ("assistant", "AI-ассистент"), ("updates", "Обновления"), ("logs", "Логи"), ("settings", "Настройки"),
    ):
        window.navigate(name, {})
        settle(qapp, rounds=2)
        assert window.stack.currentWidget() is window.pages[name]
        assert title_part in window.top_title.text()
    # 7 вкладок панели
    window.navigate("panel", {})
    settle(qapp, rounds=2)
    assert window.pages["panel"].tabs.count() == 7
    # Переключение вкладок не падает.
    for i in range(7):
        window.pages["panel"].tabs.setCurrentIndex(i)
        settle(qapp, rounds=2)
    assert window.pages["panel"].current_server()["id"] == "srv-demo-fra"


def test_connect_existing_wizard_demo_flow(ctx, qapp):
    core = ctx.core
    backups_before = len(core.db.backups())
    history_before = len(core.db.update_history())
    wizard = ConnectWizard(None, ctx, {})
    wizard.show()
    settle(qapp, rounds=2)
    # Шаг 1: демо-стенд, проверка подключения.
    wizard._fill_demo()
    assert wait_until(qapp, lambda: wizard.connection_ok and not wizard._busy, timeout=6.0), "проверка подключения не завершилась"
    assert wizard.fields_a["host"].text() == "203.0.113.77"
    settle(qapp, rounds=2)
    wizard._next()  # сканирование
    assert wizard.step == 1
    assert wait_until(qapp, lambda: wizard.scan is not None and not wizard._busy, timeout=10.0), "сканирование не завершилось"
    settle(qapp, rounds=2)
    assert wizard.scan["wpp_installed"] is True and wizard.scan["wpp_version"] == "v2.9.1"
    assert wizard.map_widget.tree.topLevelItemCount() == 1
    wizard._next()  # карта
    assert wizard.step == 2
    wizard.confirm_map_check.setChecked(True)
    settle(qapp, rounds=1)
    wizard._next()  # режим
    assert wizard.step == 3
    assert wizard.management_intent == "manage" and wizard.mode_radios["manage"].isChecked()
    assert all(c.isChecked() for c in wizard.import_checks.values())
    wizard._next()  # импорт и сохранение на одном шаге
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
    assert not any(h["kind"] == "install" and h["server_id"] == server["id"] for h in core.db.update_history())
    assert "Существующий" in wizard.done_subtitle.text() or "существующий" in wizard.done_subtitle.text().lower()
    wizard.close()
    settle(qapp, rounds=2)


def test_connect_wizard_readonly_disables_changes_and_reinstall_requires_ack(ctx, qapp):
    wizard = ConnectWizard(None, ctx, {})
    wizard.show()
    settle(qapp, rounds=2)
    wizard._fill_demo()
    assert wait_until(qapp, lambda: wizard.connection_ok and not wizard._busy, timeout=6.0)
    wizard._next()
    assert wait_until(qapp, lambda: wizard.scan is not None and not wizard._busy, timeout=10.0)
    settle(qapp, rounds=2)
    wizard._next()
    wizard.confirm_map_check.setChecked(True)
    wizard._next()
    # Выбираем read-only
    wizard.mode_radios["readonly"].setChecked(True)
    settle(qapp, rounds=1)
    assert wizard.management_intent == "readonly"
    # Выбираем переустановку: без подтверждения дальше нельзя.
    wizard.mode_radios["reinstall"].setChecked(True)
    settle(qapp, rounds=1)
    assert wizard.management_intent == "reinstall" and wizard.reinstall_ack.isVisible()
    wizard._next()
    assert wizard.step == 3, "без подтверждения переустановки шаг не должен смениться"
    wizard.reinstall_ack.setChecked(True)
    settle(qapp, rounds=1)
    wizard._next()
    settle(qapp, rounds=2)
    # Сохранение НЕ переустанавливает панель, даже если выбран режим reinstall.
    assert wizard.step == 4 and wizard.server_id
    server = ctx.core.server(wizard.server_id)
    assert server["wpp_version"] == "v2.9.1"
    assert not any(h["kind"] == "reinstall" for h in ctx.core.db.update_history(wizard.server_id))
    wizard.close()
    settle(qapp, rounds=2)


def test_connect_existing_mode_c_manual(ctx, qapp):
    wizard = ConnectWizard(None, ctx, {"mode": "C"})
    wizard.show()
    settle(qapp, rounds=2)
    assert wizard.mode == "C" and wizard.access_stack.currentIndex() == 2
    wizard.fields_c["name"].setText("Ручной demo")
    wizard.fields_c["host"].setText("203.0.113.88")
    wizard.fields_c["password"].setText("demo")
    wizard.fields_c["demo"].setChecked(True)
    wizard.fields_c["demo"].setChecked(False)
    wizard.fields_c["demo"].setChecked(True)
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
    wizard._next()
    settle(qapp, rounds=2)
    assert wizard.step == 4 and wizard.server_id
    server = ctx.core.server(wizard.server_id)
    assert server["wpp_version"] == "v3.0.0" and server["domain"] == "manual.example.com"
    assert server["management_mode"] == "manage"
    wizard.close()
    settle(qapp, rounds=2)


def test_new_server_wizard_adds_and_navigates_to_install(ctx, qapp, window):
    ctx.navigate.connect(lambda name, payload: None)
    wizard = ConnectWizard(None, ctx, {"new_server": True, "host": "203.0.113.90"})
    wizard.show()
    settle(qapp, rounds=2)
    assert not wizard.stepper.isVisible()
    assert wizard.fields_a["host"].text() == "203.0.113.90"
    wizard.fields_a["name"].setText("Новый тест")
    wizard.fields_a["password"].setText("demo")
    wizard.fields_a["demo"].setChecked(True)
    settle(qapp, rounds=2)
    wizard._check_connection()
    assert wait_until(qapp, lambda: wizard.connection_ok and not wizard._busy, timeout=6.0)
    settle(qapp, rounds=2)
    wizard._next()  # добавляет сервер и эмитит navigate('install')
    settle(qapp, rounds=3)
    found = [s for s in ctx.core.servers() if s["host"] == "203.0.113.90"]
    assert len(found) == 1 and found[0]["kind"] == "new" and not found[0]["wpp_installed"]
    # MainWindow получил navigate('install', {'server_id': ...}) и открыл мастер установки.
    assert window.current_page_name == "install"
    page: InstallPage = window.pages["install"]
    assert page.selected_server_id == found[0]["id"]
    wizard.close()
    settle(qapp, rounds=2)


def test_install_page_demo_new_server_flow(window, ctx, qapp):
    window.navigate("install", {"server_id": "srv-demo-msk"})
    settle(qapp, rounds=3)
    page: InstallPage = window.pages["install"]
    assert page.selected_server_id == "srv-demo-msk" and page.step == 0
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
    assert wait_until(qapp, lambda: page.step == 5 and page.result is not None, timeout=10.0), "установка не завершилась"
    settle(qapp, rounds=2)
    result = page.result
    server = ctx.core.server("srv-demo-msk")
    assert server["wpp_installed"] == 1 and server["wpp_version"] == "v3.0.3"
    assert server["panel_url"] == "https://192.0.2.88" and server["domain"] == ""
    assert result["version"] == "v3.0.3" and result["login"] == "admin"
    assert ctx.core.secrets.get("panel_password", "srv-demo-msk") == password
    assert password not in "\n".join(l["details"] for l in ctx.core.db.logs(200))
    assert any(h["kind"] == "install" and h["status"] == "done" and h["server_id"] == "srv-demo-msk" for h in ctx.core.db.update_history("srv-demo-msk"))
    assert len(ctx.core.db.protocols("srv-demo-msk")) == 10


def test_install_existing_requires_confirmation_and_does_not_start(ctx, qapp):
    # Через страницу: без подтверждения переустановка не запускается.
    page = InstallPage(ctx)
    page._payload = {"server_id": "srv-demo-fra", "reinstall": True}
    page._go_step(0)
    settle(qapp, rounds=2)
    assert page.selected_server_id == "srv-demo-fra"
    assert page.reinstall_ack.isVisible() or page.reinstall_ack.isHidden() is False
    assert not page.next_button.isEnabled(), "без подтверждения переустановки нельзя идти дальше"
    page.reinstall_ack.setChecked(True)
    settle(qapp, rounds=1)
    assert page.next_button.isEnabled()
    page.close()
    settle(qapp, rounds=2)


def test_assistant_ui_plans_and_executes_demo_user(window, ctx, qapp):
    window.navigate("assistant", {})
    settle(qapp, rounds=3)
    page: AssistantPage = window.pages["assistant"]
    page._send_text("Создай пользователя test-ai с лимитом 5 ГБ")
    assert wait_until(qapp, lambda: page.current_plan is not None and [s["tool"] for s in page.current_plan.get("steps", [])] == ["create_user"], timeout=4.0)
    settle(qapp, rounds=2)
    plan = page.current_plan
    assert plan is not None and plan["requires_confirmation"] is False
    page._execute_plan(skip_confirm=True)
    assert wait_until(qapp, lambda: not page._plan_running and page.current_plan and all(s["status"] == "done" for s in page.current_plan["steps"]), timeout=8.0), page._plan_error
    settle(qapp, rounds=2)
    user = next((u for u in ctx.core.db.users("srv-demo-fra") if u["name"] == "test-ai"), None)
    assert user is not None and user["traffic_limit_gb"] == 5.0
    # Опасный план требует подтверждения и автоматически не выполняется.
    users_hel = len(ctx.core.db.users("srv-demo-hel"))
    page._send_text("Сделай бэкап и удали панель с VPS №2")
    assert wait_until(qapp, lambda: page.current_plan is not None and page.current_plan.get("intent") == "uninstall", timeout=4.0)
    settle(qapp, rounds=2)
    plan = page.current_plan
    assert plan["requires_confirmation"] is True
    assert [s["tool"] for s in plan["steps"]] == ["backup", "uninstall_panel"]
    assert plan["server_id"] == "srv-demo-hel"
    assert page.plan_warning.isVisible() or not page.plan_warning.isHidden()
    # Никаких изменений до нажатия кнопки подтверждения.
    assert len(ctx.core.db.users("srv-demo-hel")) == users_hel
    assert ctx.core.server("srv-demo-hel")["wpp_installed"] == 1
    page._set_plan(None)
    settle(qapp, rounds=1)


def test_assistant_ui_diagnostics_plan_executes_drift_report(window, ctx, qapp):
    window.navigate("assistant", {})
    settle(qapp, rounds=2)
    page: AssistantPage = window.pages["assistant"]
    page._send_text("Проверь, не сломалось ли что-то на сервере после моих правок")
    assert wait_until(qapp, lambda: page.current_plan is not None and page.current_plan.get("intent") == "drift", timeout=4.0)
    settle(qapp, rounds=2)
    # Сервер по умолчанию — Франкфурт. Проверим, что шаги завершаются без ошибок.
    page._execute_plan(skip_confirm=True)
    assert wait_until(qapp, lambda: not page._plan_running and page.current_plan and all(s["status"] == "done" for s in page.current_plan["steps"]), timeout=12.0), page._plan_error
    settle(qapp, rounds=2)
    assert page._plan_error is None


def test_updates_page_offer_and_history(window, ctx, qapp):
    window.navigate("updates", {"server_id": "srv-demo-fra"})
    settle(qapp, rounds=3)
    page = window.pages["updates"]
    assert page.current_server_id == "srv-demo-fra"
    assert "v3.0.3" in page.action_button.text()
    assert page.history_table.rowCount() >= 2
    assert page.backups_table.rowCount() >= 1
    # Откат из истории другого сервера выбирает его сервер и версию.
    servers = [page.server_combo.itemData(i) for i in range(page.server_combo.count())]
    assert "srv-demo-fra" in servers and "srv-demo-hel" in servers
    # Переключение на Хельсинки показывает актуальную версию.
    page.server_combo.setCurrentIndex(page.server_combo.findData("srv-demo-hel"))
    settle(qapp, rounds=2)
    assert page.current_version_label.text() == "v3.0.3"
    assert page.current_server_id == "srv-demo-hel"


def test_logs_export_ui_free(window, ctx, qapp, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QFileDialog
    window.navigate("logs", {})
    settle(qapp, rounds=3)
    page = window.pages["logs"]
    assert page.table.rowCount() >= 8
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
    assert page.table.rowCount() >= 8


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
