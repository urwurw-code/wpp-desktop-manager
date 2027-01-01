"""Создаёт иллюстрации для README из реального приложения (offscreen).

Данные для скриншотов синтетические и создаются только этим скриптом через
тестовые фикстуры (RFC 5737, .example.com). В приложение демо-данные не входят.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("WPP_DESKTOP_SKIP_ONBOARDING", "1")
if os.name == "nt" and Path("C:/Windows/Fonts").is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PySide6.QtCore import QCoreApplication, QEvent  # noqa: E402
from PySide6.QtGui import QFont  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from tests.factories import (  # noqa: E402
    FakeSSHClient,
    connect_fixture_server,
    probe_output,
    sample_scan,
)
from wpp_desktop.context import AppContext  # noqa: E402
from wpp_desktop.discovery import connection_checks  # noqa: E402
from wpp_desktop.main_window import MainWindow  # noqa: E402
from wpp_desktop.theme import apply_app_palette, build_qss  # noqa: E402
from wpp_desktop.wizard_connect import ConnectWizard  # noqa: E402

OUT = ROOT / "docs" / "screenshots"


def settle(app, rounds: int = 4, delay: float = 0.025) -> None:
    for _ in range(rounds):
        app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        time.sleep(delay)


def wait(app, predicate, timeout: float = 12.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        if predicate():
            return True
        time.sleep(0.03)
    return bool(predicate())


def shot(widget, name: str) -> None:
    widget.grab().save(str(OUT / name))
    print("saved", name)


def prepare_profile(ctx) -> str:
    """Наполняет временный профиль синтетическими данными (не демо-режим)."""
    core = ctx.core
    main_id = connect_fixture_server(
        core, name="Франкфурт · основной", host="203.0.113.42", version="v2.9.1",
    )
    core.ssh_client_factory = lambda cfg: FakeSSHClient()
    core.update_panel(main_id, "v3.0.2")
    core.rollback_panel(main_id, "v2.9.1")
    connect_fixture_server(
        core, name="Хельсинки · edge", host="203.0.113.45", version="v3.0.3",
        domain="panel.hel.example.com",
    )
    return core.create_server(
        name="Москва · резерв", host="192.0.2.88", password="screenshot-only-ssh-password", kind="new",
    )


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    ctx = AppContext(Path(tempfile.mkdtemp(prefix="wpp-shots-")))
    ctx.core.db.set_setting("onboarding_done", 1)
    new_server_id = prepare_profile(ctx)
    apply_app_palette(app)
    app.setStyleSheet(build_qss("dark"))
    window = MainWindow(ctx)
    window.resize(1500, 940)
    window.show()
    settle(app, rounds=5)

    for name, title in (
        ("dashboard", "01-dashboard.png"), ("servers", "02-servers.png"),
        ("updates", "07-updates.png"), ("logs", "08-logs.png"), ("settings", "09-settings-security.png"),
    ):
        window.navigate(name, {})
        settle(app, rounds=4)
        shot(window, title)

    # Настройки → Конфигурация и данные: карточка полной резервной копии профиля.
    window.navigate("settings", {})
    settle(app, rounds=3)
    settings_page = window.pages["settings"]
    settings_page.nav.setCurrentRow(4)
    settle(app, rounds=4)
    shot(window, "09b-settings-full-backup.png")

    # Панель: инвентаризация только для чтения.
    window.navigate("panel", {})
    settle(app, rounds=4)
    page = window.pages["panel"]
    for index, title in (
        (0, "04-panel-protocols.png"), (1, "05-panel-users.png"),
        (5, "06-panel-domain.png"), (6, "06b-panel-ports.png"),
    ):
        page.tabs.setCurrentIndex(index)
        settle(app, rounds=4)
        shot(window, title)

    # Ассистент: показываем план обновления до выполнения (только после подтверждения).
    window.navigate("assistant", {})
    settle(app, rounds=4)
    assistant = window.pages["assistant"]
    assistant._send_text("Обнови панель до v3.0.3")
    wait(
        app,
        lambda: assistant.current_plan is not None and assistant.current_plan.get("intent") == "update",
        timeout=6.0,
    )
    settle(app, rounds=6)
    shot(window, "10-assistant-plan.png")

    # Предпросмотр точной команды установки на новый VPS.
    window.navigate("install", {"server_id": new_server_id})
    settle(app, rounds=4)
    install = window.pages["install"]
    shot(window, "03-install-server.png")
    install._next()
    settle(app, rounds=2)
    install._next()
    settle(app, rounds=2)
    install.email_edit.setText("admin@example.com")
    install._next()
    settle(app, rounds=4)
    shot(window, "11-install-command.png")

    # Светлая тема.
    ctx.core.db.set_setting("theme", "light")
    window._rebuild_for_settings()
    settle(app, rounds=5)
    window.navigate("dashboard", {})
    settle(app, rounds=4)
    window.toast_label.hide()
    shot(window, "12-dashboard-light.png")
    ctx.core.db.set_setting("theme", "dark")
    window._rebuild_for_settings()
    settle(app, rounds=5)
    window.close()
    settle(app, rounds=2)

    # Мастер подключения существующего VPS: сеть заменена тестовыми фикстурами.
    core = ctx.core
    core.test_connection = lambda fields: {"ok": True, "checks": connection_checks(probe_output())}

    def fake_scan(fields, progress=None):
        if progress:
            progress("ssh", "SSH: тестовое подключение")
            progress("inventory", "Инвентаризация: данные прочитаны")
        return sample_scan(fields["host"], version="v2.9.1")

    core.scan_with_fields = fake_scan
    wizard = ConnectWizard(None, ctx, {})
    wizard.resize(1120, 820)
    wizard.show()
    settle(app, rounds=3)
    wizard.fields_a["name"].setText("Будапешт · тест")
    wizard.fields_a["host"].setText("203.0.113.77")
    wizard.fields_a["password"].setText("screenshot-only-password")
    settle(app, rounds=2)
    wizard._check_connection()
    wait(app, lambda: wizard.connection_ok and not wizard._busy)
    settle(app, rounds=4)
    shot(wizard, "13-connect-access.png")
    wizard._next()
    wait(app, lambda: wizard.scan is not None and not wizard._busy)
    settle(app, rounds=4)
    wizard._next()
    settle(app, rounds=4)
    shot(wizard, "14-connect-map.png")
    wizard.confirm_map_check.setChecked(True)
    settle(app, rounds=2)
    wizard._next()
    settle(app, rounds=4)
    shot(wizard, "15-connect-mode.png")
    wizard._next()
    wait(app, lambda: wizard.step == 4 and wizard.server_id)
    settle(app, rounds=5)
    shot(wizard, "16-connect-done.png")
    wizard.close()
    settle(app, rounds=2)
    ctx.close()
    print("all screenshots saved to", OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
