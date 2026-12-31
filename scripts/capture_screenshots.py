"""Создаёт иллюстрации для README из реального приложения (offscreen, демо-данные)."""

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

from wpp_desktop.context import AppContext  # noqa: E402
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


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    ctx = AppContext(Path(tempfile.mkdtemp(prefix="wpp-shots-")))
    ctx.core.db.set_setting("onboarding_done", 1)
    apply_app_palette(app)
    app.setStyleSheet(build_qss("dark"))
    window = MainWindow(ctx)
    window.resize(1500, 940)
    window.show()
    settle(app, rounds=5)

    for name, title in (
        ("dashboard", "01-dashboard.png"), ("servers", "02-servers.png"), ("install", "03-install-server.png"),
        ("updates", "07-updates.png"), ("logs", "08-logs.png"), ("settings", "09-settings-security.png"),
    ):
        window.navigate(name, {})
        settle(app, rounds=4)
        shot(window, title)

    # Панель: протоколы, пользователи, домен, порты
    window.navigate("panel", {})
    settle(app, rounds=4)
    page = window.pages["panel"]
    page.tabs.setCurrentIndex(0)
    settle(app, rounds=4)
    shot(window, "04-panel-protocols.png")
    page.tabs.setCurrentIndex(1)
    settle(app, rounds=4)
    shot(window, "05-panel-users.png")
    page.tabs.setCurrentIndex(5)
    settle(app, rounds=4)
    shot(window, "06-panel-domain.png")
    page.tabs.setCurrentIndex(6)
    settle(app, rounds=4)
    shot(window, "06b-panel-ports.png")

    # Ассистент: показать план до выполнения (без подтверждения ничего не меняется)
    window.navigate("assistant", {})
    settle(app, rounds=4)
    assistant = window.pages["assistant"]
    assistant._send_text("Настрой Hysteria2 на 443/udp и создай пользователя test с лимитом 50 ГБ")
    ok = wait(app, lambda: assistant.current_plan is not None and [s["tool"] for s in assistant.current_plan.get("steps", [])] == ["configure_protocol", "create_user"], timeout=5.0)
    settle(app, rounds=6)
    shot(window, "10-assistant-plan.png")
    print("assistant plan ready:", ok)

    # Предпросмотр точной команды установки
    window.navigate("install", {"server_id": "srv-demo-msk"})
    settle(app, rounds=4)
    install = window.pages["install"]
    install._next()
    settle(app, rounds=2)
    install._next()
    settle(app, rounds=2)
    install.email_edit.setText("admin@example.com")
    install._next()
    settle(app, rounds=4)
    shot(window, "11-install-command.png")

    # Светлая тема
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

    # Мастер подключения существующего VPS
    wizard = ConnectWizard(None, ctx, {})
    wizard.resize(1120, 820)
    wizard.show()
    settle(app, rounds=3)
    wizard._fill_demo()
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
    settle(app, rounds=5)
    shot(wizard, "16-connect-done.png")
    wizard.close()
    settle(app, rounds=2)
    ctx.close()
    print("all screenshots saved to", OUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
