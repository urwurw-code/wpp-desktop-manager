from __future__ import annotations

import os
import sys
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("WPP_DESKTOP_SKIP_ONBOARDING", "1")
if os.name == "nt" and Path("C:/Windows/Fonts").is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402
from PySide6.QtCore import QCoreApplication, QEvent  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from wpp_desktop.i18n import set_language  # noqa: E402


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    yield app


@pytest.fixture
def ctx(tmp_path, qapp):
    from wpp_desktop.context import AppContext
    context = AppContext(tmp_path / "data")
    context.core.db.set_setting("onboarding_done", 1)
    yield context
    try:
        context.core.db.close()
    except Exception:
        pass


@pytest.fixture
def window(ctx, qapp):
    from wpp_desktop.main_window import MainWindow
    from wpp_desktop.theme import apply_app_palette, build_qss
    ctx.core.db.set_setting("theme", "dark")
    ctx.core.db.set_setting("language", "ru")
    ctx.language = "ru"
    set_language("ru")
    apply_app_palette(qapp)
    qapp.setStyleSheet(build_qss("dark"))
    win = MainWindow(ctx)
    win.resize(1500, 940)
    win.show()
    settle(qapp, rounds=4, delay=0.01)
    yield win
    win.close()
    settle(qapp, rounds=2, delay=0.0)


def settle(app, rounds: int = 3, delay: float = 0.02) -> None:
    for _ in range(rounds):
        app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        if delay:
            time.sleep(delay)


def wait_until(app, predicate, timeout: float = 8.0, interval: float = 0.03) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        if predicate():
            return True
        time.sleep(interval)
    app.processEvents()
    return bool(predicate())
