"""Точка входа GUI-приложения."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import QApplication

from . import APP_NAME, __version__
from .config import APP_ORG
from .context import AppContext
from .dialogs import UnlockDialog
from .main_window import MainWindow
from .theme import apply_app_palette, build_qss, set_theme


def run(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    QApplication.setOrganizationName(APP_ORG)
    QApplication.setApplicationName(APP_NAME)
    QApplication.setApplicationVersion(__version__)
    app = QApplication.instance() or QApplication(argv)
    app.setStyle("Fusion")
    font = QFont("Segoe UI", 10)
    font.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
    app.setFont(font)
    icon_path = (
        Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "assets" / "icon.png"
    )
    if icon_path.is_file():
        app.setWindowIcon(QIcon(str(icon_path)))
    ctx = AppContext()
    theme = str(ctx.core.setting("theme", "dark") or "dark")
    set_theme(theme)
    apply_app_palette(app)
    app.setStyleSheet(build_qss(theme))
    try:
        # При включённом мастер-пароле расшифровываем секреты только после ввода.
        if ctx.core.secrets.has_master_password:
            unlock = UnlockDialog(ctx)
            if unlock.exec() != UnlockDialog.DialogCode.Accepted:
                return 0
        window = MainWindow(ctx)
        window.show()
        if "--smoke" in argv:
            # Проверка собранного приложения без участия пользователя:
            # проходит по всем экранам в offscreen-режиме и завершает процесс.
            import time
            for name in ("dashboard", "servers", "install", "panel", "assistant", "updates", "logs", "settings"):
                window.navigate(name, {})
                for _ in range(3):
                    app.processEvents()
                    time.sleep(0.02)
            # Проверяем в собранном exe не только импорт cryptography, но и
            # реальное создание/восстановление полной копии во временном профиле.
            import tempfile
            with tempfile.TemporaryDirectory(prefix="wpp-smoke-backup-") as smoke_dir:
                smoke_backup = Path(smoke_dir) / "profile.wppbackup"
                ctx.core.create_full_backup(smoke_backup, "smoke-backup-password")
                ctx.core.restore_full_backup(smoke_backup, "smoke-backup-password")
            print("WPP Desktop Manager smoke: OK")
            window.close()
            return 0
        code = app.exec()
        return int(code)
    finally:
        ctx.close()


if __name__ == "__main__":
    raise SystemExit(run())
