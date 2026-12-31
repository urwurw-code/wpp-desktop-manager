"""Запуск WPP Desktop Manager из исходников или PyInstaller."""

import os
import sys
import tempfile

if "--smoke" in sys.argv:
    # Автономная проверка упакованного приложения (CI / приёмка сборки).
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    os.environ.setdefault("WPP_DESKTOP_SKIP_ONBOARDING", "1")
    os.environ.setdefault("WPP_DESKTOP_DATA", tempfile.mkdtemp(prefix="wpp-smoke-"))
    if sys.platform.startswith("win") and os.path.isdir("C:/Windows/Fonts"):
        os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")

from wpp_desktop.app import run

if __name__ == "__main__":
    raise SystemExit(run())
