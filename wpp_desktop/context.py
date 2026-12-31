"""Qt-контекст приложения: сигналы шины событий и доступ к ядру."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, Signal

from .core import Core
from .i18n import set_language, tr


class AppContext(QObject):
    data_changed = Signal(str)
    navigate = Signal(str, object)
    toast = Signal(str, str)
    open_connect_wizard = Signal(dict)
    open_install_wizard = Signal(dict)
    open_panel_requested = Signal(str)
    lock_requested = Signal()

    def __init__(self, data_dir: str | Path | None = None, *, seed: bool = True, connect_events: bool = True):
        super().__init__()
        self.core = Core(data_dir, seed=seed)
        if connect_events:
            self.core.event_callback = self._on_core_event
        set_language(self.core.setting("language", "ru"))
        self.language = "en" if self.core.setting("language", "ru") == "en" else "ru"

    def _on_core_event(self, topic: str) -> None:
        self.data_changed.emit(topic)

    def tr(self, ru: str, en: str | None = None) -> str:
        return tr(ru, en)

    def close(self) -> None:
        try:
            self.core.db.close()
        except Exception:
            pass

