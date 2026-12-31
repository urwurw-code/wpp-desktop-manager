"""Фоновые задачи Qt: сетевые и длительные операции не блокируют интерфейс."""

from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import QThread, Signal

from .core import OperationError
from .security import redact


class FunctionWorker(QThread):
    """Выполняет fn(progress_emit, *args, **kwargs).

    progress_emit принимает строку или словарь и передаётся в UI через queued
    signal. Результат или ошибка возвращаются в поток GUI.
    """

    progress = Signal(object)
    succeeded = Signal(object)
    failed = Signal(str, str, dict)

    def __init__(self, fn: Callable[..., Any], *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs

    def run(self) -> None:  # noqa: D401
        try:
            result = self.fn(self.progress.emit, *self.args, **self.kwargs)
        except OperationError as exc:
            self.failed.emit(exc.message, exc.code, {"retry_command": exc.retry_command, **exc.extra})
        except Exception as exc:  # noqa: BLE001 - граница потока
            self.failed.emit(redact(str(exc)) or exc.__class__.__name__, "error", {})
        else:
            self.succeeded.emit(result)

