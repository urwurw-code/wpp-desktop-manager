"""Базовый экран: общие действия, подтверждения и доступ к ядру."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QMessageBox, QVBoxLayout, QWidget

from ..dialogs import ConfirmDialog, CredentialsDialog, MessageDialog, OperationDialog
from ..servermap import _open_panel
from ..widgets import label


class BasePage(QWidget):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.core = ctx.core
        self._dialogs: list = []
        self._first_show_done = False
        self.ctx.data_changed.connect(self._on_data_changed)

    # -- жизненный цикл ---------------------------------------------------
    def on_show(self) -> None:
        """Вызывается MainWindow при переходе на экран и при изменении данных."""

    def on_payload(self, payload: Any) -> None:
        """Обработка параметров навигации (например, {'scan': server_id})."""

    def _on_data_changed(self, topic: str) -> None:
        if self.isVisible() and not self._dialogs:
            self.on_show()

    # -- уведомления и диалоги -------------------------------------------
    def toast(self, message: str, tone: str = "success") -> None:
        self.ctx.toast.emit(message, tone)

    def confirm(self, title: str, message: str, *, confirm_text: str = "Подтвердить", tone: str = "danger",
                require_text: str = "", checkbox_text: str = "", details: str = "", icon_name: str | None = None,
                input_label: str = "", cancel_text: str = "Отмена") -> bool:
        dialog = ConfirmDialog(
            self, title, message, confirm_text=confirm_text, tone=tone, require_text=require_text,
            checkbox_text=checkbox_text, details=details, icon_name=icon_name, input_label=input_label,
            cancel_text=cancel_text,
        )
        self._dialogs.append(dialog)
        try:
            return dialog.exec() == ConfirmDialog.DialogCode.Accepted and dialog.confirmed
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    def message(self, title: str, message: str, *, tone: str = "info", primary_text: str = "Понятно",
                secondary_text: str = "", details: str = "", icon_name: str = "info", hint: str = "") -> int:
        dialog = MessageDialog(self, title, message, tone=tone, primary_text=primary_text,
                               secondary_text=secondary_text, details=details, icon_name=icon_name, hint=hint)
        self._dialogs.append(dialog)
        try:
            dialog.exec()
            return dialog.choice
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    def error(self, title: str, message: str) -> None:
        self.message(title, message, tone="danger", icon_name="alert")

    def open_panel(self, server: dict) -> None:
        _open_panel(self, self.ctx, server)

    # -- доступы ----------------------------------------------------------
    def ensure_ssh_credentials(self, server_id: str) -> bool:
        """Для реального VPS без сохранённого пароля/ключа предлагает ввести доступы."""
        server = self.core.server(server_id)
        if not server:
            self.error("Сервер не найден", "Запись могла быть удалена.")
            return False
        if server.get("demo"):
            return True
        needs = False
        if server.get("auth_type") == "key":
            import os
            if not server.get("key_path") or not os.path.isfile(server.get("key_path", "")):
                needs = True
        elif not self.core.secrets.get("ssh_password", server_id):
            needs = True
        if not needs:
            return True
        payload = self.core.credentials_payload(server_id)
        dialog = CredentialsDialog(
            self, host=server["host"], title="Нужны SSH-доступы", payload=payload,
            require_password=server.get("auth_type") != "key", name=server["name"],
        )
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != CredentialsDialog.DialogCode.Accepted:
                return False
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.update_credentials(server_id, **values)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось сохранить доступы", str(exc))
            return False
        return True

    # -- операции ---------------------------------------------------------
    def start_backup(self, server_id: str, note: str = "") -> None:
        server = self.core.server(server_id)
        if not server:
            self.error("Сервер не найден", "Запись могла быть удалена.")
            return
        if not self.ensure_ssh_credentials(server_id):
            return
        dialog = OperationDialog(
            self, title="Резервная копия WPP", icon_name="download", tone="blue",
            description=f"Сохранение настроек с «{server['name']}» в локальное хранилище приложения. Архив содержит секреты панели — храните его в защищённом месте.",
            fn=lambda progress: self.core.create_backup(server_id, progress, note=note),
            success_text="Резервная копия создана и сохранена",
            on_success=lambda result: self.toast.emit(f"Бэкап создан: {result['path'].split(chr(92))[-1].split('/')[-1]}", "success"),
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

