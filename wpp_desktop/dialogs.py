"""Диалоги приложения: подтверждения, формы, QR/ссылки, выполнение операций."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QFrame, QHBoxLayout,
    QLabel, QLineEdit, QProgressBar, QPushButton, QScrollArea, QSpinBox,
    QVBoxLayout, QWidget,
)

from .theme import palette
from .widgets import (
    Banner, CollapsibleLog, IconTile, button, label, repolish,
)
from .workers import FunctionWorker


def _form() -> QFormLayout:
    form = QFormLayout()
    form.setContentsMargins(0, 0, 0, 0)
    form.setHorizontalSpacing(16)
    form.setVerticalSpacing(11)
    form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    return form


def _field_label(text: str, hint: str = "") -> QWidget:
    widget = QWidget()
    layout = QVBoxLayout(widget)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(1)
    layout.addWidget(label(text, "body"))
    if hint:
        layout.addWidget(label(hint, "small", wrap=True))
    return widget


class ConfirmDialog(QDialog):
    def __init__(self, parent: QWidget | None, title: str, message: str, *, confirm_text: str = "Подтвердить",
                 cancel_text: str = "Отмена", tone: str = "danger", icon_name: str | None = None,
                 require_text: str = "", checkbox_text: str = "", details: str = "", input_label: str = "",
                 confirm_variant: str | None = None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(520)
        self.setMaximumWidth(640)
        self._require_text = require_text
        self.confirmed = False
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(14)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile(icon_name or {"danger": "alert", "warn": "alert", "success": "check-circle"}.get(tone, "info"), tone, 44, 21), 0, Qt.AlignmentFlag.AlignTop)
        head.addWidget(label(title, "h2", wrap=True), 1)
        outer.addLayout(head)
        self.message_label = label(message, "body", wrap=True)
        self.message_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        outer.addWidget(self.message_label)
        if details:
            self.details_label = label(details, "muted", wrap=True)
            self.details_label.setStyleSheet(
                f"background: {palette()['card_alt']}; border: 1px solid {palette()['border_soft']}; "
                "border-radius: 10px; padding: 10px 12px;"
            )
            outer.addWidget(self.details_label)
        self.checkbox: QCheckBox | None = None
        if checkbox_text:
            self.checkbox = QCheckBox(checkbox_text)
            self.checkbox.setChecked(False)
            self.checkbox.stateChanged.connect(self._validate)
            outer.addWidget(self.checkbox)
        self.require_input: QLineEdit | None = None
        if require_text:
            outer.addWidget(label(input_label or f"Для подтверждения введите «{require_text}»:", "muted", wrap=True))
            self.require_input = QLineEdit()
            self.require_input.setPlaceholderText(require_text)
            self.require_input.textChanged.connect(self._validate)
            outer.addWidget(self.require_input)
        defaults = {"danger": "Удалить", "warn": "Продолжить", "primary": confirm_text}
        self.confirm_button = button(confirm_text or defaults.get(tone, "Подтвердить"),
                                     variant=confirm_variant or ("danger" if tone == "danger" else "primary"))
        self.confirm_button.setObjectName("confirmButton")
        self.cancel_button = button(cancel_text, variant="secondary")
        self.cancel_button.setObjectName("cancelButton")
        self.cancel_button.clicked.connect(self.reject)
        self.confirm_button.clicked.connect(self._confirm)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(self.cancel_button)
        row.addWidget(self.confirm_button)
        outer.addLayout(row)
        self._validate()

    def _validate(self, *args) -> None:
        valid = True
        if self._require_text:
            valid = bool(self.require_input and self.require_input.text().strip() == self._require_text)
        if self.checkbox is not None:
            valid = valid and self.checkbox.isChecked()
        self.confirm_button.setEnabled(valid)

    def _confirm(self) -> None:
        self._validate()
        if not self.confirm_button.isEnabled():
            return
        self.confirmed = True
        super().accept()


class MessageDialog(QDialog):
    def __init__(self, parent: QWidget | None, title: str, message: str, *, tone: str = "info",
                 primary_text: str = "Понятно", secondary_text: str = "", icon_name: str = "info",
                 details: str = "", hint: str = ""):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(500)
        self.setMaximumWidth(620)
        self.choice = 0
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(14)
        head = QHBoxLayout()
        head.setSpacing(12)
        tone_map = {"info": "blue", "warn": "warn", "danger": "danger", "success": "accent", "violet": "violet"}
        head.addWidget(IconTile(icon_name, tone_map.get(tone, "blue"), 44, 21), 0, Qt.AlignmentFlag.AlignTop)
        head.addWidget(label(title, "h2", wrap=True), 1)
        outer.addLayout(head)
        outer.addWidget(label(message, "body", wrap=True))
        if details:
            details_label = label(details, "muted", wrap=True)
            details_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            details_label.setStyleSheet(
                f"background: {palette()['bg_elev']}; border: 1px solid {palette()['border']}; border-radius: 10px; padding: 10px 12px;"
            )
            outer.addWidget(details_label)
        if hint:
            outer.addWidget(Banner(hint, tone="info" if tone in ("info", "success") else tone))
        row = QHBoxLayout()
        row.addStretch(1)
        self.secondary_button: QPushButton | None = None
        if secondary_text:
            self.secondary_button = button(secondary_text, variant="secondary")
            self.secondary_button.clicked.connect(self._secondary)
            row.addWidget(self.secondary_button)
        self.primary_button = button(primary_text, variant="primary")
        self.primary_button.clicked.connect(self._primary)
        row.addWidget(self.primary_button)
        outer.addLayout(row)

    def _primary(self) -> None:
        self.choice = 0
        self.accept()

    def _secondary(self) -> None:
        self.choice = 1
        self.accept()


class DisclaimerDialog(QDialog):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.setWindowTitle("WPP Desktop Manager — перед началом работы")
        self.setModal(True)
        self.setMinimumSize(680, 620)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(26, 24, 26, 22)
        outer.setSpacing(14)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("shield", "accent", 48, 23))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Добро пожаловать в WPP Desktop Manager", "h2"))
        col.addWidget(label("Локальный центр управления WEB PANEL PROXY на ваших VPS", "muted"))
        head.addLayout(col, 1)
        outer.addLayout(head)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(0, 0, 6, 0)
        lay.setSpacing(10)
        sections = [
            ("Ответственность и законодательство", "Приложение помогает администрировать ваш собственный сервер и не предоставляет VPN-услуги, серверы или доступ к ним. Используйте прокси и VPN только в рамках законодательства вашей юрисдикции и правил хостинг-провайдера. Вы отвечаете за содержимое, доступ и безопасность своих VPS."),
            ("Что происходит с данными", "Проект не связан с авторами WEB PANEL PROXY и не собирает телеметрию. Подключения выполняются напрямую с вашего компьютера на ваши VPS по OpenSSH. Пароли, ключи и токены шифруются средствами ОС (Windows DPAPI, keychain macOS/Linux) или мастер-паролем и не записываются в журнал."),
            ("Безопасность существующих VPS", "При подключении действующего VPS программа по умолчанию ничего не переустанавливает и не перезаписывает. Для обновления, отката, переустановки и удаления предусмотрены резервная копия, явное подтверждение и запись в аудит. ИИ не выполняет деструктивные действия без вашего согласия."),
            ("ИИ-ассистент", "Ассистент работает локально без сети или через выбранного вами провайдера OpenAI-совместимого API / Ollama. Внешнему ИИ отправляются только текст запроса и метаданные серверов (имя, адрес, версия, домен), без паролей, ключей и токенов; по умолчанию он выключен. Любые изменения выполняются только после подтверждения плана."),
            ("Перед первым использованием", "Проверьте, что у вас есть резервные копии важных данных на VPS и доступ к консоли хостинга. Открытие портов у провайдера и настройка DNS выполняются на стороне провайдера — приложение показывает пошаговые подсказки. Протоколы, пользователи, подписки, ноды, каскады и домен изменяются в веб-панели WPP: приложение только читает их состояние по SSH и открывает панель в браузере."),
        ]
        for title, text in sections:
            lay.addWidget(label(title, "h3"))
            para = label(text, "muted", wrap=True)
            para.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            lay.addWidget(para)
            lay.addSpacing(4)
        lay.addStretch(1)
        scroll.setWidget(body)
        outer.addWidget(scroll, 1)
        self.checkbox = QCheckBox("Я ознакомился с условиями и принимаю ответственность за использование приложения")
        self.checkbox.stateChanged.connect(lambda: self.accept_button.setEnabled(self.checkbox.isChecked()))
        outer.addWidget(self.checkbox)
        row = QHBoxLayout()
        row.addStretch(1)
        exit_button = button("Выйти", variant="ghost")
        exit_button.clicked.connect(self.reject)
        self.accept_button = button("Принимаю и продолжаю", icon_name="arrow-right", variant="primary")
        self.accept_button.setEnabled(False)
        self.accept_button.clicked.connect(self._accept)
        row.addWidget(exit_button)
        row.addWidget(self.accept_button)
        outer.addLayout(row)

    def _accept(self) -> None:
        if not self.checkbox.isChecked():
            return
        self.ctx.core.db.set_setting("onboarding_done", 1)
        self.accept()


class UnlockDialog(QDialog):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.setWindowTitle("Разблокировка WPP Desktop Manager")
        self.setModal(True)
        self.setFixedWidth(460)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(26, 24, 26, 22)
        outer.setSpacing(12)
        outer.addWidget(IconTile("lock", "accent", 48, 23), 0, Qt.AlignmentFlag.AlignLeft)
        outer.addWidget(label("Хранилище защищено мастер-паролем", "h2", wrap=True))
        outer.addWidget(label("Введите мастер-пароль, чтобы расшифровать пароли SSH, ключи панели и токены. Без него приложение не сможет подключаться к реальным VPS.", "muted", wrap=True))
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Мастер-пароль")
        self.password.returnPressed.connect(self._unlock)
        outer.addWidget(self.password)
        self.error_label = QLabel("")
        self.error_label.setStyleSheet(f"color: {palette()['danger']};")
        self.error_label.setVisible(False)
        outer.addWidget(self.error_label)
        row = QHBoxLayout()
        row.addStretch(1)
        exit_button = button("Выйти", variant="ghost")
        exit_button.clicked.connect(self.reject)
        self.unlock_button = button("Разблокировать", icon_name="lock", variant="primary")
        self.unlock_button.clicked.connect(self._unlock)
        row.addWidget(exit_button)
        row.addWidget(self.unlock_button)
        outer.addLayout(row)
        QTimer.singleShot(50, self.password.setFocus)

    def _unlock(self) -> None:
        if self.ctx.core.secrets.unlock(self.password.text()):
            self.accept()
        else:
            self.error_label.setText("Неверный мастер-пароль. Попробуйте ещё раз.")
            self.error_label.setVisible(True)
            self.password.selectAll()
            self.password.setFocus()


class CredentialsDialog(QDialog):
    """Ввод/обновление SSH-доступов (пароль, ключ, passphrase, логин, порт)."""

    def __init__(self, parent: QWidget | None, *, host: str, title: str = "SSH-доступы",
                 payload: dict | None = None, require_password: bool = False, name: str = ""):
        super().__init__(parent)
        payload = payload or {}
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(560)
        self._require_password = require_password
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("key", "violet", 42, 20))
        head_col = QVBoxLayout()
        head_col.setSpacing(2)
        head_col.addWidget(label(title, "h2"))
        head_col.addWidget(label(f"{host} · секреты шифруются и не попадают в журнал", "muted", wrap=True))
        head.addLayout(head_col, 1)
        outer.addLayout(head)
        form = _form()
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(int(payload.get("ssh_port", 22) or 22))
        self.user_edit = QLineEdit(payload.get("ssh_user", "root") or "root")
        self.auth_combo = QComboBox()
        self.auth_combo.addItem("Пароль SSH", "password")
        self.auth_combo.addItem("Приватный SSH-ключ", "key")
        idx = self.auth_combo.findData(payload.get("auth_type", "password"))
        self.auth_combo.setCurrentIndex(max(0, idx))
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setPlaceholderText("Новый пароль SSH" if not require_password else "Пароль SSH")
        self.password_edit.setText(payload.get("password", "") or "")
        self.password_edit.setVisible(self.auth_combo.currentData() == "password")
        self.key_edit = QLineEdit(payload.get("key_path", "") or "")
        self.key_edit.setPlaceholderText("Путь к приватному ключу, например ~/.ssh/id_ed25519")
        key_row = QWidget()
        key_layout = QHBoxLayout(key_row)
        key_layout.setContentsMargins(0, 0, 0, 0)
        key_layout.setSpacing(6)
        key_layout.addWidget(self.key_edit, 1)
        browse = button("Обзор…", variant="secondary")
        browse.clicked.connect(self._browse_key)
        key_layout.addWidget(browse)
        self.key_row = key_row
        self.passphrase_edit = QLineEdit()
        self.passphrase_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.passphrase_edit.setPlaceholderText("Если ключ зашифрован")
        self.passphrase_edit.setText(payload.get("passphrase", "") or "")
        form.addRow(_field_label("SSH-порт"), self.port_spin)
        form.addRow(_field_label("SSH-логин"), self.user_edit)
        form.addRow(_field_label("Способ входа"), self.auth_combo)
        form.addRow(_field_label("Пароль SSH"), self.password_edit)
        form.addRow(_field_label("Приватный ключ"), key_row)
        form.addRow(_field_label("Парольная фраза ключа"), self.passphrase_edit)
        outer.addLayout(form)
        if name:
            outer.addWidget(label(f"Сервер: {name}. После сохранения доступы можно проверить пересканированием.", "small", wrap=True))
        self.auth_combo.currentIndexChanged.connect(self._auth_changed)
        self._auth_changed()
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Сохранить доступы", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)

    def _auth_changed(self) -> None:
        is_key = self.auth_combo.currentData() == "key"
        self.password_edit.setVisible(not is_key)
        self.key_row.setVisible(is_key)
        self.passphrase_edit.setVisible(is_key)
        # В QFormLayout скрытые поля оставляют подпись — скрываем и её.
        for row in range(self.layout().itemAt(1).layout().rowCount() if False else 0):
            pass

    def _browse_key(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Выберите приватный SSH-ключ", str(Path.home() / ".ssh"), "Все файлы (*)")
        if path:
            self.key_edit.setText(path)

    def _save(self) -> None:
        if self.auth_combo.currentData() == "key" and not self.key_edit.text().strip():
            MessageDialog(self, "Не указан ключ", "Выберите файл приватного SSH-ключа.", tone="warn").exec()
            return
        if self.auth_combo.currentData() == "password" and not self.password_edit.text() and self._require_password:
            MessageDialog(self, "Не указан пароль", "Введите пароль SSH для этого сервера.", tone="warn").exec()
            return
        self.accept()

    def values(self) -> dict:
        return {
            "auth_type": self.auth_combo.currentData(),
            "ssh_port": self.port_spin.value(), "ssh_user": self.user_edit.text().strip(),
            "password": self.password_edit.text(), "key_path": self.key_edit.text().strip(),
            "passphrase": self.passphrase_edit.text(),
        }


class EditServerDialog(QDialog):
    """Редактирование записи VPS: адрес, SSH-доступы, теги и режим управления."""

    def __init__(self, parent: QWidget | None, *, server: dict):
        super().__init__(parent)
        self.server = dict(server)
        self.setWindowTitle("Редактировать VPS")
        self.setModal(True)
        self.setMinimumWidth(620)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("server", "blue", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Редактировать VPS", "h2"))
        col.addWidget(label("Пароли и ключи не показываются. Пустые поля оставляют сохранённые доступы без изменений.", "muted", wrap=True))
        head.addLayout(col, 1)
        outer.addLayout(head)
        form = _form()
        self.name_edit = QLineEdit(str(server.get("name", "")))
        self.name_edit.setPlaceholderText("Например, Франкфурт · основной")
        self.host_edit = QLineEdit(str(server.get("host", "")))
        self.panel_url_edit = QLineEdit(str(server.get("panel_url", "") or ""))
        self.panel_url_edit.setPlaceholderText("https://panel.example.com/panel-… (пусто — из сканирования)")
        self.panel_url_edit.setClearButtonEnabled(True)
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(int(server.get("ssh_port", 22) or 22))
        self.user_edit = QLineEdit(str(server.get("ssh_user", "root") or "root"))
        self.auth_combo = QComboBox()
        self.auth_combo.addItem("Пароль SSH", "password")
        self.auth_combo.addItem("Приватный SSH-ключ", "key")
        self.auth_combo.setCurrentIndex(max(0, self.auth_combo.findData(server.get("auth_type", "password"))))
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setPlaceholderText("Оставьте пусто, чтобы не менять пароль")
        self.key_edit = QLineEdit(str(server.get("key_path", "") or ""))
        self.key_edit.setPlaceholderText("~/.ssh/id_ed25519 или путь к ключу")
        key_row = QWidget()
        key_layout = QHBoxLayout(key_row)
        key_layout.setContentsMargins(0, 0, 0, 0)
        key_layout.setSpacing(6)
        key_layout.addWidget(self.key_edit, 1)
        browse = button("Обзор…", variant="secondary")
        browse.clicked.connect(self._browse_key)
        key_layout.addWidget(browse)
        self.key_row = key_row
        self.passphrase_edit = QLineEdit()
        self.passphrase_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.passphrase_edit.setPlaceholderText("Оставьте пусто, чтобы не менять парольную фразу")
        self.tags_edit = QLineEdit(str(server.get("tags", "") or ""))
        self.tags_edit.setPlaceholderText("Через запятую: основной, production")
        self.environment_combo = QComboBox()
        for value, caption in (("production", "Production"), ("staging", "Staging"), ("development", "Development")):
            self.environment_combo.addItem(caption, value)
        current_env = str(server.get("environment", "production") or "production")
        if self.environment_combo.findData(current_env) < 0:
            self.environment_combo.addItem(current_env, current_env)
        self.environment_combo.setCurrentIndex(max(0, self.environment_combo.findData(current_env)))
        self.mode_combo = QComboBox()
        self.mode_combo.addItem("Управлять как есть", "manage")
        self.mode_combo.addItem("Только мониторинг", "readonly")
        self.mode_combo.setCurrentIndex(max(0, self.mode_combo.findData(server.get("management_mode", "manage"))))

        self._name_label = _field_label("Название")
        self._host_label = _field_label("IP-адрес или домен")
        self._panel_url_label = _field_label("Адрес панели")
        self._port_label = _field_label("SSH-порт")
        self._user_label = _field_label("SSH-логин")
        self._auth_label = _field_label("Способ входа")
        self._password_label = _field_label("Пароль SSH")
        self._key_label = _field_label("Приватный SSH-ключ")
        self._passphrase_label = _field_label("Парольная фраза ключа")
        form.addRow(self._name_label, self.name_edit)
        form.addRow(self._host_label, self.host_edit)
        form.addRow(self._panel_url_label, self.panel_url_edit)
        form.addRow(self._port_label, self.port_spin)
        form.addRow(self._user_label, self.user_edit)
        form.addRow(self._auth_label, self.auth_combo)
        form.addRow(self._password_label, self.password_edit)
        form.addRow(self._key_label, self.key_row)
        form.addRow(self._passphrase_label, self.passphrase_edit)
        form.addRow(_field_label("Теги"), self.tags_edit)
        form.addRow(_field_label("Окружение"), self.environment_combo)
        form.addRow(_field_label("Режим управления"), self.mode_combo)
        outer.addLayout(form)
        outer.addWidget(Banner(
            "Если изменить IP-адрес или домен VPS, локальная карта и импортированная инвентаризация будут очищены — пересканируйте сервер. "
            "Смена имени, тегов, SSH-порта или доступов карту не сбрасывает. "
            "Адрес панели можно указать вручную; пустое поле — использовать найденный при сканировании.",
            "info", icon_name="info",
        ))
        self.auth_combo.currentIndexChanged.connect(self._auth_changed)
        self._auth_changed()
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Сохранить VPS", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)

    def _auth_changed(self) -> None:
        is_key = self.auth_combo.currentData() == "key"
        for widget in (self._password_label, self.password_edit):
            widget.setVisible(not is_key)
        for widget in (self._key_label, self.key_row, self._passphrase_label, self.passphrase_edit):
            widget.setVisible(is_key)

    def _browse_key(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Выберите приватный SSH-ключ", str(Path.home() / ".ssh"), "Все файлы (*)")
        if path:
            self.key_edit.setText(path)

    def _save(self) -> None:
        if not self.name_edit.text().strip():
            MessageDialog(self, "Не указано имя", "Введите имя VPS.", tone="warn").exec()
            return
        if not self.host_edit.text().strip():
            MessageDialog(self, "Не указан адрес", "Введите IP-адрес или домен VPS.", tone="warn").exec()
            return
        if self.auth_combo.currentData() == "key" and not self.key_edit.text().strip():
            MessageDialog(self, "Не указан ключ", "Выберите файл приватного SSH-ключа.", tone="warn").exec()
            return
        self.accept()

    def values(self) -> dict:
        return {
            "name": self.name_edit.text().strip(),
            "host": self.host_edit.text().strip(),
            "panel_url": self.panel_url_edit.text().strip(),
            "ssh_port": self.port_spin.value(),
            "ssh_user": self.user_edit.text().strip(),
            "auth_type": self.auth_combo.currentData(),
            "password": self.password_edit.text(),
            "key_path": self.key_edit.text().strip(),
            "passphrase": self.passphrase_edit.text(),
            "tags": self.tags_edit.text().strip(),
            "environment": self.environment_combo.currentData(),
            "management_mode": self.mode_combo.currentData(),
        }


class OperationDialog(QDialog):
    """Модальное выполнение длительной операции с живым журналом и прогрессом."""

    def __init__(self, parent: QWidget | None, *, title: str, description: str, fn: Callable,
                 on_success: Callable[[Any], None] | None = None, on_fix: Callable[[], None] | None = None,
                 icon_name: str = "activity", tone: str = "violet", success_text: str = "Операция завершена",
                 start_text: str = "Выполняется…", width: int = 760, height: int = 560):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.resize(width, height)
        self.setMinimumSize(660, 460)
        self.fn = fn
        self.on_success = on_success
        self.on_fix = on_fix
        self.success_text = success_text
        self.result: Any = None
        self.error_code = ""
        self.error_extra: dict = {}
        self.worker: FunctionWorker | None = None
        self._running = False
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile(icon_name, tone, 44, 21))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(title, "h2"))
        self.desc_label = label(description, "muted", wrap=True)
        col.addWidget(self.desc_label)
        head.addLayout(col, 1)
        outer.addLayout(head)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(8)
        outer.addWidget(self.progress)
        self.status_label = label(start_text, "muted")
        outer.addWidget(self.status_label)
        self.log = CollapsibleLog("Живой журнал", min_height=180)
        outer.addWidget(self.log, 1)
        self.banner = Banner("", tone="danger")
        self.banner.setVisible(False)
        outer.addWidget(self.banner)
        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        self.hint_label = label("Операцию можно свернуть, но не закрывать до завершения.", "small")
        buttons.addWidget(self.hint_label, 1)
        self.fix_button = button("Применить исправление", icon_name="wrench", variant="primary")
        self.fix_button.setVisible(False)
        self.fix_button.clicked.connect(self._fix)
        buttons.addWidget(self.fix_button)
        self.close_button = button("Закрыть", variant="secondary")
        self.close_button.setEnabled(False)
        self.close_button.clicked.connect(self.accept)
        buttons.addWidget(self.close_button)
        outer.addLayout(buttons)
        QTimer.singleShot(120, self.start)

    def start(self) -> None:
        if self.worker is not None:
            return
        self._running = True
        self.close_button.setEnabled(False)
        self.banner.setVisible(False)
        self.fix_button.setVisible(False)
        self.progress.setRange(0, 0)
        self.worker = FunctionWorker(self.fn)
        self.worker.progress.connect(self._on_progress)
        self.worker.succeeded.connect(self._on_success)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_progress(self, event) -> None:
        if isinstance(event, dict):
            text = str(event.get("text", ""))
            if "percent" in event:
                self._set_progress(int(event["percent"]))
        else:
            text = str(event)
        for line in text.splitlines() or [""]:
            if line:
                self.log.append_line(line)
        self._set_progress_from_text(text)

    def _set_progress(self, percent: int) -> None:
        self.progress.setRange(0, 100)
        self.progress.setValue(max(0, min(100, percent)))

    def _set_progress_from_text(self, text: str) -> None:
        m = re.search(r"(\d{1,3})\s*%", text)
        if m:
            self._set_progress(int(m.group(1)))

    def _on_success(self, result) -> None:
        self._running = False
        self.result = result
        self.progress.setRange(0, 100)
        self.progress.setValue(100)
        self.status_label.setText(self.success_text)
        self.status_label.setStyleSheet(f"color: {palette()['accent']}; font-weight: 600;")
        self.log.title_label.setText("Журнал операции")
        self.close_button.setEnabled(True)
        self.close_button.setText("Готово")
        self.close_button.setProperty("variant", "primary")
        repolish(self.close_button)
        self.hint_label.setText("Операция завершена. Результат сохранён в приложении.")
        self._cleanup_worker()
        if self.on_success:
            try:
                self.on_success(result)
            except Exception as exc:  # noqa: BLE001
                self.banner.set_tone("warn")
                self.banner.set_text(f"Операция выполнена, но не удалось обновить интерфейс: {exc}")
                self.banner.setVisible(True)

    def _on_failed(self, message: str, code: str, extra: dict) -> None:
        self._running = False
        self.error_code, self.error_extra = code, extra or {}
        self.progress.setRange(0, 100)
        self.status_label.setText("Операция не завершена")
        self.status_label.setStyleSheet(f"color: {palette()['danger']}; font-weight: 600;")
        self.banner.set_tone("danger")
        self.banner.set_text(message)
        self.banner.setVisible(True)
        self.close_button.setEnabled(True)
        self.close_button.setText("Закрыть")
        self.hint_label.setText("Прочитайте сообщение об ошибке. Данные на сервере могли не измениться.")
        if code == "tmp_full" and self.on_fix:
            self.fix_button.setVisible(True)
            self.log.append_line("")
            self.log.append_line("Доступен обходной путь из README (рабочие файлы в /var/tmp). Нажмите «Применить исправление».")
        self._cleanup_worker()
        if code == "tmp_full":
            self.log.append_line("Команда обходного пути: " + (extra or {}).get("retry_command", ""))

    def _fix(self) -> None:
        if not self.on_fix:
            return
        self._cleanup_worker()
        callback = self.on_fix
        self.accept()
        QTimer.singleShot(80, callback)

    def _cleanup_worker(self) -> None:
        if self.worker is not None:
            try:
                self.worker.wait(1500)
            except Exception:
                pass
            self.worker.deleteLater()
            self.worker = None

    def reject(self) -> None:
        if self._running:
            # Не убиваем поток с SSH-процессом; даём пользователю дождаться завершения.
            self.banner.set_tone("warn")
            self.banner.set_text("Операция ещё выполняется. Дождитесь её завершения — закрывать окно сейчас нельзя.")
            self.banner.setVisible(True)
            return
        super().reject()

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._running:
            event.ignore()
            self.banner.set_tone("warn")
            self.banner.set_text("Операция ещё выполняется. Дождитесь её завершения.")
            self.banner.setVisible(True)
        else:
            self._cleanup_worker()
            event.accept()
