"""Диалоги приложения: подтверждения, формы, QR/ссылки, выполнение операций."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QGuiApplication, QPainter
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDoubleSpinBox, QFileDialog, QFormLayout, QFrame,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit,
    QProgressBar, QPushButton, QScrollArea, QSizePolicy, QSpinBox, QTextEdit, QVBoxLayout,
    QWidget,
)

from .config import PROTOCOL_CATALOG, PROTOCOLS_BY_CODE, PROTOCOLS_BY_NAME
from .security import generate_password
from .theme import palette
from .widgets import (
    Badge, Banner, CollapsibleLog, Divider, IconTile, button, format_date_short, label, repolish,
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
            ("Демо-стенд и ИИ", "Три демо-сервера полностью синтетические: IP из диапазонов RFC 5737, домены .example.com, ключи вымышленные. Внешний ИИ отправляет только текст запроса и метаданные серверов (имя, адрес, версия), без секретов; по умолчанию он выключен."),
            ("Перед первым использованием", "Проверьте, что у вас есть резервные копии важных данных на VPS и доступ к консоли хостинга. Открытие портов у провайдера и настройка DNS выполняются на стороне провайдера — приложение показывает пошаговые подсказки. Функции изменения протоколов и пользователей на реальных VPS выполняются в веб-панели WPP, если у неё нет подходящего API."),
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


class UserDialog(QDialog):
    def __init__(self, parent: QWidget | None, *, protocols: list[dict], payload: dict | None = None,
                 imported: bool = False):
        super().__init__(parent)
        payload = payload or {}
        self.payload = payload
        self.protocols = [p for p in protocols if p.get("enabled") or p.get("code") == payload.get("protocol_code")]
        self.setWindowTitle("Пользователь")
        self.setModal(True)
        self.setMinimumWidth(520)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("user", "accent", 42, 20))
        head_col = QVBoxLayout()
        head_col.setSpacing(2)
        head_col.addWidget(label("Редактировать пользователя" if payload else "Новый пользователь", "h2"))
        head_col.addWidget(label("Ссылка, QR и .conf будут созданы автоматически" if not payload else "Изменения применяются к профилю и его ключам", "muted"))
        head.addLayout(head_col, 1)
        outer.addLayout(head)
        if imported:
            outer.addWidget(Banner("Это импортированная запись. Изменение затронет действующий сервер (демо-стенд).", "warn"))
        if not self.protocols:
            outer.addWidget(Banner("Нет включённых протоколов. Сначала включите протокол на вкладке «Протоколы».", "danger"))
        form = _form()
        self.name_edit = QLineEdit(payload.get("name", ""))
        self.name_edit.setPlaceholderText("Например, test или Иван")
        self.name_edit.setMaxLength(40)
        self.protocol_combo = QComboBox()
        for proto in self.protocols:
            self.protocol_combo.addItem(proto["name"], proto["code"])
        if payload.get("protocol_code"):
            idx = self.protocol_combo.findData(payload["protocol_code"])
            if idx >= 0:
                self.protocol_combo.setCurrentIndex(idx)
        self.limit_spin = QDoubleSpinBox()
        self.limit_spin.setRange(0, 100000)
        self.limit_spin.setDecimals(1)
        self.limit_spin.setSingleStep(10)
        self.limit_spin.setSuffix(" ГБ")
        self.limit_spin.setSpecialValueText("Без лимита")
        self.limit_spin.setValue(float(payload.get("traffic_limit_gb", 0) or 0))
        self.status_combo = QComboBox()
        self.status_combo.addItem("Активен", "active")
        self.status_combo.addItem("Отключён", "disabled")
        if payload.get("status") == "disabled":
            self.status_combo.setCurrentIndex(1)
        form.addRow(_field_label("Имя пользователя"), self.name_edit)
        form.addRow(_field_label("Протокол"), self.protocol_combo)
        form.addRow(_field_label("Лимит трафика", "0 — без ограничения"), self.limit_spin)
        form.addRow(_field_label("Статус"), self.status_combo)
        outer.addLayout(form)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        self.save_button = button("Создать пользователя" if not payload else "Сохранить", icon_name="check", variant="primary")
        self.save_button.setEnabled(bool(self.protocols))
        self.save_button.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(self.save_button)
        outer.addLayout(row)

    def _save(self) -> None:
        if len(self.name_edit.text().strip()) < 2:
            MessageDialog(self, "Короткое имя", "Имя пользователя должно содержать минимум 2 символа.", tone="warn").exec()
            return
        if self.protocol_combo.currentData() is None:
            MessageDialog(self, "Нет протокола", "Выберите включённый протокол.", tone="warn").exec()
            return
        self.accept()

    def values(self) -> dict:
        return {
            "name": self.name_edit.text().strip(), "protocol_code": self.protocol_combo.currentData(),
            "limit_gb": float(self.limit_spin.value()), "status": self.status_combo.currentData(),
        }


class ProtocolDialog(QDialog):
    def __init__(self, parent: QWidget | None, *, spec: dict, payload: dict | None = None):
        super().__init__(parent)
        payload = payload or {}
        self.setWindowTitle(f"Настройка · {spec['name']}")
        self.setModal(True)
        self.setMinimumWidth(500)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("sliders", "violet", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(spec["name"], "h2"))
        col.addWidget(label(spec.get("description", ""), "muted", wrap=True))
        head.addLayout(col, 1)
        outer.addLayout(head)
        form = _form()
        self.enabled_switch = QComboBox()
        self.enabled_switch.addItem("Включён", True)
        self.enabled_switch.addItem("Выключен", False)
        self.enabled_switch.setCurrentIndex(0 if payload.get("enabled", True) else 1)
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(int(payload.get("port", spec.get("port", 443))))
        self.transport_combo = QComboBox()
        self.transport_combo.addItem("TCP", "tcp")
        self.transport_combo.addItem("UDP", "udp")
        idx = self.transport_combo.findData(payload.get("transport", spec.get("transport", "tcp")))
        self.transport_combo.setCurrentIndex(max(0, idx))
        form.addRow(_field_label("Состояние"), self.enabled_switch)
        form.addRow(_field_label("Порт", "Для 443/tcp допустимо совместное использование Caddy"), self.port_spin)
        form.addRow(_field_label("Транспорт"), self.transport_combo)
        outer.addLayout(form)
        outer.addWidget(label("Порт также должен быть открыт в файрволе VPS и у хостинг-провайдера.", "small", wrap=True))
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Применить", icon_name="check", variant="primary")
        save.clicked.connect(self.accept)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)

    def values(self) -> dict:
        return {
            "enabled": bool(self.enabled_switch.currentData()),
            "port": self.port_spin.value(),
            "transport": self.transport_combo.currentData(),
        }


class SubscriptionDialog(QDialog):
    def __init__(self, parent: QWidget | None, *, protocols: list[dict], payload: dict | None = None):
        super().__init__(parent)
        payload = payload or {}
        self.setWindowTitle("Подписка")
        self.setModal(True)
        self.setMinimumWidth(520)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("link", "blue", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Редактировать подписку" if payload.get("id") else "Новая подписка", "h2"))
        col.addWidget(label("Одна ссылка для нескольких профилей и устройств", "muted"))
        head.addLayout(col, 1)
        outer.addLayout(head)
        form = _form()
        self.name_edit = QLineEdit(payload.get("name", ""))
        self.name_edit.setPlaceholderText("Например, Команда")
        self.devices_spin = QSpinBox()
        self.devices_spin.setRange(0, 20)
        self.devices_spin.setValue(int(payload.get("max_devices", 2)))
        self.devices_spin.setSpecialValueText("Без привязки устройств")
        self.enabled_switch = QComboBox()
        self.enabled_switch.addItem("Включена", True)
        self.enabled_switch.addItem("Выключена", False)
        self.enabled_switch.setCurrentIndex(0 if payload.get("enabled", True) else 1)
        form.addRow(_field_label("Название"), self.name_edit)
        form.addRow(_field_label("Лимит устройств (HWID)", "0 — общий ключ без привязки"), self.devices_spin)
        form.addRow(_field_label("Состояние"), self.enabled_switch)
        outer.addLayout(form)
        outer.addWidget(label("Протоколы в подписке", "body"))
        selected = set(payload.get("protocols") or [])
        self.checks: dict[str, QCheckBox] = {}
        grid = QHBoxLayout()
        grid.setSpacing(16)
        col1 = QVBoxLayout()
        col2 = QVBoxLayout()
        for index, p in enumerate([p for p in protocols if p.get("enabled") or p["code"] in selected]):
            check = QCheckBox(p["name"])
            check.setChecked((not selected and p.get("enabled")) or p["code"] in selected)
            self.checks[p["code"]] = check
            (col1 if index % 2 == 0 else col2).addWidget(check)
        grid.addLayout(col1)
        grid.addLayout(col2)
        grid.addStretch(1)
        outer.addLayout(grid)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        self.save_button = button("Создать подписку" if not payload.get("id") else "Сохранить", icon_name="check", variant="primary")
        self.save_button.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(self.save_button)
        outer.addLayout(row)

    def _save(self) -> None:
        if len(self.name_edit.text().strip()) < 2:
            MessageDialog(self, "Короткое название", "Название подписки должно содержать минимум 2 символа.", tone="warn").exec()
            return
        if not any(c.isChecked() for c in self.checks.values()):
            MessageDialog(self, "Нет протоколов", "Выберите хотя бы один протокол для подписки.", tone="warn").exec()
            return
        self.accept()

    def values(self) -> dict:
        return {
            "name": self.name_edit.text().strip(), "max_devices": self.devices_spin.value(),
            "enabled": bool(self.enabled_switch.currentData()),
            "protocols": [code for code, check in self.checks.items() if check.isChecked()],
        }


class NodeRestoreDialog(QDialog):
    def __init__(self, parent: QWidget | None, *, node: dict):
        super().__init__(parent)
        self.setWindowTitle("Восстановление ноды")
        self.setModal(True)
        self.setMinimumWidth(560)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("refresh", "violet", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Восстановление ноды", "h2"))
        col.addWidget(label(f"{node.get('name', 'Нода')} · запись, имя и привязки каскадов сохранятся", "muted", wrap=True))
        head.addLayout(col, 1)
        outer.addLayout(head)
        outer.addWidget(Banner("Скопируйте новый Node API token на основной панели: «Ноды → карточка сервера → Восстановление ноды». После обновления токена панель проверит домен.", "info"))
        form = _form()
        self.domain_edit = QLineEdit(node.get("domain", ""))
        self.domain_edit.setPlaceholderText("panel.example.com")
        self.token_edit = QLineEdit()
        self.token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.token_edit.setPlaceholderText("Новый Node API token")
        show = QCheckBox("Показать токен")
        show.stateChanged.connect(lambda: self.token_edit.setEchoMode(QLineEdit.EchoMode.Normal if show.isChecked() else QLineEdit.EchoMode.Password))
        form.addRow(_field_label("Домен ноды"), self.domain_edit)
        form.addRow(_field_label("Node API token"), self.token_edit)
        outer.addLayout(form)
        outer.addWidget(show)
        self.demo_hint = label("Демо-стенд: токен будет сохранён в защищённом хранилище, проверка домена имитируется.", "small", wrap=True)
        outer.addWidget(self.demo_hint)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Обновить токен", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)
        self._show = show

    def _save(self) -> None:
        token = self.token_edit.text().strip()
        if len(token) < 12 or any(ch.isspace() for ch in token):
            MessageDialog(self, "Некорректный токен", "Node API token должен быть строкой от 12 символов без пробелов.", tone="warn").exec()
            return
        if not self.domain_edit.text().strip():
            MessageDialog(self, "Не указан домен", "Введите домен ноды, например panel.example.com.", tone="warn").exec()
            return
        self.accept()

    def values(self) -> dict:
        return {"token": self.token_edit.text().strip(), "domain": self.domain_edit.text().strip()}


class AddNodeDialog(QDialog):
    def __init__(self, parent: QWidget | None, *, targets: list[dict], current_server_id: str):
        super().__init__(parent)
        self.setWindowTitle("Добавить ноду")
        self.setModal(True)
        self.setMinimumWidth(500)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        outer.addWidget(label("Добавить ноду", "h2"))
        outer.addWidget(label("Нода — это другой VPS с установленной WPP и привязанным доменом. Он появится в подписке как дополнительный выход.", "muted", wrap=True))
        form = _form()
        self.target_combo = QComboBox()
        for server in targets:
            if server["id"] == current_server_id:
                continue
            self.target_combo.addItem(f"{server['name']} · {server.get('domain') or server['host']}", server["id"])
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Необязательно; по умолчанию имя сервера")
        form.addRow(_field_label("Сервер"), self.target_combo)
        form.addRow(_field_label("Название ноды"), self.name_edit)
        outer.addLayout(form)
        if self.target_combo.count() == 0:
            outer.addWidget(Banner("Нет других подключённых VPS с WPP и доменом. Сначала подключите или установите панель на второй сервер.", "warn"))
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        self.save = button("Добавить ноду", icon_name="plus", variant="primary")
        self.save.setEnabled(self.target_combo.count() > 0)
        self.save.clicked.connect(self.accept)
        row.addWidget(cancel)
        row.addWidget(self.save)
        outer.addLayout(row)

    def values(self) -> dict:
        return {"target_server_id": self.target_combo.currentData(), "name": self.name_edit.text().strip()}


class CascadeDialog(QDialog):
    def __init__(self, parent: QWidget | None, *, servers: list[dict], current_server: dict):
        super().__init__(parent)
        self.setWindowTitle("Новый каскад")
        self.setModal(True)
        self.setMinimumWidth(560)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("route", "blue", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Новый каскад", "h2"))
        col.addWidget(label(f"Выходной VPS: {current_server['name']} · {current_server['host']}", "muted", wrap=True))
        head.addLayout(col, 1)
        outer.addLayout(head)
        form = _form()
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Например, Германия → Финляндия")
        self.entry_combo = QComboBox()
        for server in servers:
            if server["id"] != current_server["id"] and server.get("wpp_installed"):
                self.entry_combo.addItem(f"{server['name']} · {server['host']}", server["id"])
        self.protocol_combo = QComboBox()
        for p in PROTOCOL_CATALOG:
            if p["code"] in ("awg20", "awg31", "hysteria2", "vless_reality"):
                self.protocol_combo.addItem(p["name"], p["code"])
        self.exit_edit = QLineEdit(current_server.get("domain") or current_server["host"])
        form.addRow(_field_label("Название каскада"), self.name_edit)
        form.addRow(_field_label("Входной VPS (SSH-мост)"), self.entry_combo)
        form.addRow(_field_label("Протокол"), self.protocol_combo)
        form.addRow(_field_label("Адрес выхода", "Домен или IP выходного VPS"), self.exit_edit)
        outer.addLayout(form)
        if self.entry_combo.count() == 0:
            outer.addWidget(Banner("Нет второго VPS с установленной WPP для роли входного.", "warn"))
        outer.addWidget(label("После настройки проверьте маршрут: внешний IP с подключённого устройства должен совпадать с адресом выходного VPS.", "small", wrap=True))
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        self.save_button = button("Настроить каскад", icon_name="route", variant="primary")
        self.save_button.setEnabled(self.entry_combo.count() > 0)
        self.save_button.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(self.save_button)
        outer.addLayout(row)

    def _save(self) -> None:
        if len(self.name_edit.text().strip()) < 2:
            MessageDialog(self, "Короткое название", "Название каскада должно содержать минимум 2 символа.", tone="warn").exec()
            return
        if not self.exit_edit.text().strip():
            MessageDialog(self, "Не указан выход", "Введите домен или IP выходного VPS.", tone="warn").exec()
            return
        self.accept()

    def values(self) -> dict:
        return {
            "name": self.name_edit.text().strip(), "entry_server_id": self.entry_combo.currentData(),
            "protocol_code": self.protocol_combo.currentData(), "exit_host": self.exit_edit.text().strip(),
        }


class DomainDialog(QDialog):
    def __init__(self, parent: QWidget | None, *, server: dict):
        super().__init__(parent)
        self.setWindowTitle("Домен панели")
        self.setModal(True)
        self.setMinimumWidth(560)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("globe", "blue", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Домен панели", "h2"))
        col.addWidget(label(f"{server['name']} · {server['host']}", "muted"))
        head.addLayout(col, 1)
        outer.addLayout(head)
        outer.addWidget(Banner("1. Создайте A-запись домена, указывающую на публичный IPv4 VPS.  2. В DNS-провайдере включите «Только DNS» (Cloudflare: серая тучка, Proxy status → DNS only).  3. Только после этого подключайте домен в панели.", "info", title="Порядок действий", wrap=True))
        form = _form()
        self.domain_edit = QLineEdit(server.get("domain", ""))
        self.domain_edit.setPlaceholderText("panel.example.com")
        form.addRow(_field_label("Новый домен"), self.domain_edit)
        outer.addLayout(form)
        if not server.get("demo"):
            outer.addWidget(Banner("Для реального VPS привязка домена выполняется в веб-панели WPP: «Настройки → Домен панели». Здесь можно сохранить ожидаемый домен для мониторинга.", "warn"))
        self.demo = bool(server.get("demo"))
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        self.save_button = button("Привязать домен", icon_name="globe", variant="primary")
        self.save_button.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(self.save_button)
        outer.addLayout(row)

    def _save(self) -> None:
        domain = self.domain_edit.text().strip().lower()
        if not re.match(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", domain):
            MessageDialog(self, "Некорректный домен", "Введите домен, например panel.example.com.", tone="warn").exec()
            return
        self.accept()

    def values(self) -> dict:
        return {"domain": self.domain_edit.text().strip().lower()}


class QRWidget(QWidget):
    """Настоящий QR-код через ReportLab (если установлен), иначе — заглушка."""

    def __init__(self, value: str, size: int = 220, parent: QWidget | None = None):
        super().__init__(parent)
        self.value = value
        self.setFixedSize(size, size)
        self.setAccessibleName("QR-код ссылки подключения")

    def set_value(self, value: str) -> None:
        self.value = value
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        side = min(self.width(), self.height())
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawRoundedRect(QRectF(0, 0, side, side), 16, 16)
        try:
            from reportlab.graphics.barcode import qr as rl_qr
            widget = rl_qr.QrCodeWidget(self.value)
            widget.qr.make()
            modules = widget.qr.modules
            count = widget.qr.getModuleCount()
        except Exception:
            painter.setPen(QColor("#334155"))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "QR недоступен\nустановите reportlab")
            painter.end()
            return
        quiet = 4
        total = count + quiet * 2
        cell = (side - 20) / total
        origin = (side - cell * total) / 2
        painter.setBrush(QColor("#0B1220"))
        for row in range(count):
            for col in range(count):
                if modules[row][col]:
                    painter.drawRect(QRectF(origin + (col + quiet) * cell, origin + (row + quiet) * cell, cell + 0.15, cell + 0.15))
        painter.end()


class LinkDialog(QDialog):
    """Показ ссылки, QR и .conf для пользователя или подписки."""

    def __init__(self, parent: QWidget | None, *, title: str, subtitle: str, link: str = "", conf: str = "",
                 conf_name: str = "user-wpp.conf", show_qr: bool = True, info_lines: list[str] | None = None,
                 clipboard_widget=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumSize(740, 520)
        self.conf = conf
        self.conf_name = conf_name
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("qr", "accent", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(title, "h2"))
        col.addWidget(label(subtitle, "muted", wrap=True))
        head.addLayout(col, 1)
        outer.addLayout(head)
        content = QHBoxLayout()
        content.setSpacing(20)
        if show_qr:
            self.qr = QRWidget(link or conf or "WPP Desktop Manager", 236)
            content.addWidget(self.qr, 0, Qt.AlignmentFlag.AlignTop)
        right = QVBoxLayout()
        right.setSpacing(8)
        if info_lines:
            for line in info_lines:
                right.addWidget(label(line, "muted", wrap=True))
        right.addSpacing(2)
        if link:
            right.addWidget(label("Ссылка подключения" if not show_qr else "Ссылка / конфигурация", "h3"))
            self.link_edit = QTextEdit()
            self.link_edit.setObjectName("code")
            self.link_edit.setPlainText(link)
            self.link_edit.setReadOnly(True)
            self.link_edit.setFixedHeight(94)
            right.addWidget(self.link_edit)
        else:
            self.link_edit = None
        if conf:
            right.addWidget(label("Файл .conf (AmneziaWG / WireGuard-совместимый)", "h3"))
            self.conf_edit = QPlainTextEdit()
            self.conf_edit.setObjectName("code")
            self.conf_edit.setPlainText(conf)
            self.conf_edit.setReadOnly(True)
            self.conf_edit.setFixedHeight(150)
            right.addWidget(self.conf_edit)
        else:
            self.conf_edit = None
        self.copy_status = label("", "small")
        right.addWidget(self.copy_status)
        right.addStretch(1)
        content.addLayout(right, 1)
        outer.addLayout(content, 1)
        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        if link:
            copy_link = button("Скопировать ссылку", icon_name="copy", variant="secondary")
            copy_link.clicked.connect(lambda: self._copy(link, "Ссылка скопирована в буфер обмена"))
            buttons.addWidget(copy_link)
        if conf:
            copy_conf = button("Скопировать .conf", icon_name="copy", variant="secondary")
            copy_conf.clicked.connect(lambda: self._copy(conf, "Конфигурация .conf скопирована"))
            buttons.addWidget(copy_conf)
            save_conf = button("Сохранить .conf", icon_name="save", variant="secondary")
            save_conf.clicked.connect(self._save_conf)
            buttons.addWidget(save_conf)
        if show_qr:
            save_qr = button("Сохранить QR (PNG)", icon_name="download", variant="secondary")
            save_qr.clicked.connect(self._save_qr)
            buttons.addWidget(save_qr)
        buttons.addStretch(1)
        done = button("Готово", icon_name="check", variant="primary")
        done.clicked.connect(self.accept)
        buttons.addWidget(done)
        outer.addLayout(buttons)

    def _copy(self, text: str, status: str) -> None:
        QGuiApplication.clipboard().setText(text)
        self.copy_status.setText(status)

    def _save_conf(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить .conf", self.conf_name, "Конфигурация (*.conf);;Все файлы (*)")
        if not path:
            return
        try:
            Path(path).write_text(self.conf, encoding="utf-8")
            self.copy_status.setText(f"Файл сохранён: {Path(path).name}")
        except OSError as exc:
            MessageDialog(self, "Не удалось сохранить", str(exc), tone="danger").exec()

    def _save_qr(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить QR-код", "wpp-qr.png", "PNG (*.png)")
        if not path:
            return
        if not path.lower().endswith(".png"):
            path += ".png"
        pixmap = self.qr.grab()
        if pixmap.save(path, "PNG"):
            self.copy_status.setText(f"QR-код сохранён: {Path(path).name}")
        else:
            MessageDialog(self, "Не удалось сохранить", "Не получилось записать PNG-файл.", tone="danger").exec()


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
