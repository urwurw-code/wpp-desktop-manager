"""Формы управления реальной панелью WPP.

Диалоги не меняют сервер самостоятельно: они собирают параметры, а Core
выполняет операцию через собственный HTTP API панели на VPS.
"""

from __future__ import annotations

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QDoubleSpinBox, QFrame, QHBoxLayout,
    QLabel, QLineEdit, QPlainTextEdit, QScrollArea, QSpinBox, QVBoxLayout, QWidget,
)

from .dialogs import _field_label, _form
from .panel_api import CONNECTION_PROTOCOLS, DIRECT_ACCOUNT_PROTOCOLS
from .widgets import Banner, IconTile, button, label


CONNECTION_LABELS = {
    "vless": "VLESS XHTTP", "hysteria": "Hysteria2", "awg20": "AmneziaWG 2.0",
    "awg31": "AmneziaWG 3.1", "mtproto": "MTProto", "web": "Web Proxy",
    "naive": "NaiveProxy", "mieru": "Mieru",
}
DIRECT_LABELS = {
    "web": "Web Proxy (Telegram)", "mtproto": "MTProto (Telegram)", "vless": "VLESS XHTTP",
    "hysteria": "Hysteria2", "awg20": "AmneziaWG 2.0", "awg31": "AmneziaWG 3.1",
    "naive": "NaiveProxy", "mieru": "Mieru",
}
PORT_DEFAULTS = {"hysteria": 8443, "naive": 53000, "mieru": 54000}


class ConnectionDialog(QDialog):
    """Создание или редактирование подключения WPP (без секретов клиентов)."""

    def __init__(self, parent: QWidget | None, *, connection: dict | None = None):
        super().__init__(parent)
        self.connection = dict(connection or {})
        editing = bool(self.connection.get("id"))
        self.setWindowTitle("Настроить подключение" if editing else "Новое подключение")
        self.setModal(True)
        self.setMinimumWidth(640)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("sliders", "blue", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Подключение WPP", "h2"))
        col.addWidget(label(
            "Изменение применяется самой панелью WPP: Xray/Caddy пересобираются, службы перезапускаются при необходимости.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        self._rows: dict[str, tuple[QLabel, QWidget]] = {}
        self._form = _form()
        config = self.connection.get("config") if isinstance(self.connection.get("config"), dict) else {}
        advanced = self.connection.get("advanced") if isinstance(self.connection.get("advanced"), dict) else {}

        self.name_edit = QLineEdit(str(self.connection.get("name", "") or ""))
        self.name_edit.setPlaceholderText("Например, VLESS XHTTP · основной")
        self.protocol_combo = QComboBox()
        for code in CONNECTION_PROTOCOLS:
            self.protocol_combo.addItem(CONNECTION_LABELS.get(code, code), code)
        current_protocol = str(self.connection.get("protocol") or "vless")
        if self.protocol_combo.findData(current_protocol) < 0:
            self.protocol_combo.addItem(current_protocol, current_protocol)
        self.protocol_combo.setCurrentIndex(max(0, self.protocol_combo.findData(current_protocol)))
        if editing:
            self.protocol_combo.setEnabled(False)
            self.protocol_combo.setToolTip("Протокол существующего подключения менять нельзя — создайте новое подключение.")
        self.route_combo = QComboBox()
        self.route_combo.addItem("Напрямую", "direct")
        self.route_combo.addItem("Через CDN", "cdn")
        self.route_combo.setCurrentIndex(max(0, self.route_combo.findData(config.get("route", "direct"))))
        self.provider_combo = QComboBox()
        for code, caption in (
            ("yandex", "Yandex Cloud CDN"), ("vk", "VK Cloud CDN"), ("beget", "Beget CDN"),
            ("selectel", "Selectel CDN"), ("timeweb", "Timeweb CDN"), ("custom", "Другой / напрямую"),
        ):
            self.provider_combo.addItem(caption, code)
        provider = str(config.get("provider") or "custom")
        self.provider_combo.setCurrentIndex(max(0, self.provider_combo.findData(provider)))
        self.public_host_edit = QLineEdit(str(config.get("public_host", "") or ""))
        self.public_host_edit.setPlaceholderText("cdn.example.com (для маршрута через CDN)")
        self.sni_edit = QLineEdit(str(config.get("sni", "") or ""))
        self.sni_edit.setPlaceholderText("Пусто = домен CDN")
        self.host_header_edit = QLineEdit(str(config.get("host_header", "") or ""))
        self.host_header_edit.setPlaceholderText("Пусто = домен CDN")
        self.fingerprint_combo = QComboBox()
        for value in ("chrome", "firefox", "safari", "edge", "random", "randomized"):
            self.fingerprint_combo.addItem(value, value)
        self.fingerprint_combo.setCurrentIndex(max(0, self.fingerprint_combo.findData(config.get("fingerprint", "chrome"))))
        self.port_spin = QSpinBox()
        self.port_spin.setRange(0, 65535)
        default_port = PORT_DEFAULTS.get(current_protocol, 0)
        self.port_spin.setValue(int(config.get("port", default_port) or 0) if editing else default_port)
        self.transport_combo = QComboBox()
        self.transport_combo.addItem("TCP", "TCP")
        self.transport_combo.addItem("UDP", "UDP")
        self.transport_combo.setCurrentIndex(max(0, self.transport_combo.findData(str(config.get("transport", advanced.get("transport", "TCP"))).upper())))

        self._add("name", "Название", self.name_edit)
        self._add("protocol", "Протокол", self.protocol_combo)
        self._add("route", "Маршрут VLESS", self.route_combo)
        self._add("provider", "CDN-провайдер", self.provider_combo)
        self._add("public_host", "Публичный домен CDN", self.public_host_edit)
        self._add("sni", "TLS SNI", self.sni_edit)
        self._add("host_header", "HTTP Host", self.host_header_edit)
        self._add("fingerprint", "TLS fingerprint", self.fingerprint_combo)
        self._add("port", "Порт", self.port_spin)
        self._add("transport", "Транспорт Mieru", self.transport_combo)
        outer.addLayout(self._form)
        self.error = Banner("", "danger")
        self.error.setVisible(False)
        outer.addWidget(self.error)
        if editing and advanced:
            outer.addWidget(label(
                "Дополнительные параметры подключения сохраняются без изменений. Для их изменения откройте веб-панель WPP.",
                "small", wrap=True,
            ))
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Сохранить подключение" if editing else "Создать подключение", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)
        self.protocol_combo.currentIndexChanged.connect(self._protocol_changed)
        self.route_combo.currentIndexChanged.connect(self._sync_visibility)
        self._sync_visibility()

    def _add(self, key: str, caption: str, field: QWidget) -> None:
        caption_widget = _field_label(caption)
        self._form.addRow(caption_widget, field)
        self._rows[key] = (caption_widget, field)

    def protocol(self) -> str:
        return str(self.protocol_combo.currentData() or "vless")

    def _protocol_changed(self) -> None:
        if self.protocol() != "vless" and not self.connection.get("id"):
            self.port_spin.setValue(PORT_DEFAULTS.get(self.protocol(), 0))
        self._sync_visibility()

    def _sync_visibility(self) -> None:
        protocol = self.protocol()
        is_vless = protocol == "vless"
        is_cdn = is_vless and self.route_combo.currentData() == "cdn"
        visible = {
            "route": is_vless, "provider": is_cdn, "public_host": is_cdn, "sni": is_cdn,
            "host_header": is_cdn, "fingerprint": is_vless,
            "port": not is_vless, "transport": protocol == "mieru",
        }
        for key, (caption, field) in self._rows.items():
            shown = visible.get(key, True)
            caption.setVisible(shown)
            field.setVisible(shown)

    def _save(self) -> None:
        name = self.name_edit.text().strip()
        if not name:
            self.error.set_text("Укажите название подключения")
            self.error.setVisible(True)
            return
        if self.protocol() == "vless" and self.route_combo.currentData() == "cdn" and not self.public_host_edit.text().strip():
            self.error.set_text("Для маршрута через CDN укажите публичный домен CDN")
            self.error.setVisible(True)
            return
        self.error.setVisible(False)
        self.accept()

    def values(self) -> dict:
        protocol = self.protocol()
        vless = protocol == "vless"
        return {
            "connection_id": str(self.connection.get("id", "") or ""),
            "name": self.name_edit.text().strip(),
            "protocol": protocol,
            "route": self.route_combo.currentData() if vless else "direct",
            "provider": self.provider_combo.currentData() if vless else "custom",
            "public_host": self.public_host_edit.text().strip() if vless else "",
            "sni": self.sni_edit.text().strip() if vless else "",
            "host_header": self.host_header_edit.text().strip() if vless else "",
            "fingerprint": self.fingerprint_combo.currentData() if vless else "chrome",
            "port": None if vless else int(self.port_spin.value()),
            "extra_transport": self.transport_combo.currentData() if protocol == "mieru" else "",
        }


class SubscriptionDialog(QDialog):
    """Создание/редактирование подписки WPP с выбором подключений."""

    def __init__(self, parent: QWidget | None, *, connections: list[dict], subscription: dict | None = None):
        super().__init__(parent)
        self.connections = list(connections)
        self.subscription = dict(subscription or {})
        editing = bool(self.subscription.get("id"))
        self.setWindowTitle("Настроить подписку" if editing else "Новая подписка")
        self.setModal(True)
        self.setMinimumWidth(640)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("link", "violet", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Подписка WPP", "h2"))
        col.addWidget(label(
            "Одна ссылка для выбранных включённых подключений. Изменение лимита или набора подключений пересоздаёт ключи устройств в WPP.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        form = _form()
        self.name_edit = QLineEdit(str(self.subscription.get("name", "") or ""))
        self.name_edit.setPlaceholderText("Например, Анна или Семья")
        self.limit_spin = QSpinBox()
        self.limit_spin.setRange(0, 20)
        self.limit_spin.setValue(int(self.subscription.get("max_devices", 0) or 0))
        self.limit_spin.setSuffix(" устройств")
        self.failover_check = QCheckBox("Автоматическое переключение между подключениями")
        self.failover_check.setChecked(bool(self.subscription.get("failover_enabled", True)))
        form.addRow(_field_label("Имя подписки"), self.name_edit)
        form.addRow(_field_label("Лимит устройств", "0 — общая подписка без HWID-привязки"), self.limit_spin)
        outer.addLayout(form)
        outer.addWidget(Banner(
            "Изменение лимита с/на 0 или смена набора подключений пересоздаёт ключи; прежние ссылки устройств перестанут работать. "
            "Уменьшение лимита ниже числа активных устройств требует сначала отозвать лишние устройства.",
            "info", icon_name="info",
        ))
        self._connections_box = QWidget()
        self._connections_layout = QVBoxLayout(self._connections_box)
        self._connections_layout.setContentsMargins(0, 0, 6, 0)
        self._connections_layout.setSpacing(5)
        self._checks: dict[str, QCheckBox] = {}
        selected = {str(item.get("id")) for item in (self.subscription.get("connections") or []) if isinstance(item, dict)}
        for item in self.connections:
            cid = str(item.get("id", ""))
            protocol = str(item.get("protocol", ""))
            if not cid or protocol not in CONNECTION_LABELS:
                continue
            if not item.get("enabled", True):
                continue
            check = QCheckBox(f"{item.get('name') or cid} · {CONNECTION_LABELS.get(protocol, protocol)}")
            check.setChecked(cid in selected if editing else protocol in ("vless", "hysteria"))
            self._checks[cid] = check
            self._connections_layout.addWidget(check)
        self._connections_layout.addStretch(1)
        if not self._checks:
            self._connections_layout.addWidget(label("Нет включённых подключений. Создайте и включите подключение на вкладке «Протоколы».", "muted", wrap=True))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setMaximumHeight(220)
        scroll.setWidget(self._connections_box)
        outer.addWidget(label("Подключения подписки", "h3"))
        outer.addWidget(scroll)
        outer.addWidget(self.failover_check)
        self.error = Banner("", "danger")
        self.error.setVisible(False)
        outer.addWidget(self.error)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Сохранить подписку" if editing else "Создать подписку", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)

    def _save(self) -> None:
        if not self.name_edit.text().strip():
            self.error.set_text("Укажите имя подписки")
            self.error.setVisible(True)
            return
        if not any(check.isChecked() for check in self._checks.values()):
            self.error.set_text("Выберите хотя бы одно включённое подключение")
            self.error.setVisible(True)
            return
        self.error.setVisible(False)
        self.accept()

    def values(self) -> dict:
        return {
            "subscription_id": str(self.subscription.get("id", "") or ""),
            "name": self.name_edit.text().strip(),
            "max_devices": int(self.limit_spin.value()),
            "connection_ids": [cid for cid, check in self._checks.items() if check.isChecked()],
            "failover_enabled": self.failover_check.isChecked(),
        }


class DirectAccountDialog(QDialog):
    """Создание отдельного пользователя WPP (не подписки)."""

    def __init__(self, parent: QWidget | None, *, connections: list[dict]):
        super().__init__(parent)
        self.setWindowTitle("Новый пользователь WPP")
        self.setModal(True)
        self.setMinimumWidth(640)
        self.connections = list(connections)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("users", "violet", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Отдельный пользователь", "h2"))
        col.addWidget(label(
            "Создаёт отдельный ключ (или несколько ключей устройства) без подписки. Ключ будет выдан панелью WPP.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        self._form = _form()
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Например, Александр или Телефон")
        self.protocol_combo = QComboBox()
        for code in DIRECT_ACCOUNT_PROTOCOLS:
            self.protocol_combo.addItem(DIRECT_LABELS.get(code, code), code)
        self.connection_combo = QComboBox()
        self.devices_spin = QSpinBox()
        self.devices_spin.setRange(1, 20)
        self.devices_spin.setValue(1)
        self.limit_spin = QDoubleSpinBox()
        self.limit_spin.setRange(0, 100000)
        self.limit_spin.setDecimals(1)
        self.limit_spin.setSingleStep(10)
        self.limit_spin.setSuffix(" ГБ")
        self.mtproto_port = QSpinBox()
        self.mtproto_port.setRange(0, 65535)
        self.mtproto_port.setSpecialValueText("Автоматически")
        self._conn_label = _field_label("Подключение")
        self._mtproto_label = _field_label("TCP-порт MTProto")
        self._devices_row = QWidget()
        devices_lay = QHBoxLayout(self._devices_row)
        devices_lay.setContentsMargins(0, 0, 0, 0)
        devices_lay.addWidget(self.devices_spin)
        devices_lay.addWidget(label("Для AWG, Naive и Mieru — один ключ", "small"))
        devices_lay.addStretch(1)
        self._devices_label = _field_label("Количество ключей")
        self._form.addRow(_field_label("Имя пользователя"), self.name_edit)
        self._form.addRow(_field_label("Протокол"), self.protocol_combo)
        self._form.addRow(self._conn_label, self.connection_combo)
        self._form.addRow(self._mtproto_label, self.mtproto_port)
        self._form.addRow(self._devices_label, self._devices_row)
        self._form.addRow(_field_label("Лимит трафика", "0 — без лимита"), self.limit_spin)
        outer.addLayout(self._form)
        self.error = Banner("", "danger")
        self.error.setVisible(False)
        outer.addWidget(self.error)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Создать пользователя", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)
        self.protocol_combo.currentIndexChanged.connect(self._protocol_changed)
        self._protocol_changed()

    def protocol(self) -> str:
        return str(self.protocol_combo.currentData() or "web")

    def _protocol_changed(self) -> None:
        protocol = self.protocol()
        needs_connection = protocol in ("vless", "hysteria", "awg20", "awg31", "naive", "mieru")
        self.connection_combo.clear()
        if needs_connection:
            for item in self.connections:
                if not item.get("enabled", True):
                    continue
                if str(item.get("protocol")) != protocol:
                    continue
                name = str(item.get("name") or item.get("id"))
                if item.get("config", {}).get("route") == "cdn":
                    name += " · CDN"
                self.connection_combo.addItem(name, str(item.get("id")))
        self._conn_label.setVisible(needs_connection)
        self.connection_combo.setVisible(needs_connection)
        is_mtproto = protocol == "mtproto"
        self._mtproto_label.setVisible(is_mtproto)
        self.mtproto_port.setVisible(is_mtproto)
        single = protocol in ("awg20", "awg31", "naive", "mieru")
        self.devices_spin.setValue(1)
        self.devices_spin.setEnabled(not single)
        self._devices_row.setEnabled(not single)

    def _save(self) -> None:
        if not self.name_edit.text().strip():
            self.error.set_text("Укажите имя пользователя")
            self.error.setVisible(True)
            return
        protocol = self.protocol()
        if protocol in ("vless", "hysteria", "awg20", "awg31", "naive", "mieru") and self.connection_combo.currentData() is None:
            self.error.set_text(f"Нет включённого подключения для {DIRECT_LABELS.get(protocol, protocol)}. Создайте и включите его на вкладке «Протоколы».")
            self.error.setVisible(True)
            return
        self.error.setVisible(False)
        self.accept()

    def values(self) -> dict:
        protocol = self.protocol()
        connection_id = self.connection_combo.currentData() if protocol in ("vless", "hysteria", "awg20", "awg31", "naive", "mieru") else ""
        return {
            "name": self.name_edit.text().strip(),
            "protocol": protocol,
            "connection_id": str(connection_id or ""),
            "devices": int(self.devices_spin.value()),
            "traffic_limit_gb": float(self.limit_spin.value()),
            "mtproto_port": int(self.mtproto_port.value()) if protocol == "mtproto" and self.mtproto_port.value() > 0 else None,
        }


class NodeAddDialog(QDialog):
    """Добавление удалённой ноды WPP по Node API token."""

    def __init__(self, parent: QWidget | None):
        super().__init__(parent)
        self.setWindowTitle("Подключить ноду WPP")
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
        col.addWidget(label("Новая нода WPP", "h2"))
        col.addWidget(label(
            "На другой панели WPP откройте «Ноды», скопируйте Node API token и вставьте его сюда. "
            "Панель проверит домен, страну и доступность API.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        self.token_edit = QLineEdit()
        self.token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.token_edit.setPlaceholderText("wppnode1_…")
        self.token_edit.setClearButtonEnabled(True)
        form = _form()
        form.addRow(_field_label("Node API token"), self.token_edit)
        outer.addLayout(form)
        outer.addWidget(Banner(
            "Токен передаётся только на ваш VPS по SSH и не записывается в журнал. Храните его как пароль.",
            "info", icon_name="shield",
        ))
        self.error = Banner("", "danger")
        self.error.setVisible(False)
        outer.addWidget(self.error)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Проверить и добавить", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)

    def _save(self) -> None:
        if not self.token_edit.text().strip():
            self.error.set_text("Вставьте Node API token")
            self.error.setVisible(True)
            return
        self.error.setVisible(False)
        self.accept()

    def values(self) -> dict:
        return {"connection_token": self.token_edit.text().strip()}


class AccessLinkDialog(QDialog):
    """Показывает ссылку/ключ доступа, полученные от панели WPP."""

    def __init__(self, parent: QWidget | None, *, title: str, name: str, link: str, note: str = ""):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(680)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("qr", "accent", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(title, "h2"))
        col.addWidget(label(name, "muted", wrap=True))
        head.addLayout(col, 1)
        outer.addLayout(head)
        if note:
            outer.addWidget(label(note, "small", wrap=True))
        self._multiline = "\n" in link or len(link) > 300
        if self._multiline:
            self.link_edit = QPlainTextEdit(link)
            self.link_edit.setReadOnly(True)
            self.link_edit.setObjectName("code")
            self.link_edit.setMinimumHeight(180)
            self.link_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        else:
            self.link_edit = QLineEdit(link)
            self.link_edit.setReadOnly(True)
            self.link_edit.setObjectName("code")
        outer.addWidget(label("Ссылка / ключ доступа", "small"))
        outer.addWidget(self.link_edit)
        outer.addWidget(Banner(
            "Ссылка или ключ — секрет. Не публикуйте их. Значение показывается только в этом окне и не записывается в журнал.",
            "info", icon_name="shield",
        ))
        row = QHBoxLayout()
        row.addStretch(1)
        copy = button("Скопировать", icon_name="copy", variant="primary")
        copy.clicked.connect(self._copy)
        close = button("Закрыть", variant="secondary")
        close.clicked.connect(self.accept)
        row.addWidget(copy)
        row.addWidget(close)
        outer.addLayout(row)

    def _copy(self) -> None:
        text = self.link_edit.toPlainText() if self._multiline else self.link_edit.text()
        QGuiApplication.clipboard().setText(text)


class CascadeDialog(QDialog):
    """Настройка моста (цепочки нод) для подключения VLESS/Hysteria2."""

    MODE_LABELS = (
        ("direct", "Напрямую — один сервер, без моста"),
        ("two", "Мост — два сервера: эта панель → выходная нода"),
        ("three", "Двойной мост — три сервера: эта панель → транзит → выход"),
    )

    def __init__(self, parent: QWidget | None, *, connections: list[dict], nodes: list[dict]):
        super().__init__(parent)
        self.connections = [
            item for item in connections
            if isinstance(item, dict) and item.get("protocol") in ("vless", "hysteria")
        ]
        self.nodes = [item for item in nodes if isinstance(item, dict) and item.get("id") and item.get("enabled", True)]
        self._connections_by_id = {str(item.get("id")): item for item in self.connections}
        self.setWindowTitle("Настроить мост WPP")
        self.setModal(True)
        self.setMinimumWidth(660)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("route", "blue", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Мост между серверами", "h2"))
        col.addWidget(label(
            "Входной сервер — эта панель. Для моста и двойного моста нужны добавленные ноды WPP. "
            "После сохранения WPP пересоберёт маршрут.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        self._form = _form()
        self.connection_combo = QComboBox()
        for item in self.connections:
            protocol = CONNECTION_LABELS.get(str(item.get("protocol")), str(item.get("protocol")))
            self.connection_combo.addItem(f"{item.get('name') or item.get('id')} · {protocol}", str(item.get("id")))
        self.mode_combo = QComboBox()
        for code, caption in self.MODE_LABELS:
            self.mode_combo.addItem(caption, code)
        self.middle_combo = QComboBox()
        self.exit_combo = QComboBox()
        for combo in (self.middle_combo, self.exit_combo):
            for node in self.nodes:
                combo.addItem(self._node_label(node), str(node.get("id")))
        self._conn_label = _field_label("Подключение")
        self._mode_label = _field_label("Режим")
        self._middle_label = _field_label("Транзитная нода")
        self._exit_label = _field_label("Выходная нода")
        self._form.addRow(self._conn_label, self.connection_combo)
        self._form.addRow(self._mode_label, self.mode_combo)
        self._form.addRow(self._middle_label, self.middle_combo)
        self._form.addRow(self._exit_label, self.exit_combo)
        outer.addLayout(self._form)
        if not self.nodes:
            outer.addWidget(Banner(
                "Ноды не добавлены. Доступен режим «Напрямую»; для моста сначала добавьте ноду на вкладке «Ноды».",
                "info", icon_name="info",
            ))
        self.error = Banner("", "danger")
        self.error.setVisible(False)
        outer.addWidget(self.error)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Сохранить мост", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)
        self.connection_combo.currentIndexChanged.connect(self._connection_changed)
        self.mode_combo.currentIndexChanged.connect(self._sync_visibility)
        self._connection_changed()

    @staticmethod
    def _node_label(node: dict) -> str:
        name = str(node.get("country_name") or node.get("name") or node.get("domain") or node.get("id"))
        host = str(node.get("domain") or "")
        if not host and isinstance(node.get("url"), str):
            host = node["url"].replace("https://", "").strip("/")
        return f"{name} · {host}" if host else name

    def _connection_changed(self) -> None:
        connection = self._connections_by_id.get(str(self.connection_combo.currentData()), {})
        config = connection.get("config") if isinstance(connection.get("config"), dict) else {}
        plan = config.get("cascade") if isinstance(config.get("cascade"), dict) else {}
        mode = str(plan.get("mode") or "direct")
        if self.mode_combo.findData(mode) < 0:
            mode = "direct"
        self.mode_combo.setCurrentIndex(max(0, self.mode_combo.findData(mode)))
        ids = [str(x) for x in plan.get("nodes", []) if x] if isinstance(plan.get("nodes"), list) else []
        self.middle_combo.setCurrentIndex(max(0, self.middle_combo.findData(ids[0] if mode == "three" and ids else "")))
        self.exit_combo.setCurrentIndex(max(0, self.exit_combo.findData(ids[-1] if ids and mode != "direct" else (self.nodes[0]["id"] if self.nodes else ""))))
        self._sync_visibility()

    def _sync_visibility(self) -> None:
        mode = str(self.mode_combo.currentData() or "direct")
        needs_middle = mode == "three"
        needs_exit = mode in ("two", "three")
        self._middle_label.setVisible(needs_middle)
        self.middle_combo.setVisible(needs_middle)
        self._exit_label.setVisible(needs_exit)
        self.exit_combo.setVisible(needs_exit)

    def _save(self) -> None:
        if not self.connections:
            self.error.set_text("Нет подключений VLESS или Hysteria2. Создайте подключение на вкладке «Протоколы».")
            self.error.setVisible(True)
            return
        mode = str(self.mode_combo.currentData() or "direct")
        if mode in ("two", "three") and not self.nodes:
            self.error.set_text("Для моста сначала добавьте ноду WPP")
            self.error.setVisible(True)
            return
        if mode == "three" and self.middle_combo.currentData() == self.exit_combo.currentData():
            self.error.set_text("Транзитная и выходная ноды должны быть разными")
            self.error.setVisible(True)
            return
        self.error.setVisible(False)
        self.accept()

    def values(self) -> dict:
        connection_id = str(self.connection_combo.currentData() or "")
        connection = self._connections_by_id.get(connection_id, {})
        mode = str(self.mode_combo.currentData() or "direct")
        node_ids: list[str] = []
        if mode == "two":
            node_ids = [str(self.exit_combo.currentData() or "")]
        elif mode == "three":
            node_ids = [str(self.middle_combo.currentData() or ""), str(self.exit_combo.currentData() or "")]
        return {
            "connection_id": connection_id,
            "connection_name": str(connection.get("name") or connection_id),
            "mode": mode,
            "node_ids": [value for value in node_ids if value],
        }
