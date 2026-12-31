"""Мастер «Подключить действующий VPS».

Три режима: A — автообнаружение по SSH, B — импорт из панели (демо-стенд;
для реального VPS предлагается режим A, т.к. у WPP нет полного API),
C — ручная настройка. Мастер никогда не запускает install.sh.
"""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QTimer, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QButtonGroup, QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QFrame, QGridLayout,
    QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton,
    QRadioButton, QScrollArea, QSizePolicy, QSpinBox, QStackedWidget, QVBoxLayout,
    QWidget,
)

from .config import DEMO_LATEST, PORT_SPECS, PROTOCOL_CATALOG, PROTOCOLS_BY_CODE, is_stable_tag
from .dialogs import ConfirmDialog, MessageDialog, _field_label, _form
from .discovery import build_checks, demo_scan, diff_snapshots
from .servermap import ServerMapWidget, _open_panel
from .theme import palette
from .widgets import (
    Badge, Banner, CollapsibleLog, IconTile, LiveLog, StepIndicator, button, clear_layout,
    label, repolish, setup_table,
)
from .workers import FunctionWorker


STEP_NAMES = ["Доступ", "Сканирование", "Карта сервера", "Режим и импорт"]
SCAN_STAGES = [
    ("ssh", "SSH-подключение"),
    ("os", "ОС и права"),
    ("wpp", "Поиск WPP"),
    ("services", "Сервисы и порты"),
    ("domain", "Домен и сертификат"),
    ("firewall", "Файрвол"),
    ("disk", "Место на диске"),
    ("inventory", "Инвентаризация"),
]


def _browse_key(parent) -> str:
    path, _ = QFileDialog.getOpenFileName(parent, "Выберите приватный SSH-ключ", str(Path.home() / ".ssh"), "Все файлы (*)")
    return path


class ModeChip(QPushButton):
    def __init__(self, text: str, parent=None):
        super().__init__(text, parent)
        self.setProperty("variant", "chip")
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(36)
        self.setObjectName("modeChip")


class ConnectWizard(QDialog):
    def __init__(self, parent, ctx, prefill: dict | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.core = ctx.core
        self.prefill = dict(prefill or {})
        self.new_server = bool(self.prefill.get("new_server"))
        self.setWindowTitle(("Добавить новый VPS" if self.new_server else "Подключить действующий VPS") + " · WPP Desktop Manager")
        self.setModal(True)
        self.resize(1120, 820)
        self.setMinimumSize(980, 720)
        self.step = 0
        self.mode = "A"
        self.scan: dict | None = None
        self.connection_ok = False
        self.panel_ok = False
        self.server_id = ""
        self.management_intent = "manage"
        self._busy = False
        self._check_worker: FunctionWorker | None = None
        self._scan_worker: FunctionWorker | None = None
        self._stage_states: dict[str, str] = {}
        self._build()
        self._apply_prefill()
        self._go_step(0)

    # ------------------------------------------------------------------
    # Построение интерфейса
    # ------------------------------------------------------------------
    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 20, 24, 18)
        outer.setSpacing(12)
        # Заголовок
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("link", "accent", 46, 22))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Добавить новый VPS" if self.new_server else "Подключить действующий VPS", "h2"))
        col.addWidget(label(
            "Укажите доступы и проверьте требования перед установкой WPP." if self.new_server
            else "Автообнаружение, импорт или ручная настройка — без переустановки и перезаписи конфигурации.",
            "muted",
        ))
        head.addLayout(col, 1)
        head.addWidget(Badge("Проверка требований" if self.new_server else "install.sh не запускается", "info" if self.new_server else "success"), 0, Qt.AlignmentFlag.AlignTop)
        outer.addLayout(head)
        self.stepper = StepIndicator(STEP_NAMES, 0)
        outer.addWidget(self.stepper)

        self.stack = QStackedWidget()
        outer.addWidget(self.stack, 1)
        self.stack.addWidget(self._build_access_step())
        self.stack.addWidget(self._build_scan_step())
        self.stack.addWidget(self._build_map_step())
        self.stack.addWidget(self._build_mode_step())
        self.done_page = self._build_done_step()
        self.stack.addWidget(self.done_page)

        # Футер
        self.footer = QWidget()
        foot = QHBoxLayout(self.footer)
        foot.setContentsMargins(0, 4, 0, 0)
        foot.setSpacing(8)
        self.step_label = label("", "small")
        foot.addWidget(self.step_label)
        foot.addStretch(1)
        self.back_button = button("Назад", variant="secondary")
        self.back_button.clicked.connect(self._go_back)
        foot.addWidget(self.back_button)
        self.next_button = button("Продолжить", icon_name="arrow-right", variant="primary")
        self.next_button.clicked.connect(self._next)
        foot.addWidget(self.next_button)
        outer.addWidget(self.footer)
        self.footer.setVisible(False)  # реально управляется в _go_step

    def _access_form(self, *, for_manual: bool = False) -> tuple[QWidget, dict]:
        widget = QWidget()
        grid = QGridLayout(widget)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(8)
        grid.setColumnMinimumWidth(0, 178)
        grid.setColumnStretch(1, 1)
        fields: dict = {}
        labels: dict[str, QWidget] = {}
        name = QLineEdit()
        name.setPlaceholderText("Например, Франкфурт · основной")
        host = QLineEdit()
        host.setPlaceholderText("203.0.113.42 или panel.example.com")
        port = QSpinBox()
        port.setRange(1, 65535)
        port.setValue(22)
        user = QLineEdit("root")
        auth = QComboBox()
        auth.addItem("Пароль SSH", "password")
        auth.addItem("Приватный SSH-ключ", "key")
        password = QLineEdit()
        password.setEchoMode(QLineEdit.EchoMode.Password)
        password.setPlaceholderText("Пароль SSH (хранится зашифрованным)")
        key_edit = QLineEdit()
        key_edit.setPlaceholderText("~/.ssh/id_ed25519 или путь к ключу")
        key_row = QWidget()
        key_lay = QHBoxLayout(key_row)
        key_lay.setContentsMargins(0, 0, 0, 0)
        key_lay.setSpacing(6)
        key_lay.addWidget(key_edit, 1)
        browse = button("Обзор…", variant="secondary")
        key_lay.addWidget(browse)
        passphrase = QLineEdit()
        passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        passphrase.setPlaceholderText("Если ключ зашифрован — необязательно")
        demo = QCheckBox("Демо-стенд: имитировать сервер без сетевых запросов")
        fields.update({"name": name, "host": host, "ssh_port": port, "ssh_user": user, "auth_type": auth,
                       "password": password, "key_path": key_edit, "passphrase": passphrase, "demo": demo,
                       "key_row": key_row, "_labels": labels})
        row_index = 0
        def add_row(text: str, field: QWidget, label_key: str = "") -> None:
            nonlocal row_index
            caption = label(text, "body")
            caption.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            grid.addWidget(caption, row_index, 0)
            grid.addWidget(field, row_index, 1)
            if label_key:
                labels[label_key] = caption
            row_index += 1

        add_row("Название сервера", name)
        add_row("IP-адрес или домен", host)
        row = QWidget()
        rl = QHBoxLayout(row); rl.setContentsMargins(0, 0, 0, 0); rl.setSpacing(8)
        port.setFixedWidth(88)
        rl.addWidget(port, 0)
        rl.addWidget(label("SSH-логин", "body"))
        rl.addWidget(user, 1)
        add_row("SSH-подключение", row)
        add_row("Способ входа", auth)
        add_row("Пароль SSH", password, "password")
        add_row("Приватный ключ", key_row, "key_row")
        add_row("Парольная фраза ключа", passphrase, "passphrase")
        add_row("", demo)
        if for_manual:
            note = label("Если автообнаружение не сработало, укажите состояние панели вручную на следующем шаге. Доступы по SSH всё равно понадобятся для управления и бэкапов.", "small", wrap=True)
            grid.addWidget(note, row_index, 0, 1, 2)
            row_index += 1
        grid.setRowStretch(row_index, 1)
        browse.clicked.connect(lambda: (lambda p: key_edit.setText(p) if p else None)(_browse_key(self)))
        auth.currentIndexChanged.connect(lambda: self._auth_changed(fields, for_manual))
        self._auth_changed(fields, for_manual)
        return widget, fields

    @staticmethod
    def _auth_changed(fields: dict, for_manual: bool = False) -> None:
        is_key = fields["auth_type"].currentData() == "key"
        labels = fields.get("_labels", {})
        for key in ("password", "key_row", "passphrase"):
            visible = is_key if key != "password" else not is_key
            fields[key].setVisible(visible)
            if key in labels:
                labels[key].setVisible(visible)

    def _build_access_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        # Выбор режима
        modes = QFrame()
        self.modes_frame = modes
        modes.setObjectName("cardAlt")
        ml = QHBoxLayout(modes)
        ml.setContentsMargins(12, 9, 12, 9)
        ml.setSpacing(8)
        ml.addWidget(label("Режим:", "muted"))
        self.mode_group = QButtonGroup(self)
        self.mode_group.setExclusive(True)
        self.mode_buttons: dict[str, ModeChip] = {}
        for code, text in (("A", "A · Автообнаружение"), ("B", "B · Импорт из панели"), ("C", "C · Вручную")):
            chip = ModeChip(text)
            chip.clicked.connect(lambda checked=False, c=code: self._set_mode(c))
            self.mode_group.addButton(chip)
            self.mode_buttons[code] = chip
            ml.addWidget(chip)
        ml.addStretch(1)
        self.mode_hint = label("", "small")
        ml.addWidget(self.mode_hint)
        lay.addWidget(modes)
        # Формы
        self.access_stack = QStackedWidget()
        a_widget, self.fields_a = self._access_form()
        self.access_stack.addWidget(a_widget)
        # B
        b_widget = QWidget()
        b_form = _form()
        self.panel_url_edit = QLineEdit()
        self.panel_url_edit.setPlaceholderText("https://panel.example.com")
        self.panel_login_edit = QLineEdit()
        self.panel_login_edit.setPlaceholderText("Логин администратора панели")
        self.panel_password_edit = QLineEdit()
        self.panel_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.panel_password_edit.setPlaceholderText("Пароль администратора панели")
        self.fields_b = {
            "panel_url": self.panel_url_edit, "panel_login": self.panel_login_edit,
            "panel_password": self.panel_password_edit,
        }
        b_form.addRow(_field_label("HTTPS-адрес панели"), self.panel_url_edit)
        b_form.addRow(_field_label("Логин администратора"), self.panel_login_edit)
        b_form.addRow(_field_label("Пароль администратора"), self.panel_password_edit)
        b_lay = QVBoxLayout(b_widget)
        b_lay.setContentsMargins(0, 0, 0, 0)
        b_lay.setSpacing(10)
        b_lay.addLayout(b_form)
        self.b_demo = QCheckBox("Демо-стенд: импортировать данные синтетической панели")
        b_lay.addWidget(self.b_demo)
        self.banner_b = Banner(
            "У WPP нет полного публичного API для протоколов, подписок и шаблонов подключений. "
            "Импорт из реальной веб-панели в этой версии не выполняется: используйте режим A "
            "(автообнаружение по SSH) — он прочитает реестр подключений и пользователей напрямую с сервера.",
            "warn", title="Режим B для реальной панели ограничен",
        )
        b_lay.addWidget(self.banner_b)
        b_buttons = QHBoxLayout()
        b_buttons.addStretch(1)
        self.b_to_a_button = button("Перейти к режиму A", icon_name="refresh", variant="secondary")
        self.b_to_a_button.clicked.connect(self._switch_b_to_a)
        b_buttons.addWidget(self.b_to_a_button)
        b_lay.addLayout(b_buttons)
        self.access_stack.addWidget(b_widget)
        # C
        c_widget, self.fields_c = self._access_form(for_manual=True)
        self.access_stack.addWidget(c_widget)
        lay.addWidget(self.access_stack, 0)
        # Результаты проверки
        self.check_area = QVBoxLayout()
        self.check_area.setSpacing(6)
        lay.addLayout(self.check_area)
        # Кнопки режима A/C
        self.access_actions = QHBoxLayout()
        self.access_actions.addStretch(1)
        self.check_button = button("Проверить подключение", icon_name="shield", variant="secondary")
        self.check_button.clicked.connect(self._check_connection)
        self.access_actions.addWidget(self.check_button)
        self.fill_demo_button = button("Заполнить демо-стенд", icon_name="sparkles", variant="ghost")
        self.fill_demo_button.clicked.connect(self._fill_demo)
        self.access_actions.addWidget(self.fill_demo_button)
        lay.addLayout(self.access_actions)
        lay.addStretch(1)
        for key, f in self.fields_a.items():
            if key in ("name", "host", "ssh_user", "password", "key_path", "passphrase"):
                f.textChanged.connect(self._invalidate)
            elif key in ("ssh_port",):
                f.valueChanged.connect(self._invalidate)
            elif key == "auth_type":
                f.currentIndexChanged.connect(self._invalidate)
            elif key == "demo":
                f.stateChanged.connect(self._invalidate)
        for key, f in self.fields_c.items():
            if key in ("name", "host", "ssh_user", "password", "key_path", "passphrase"):
                f.textChanged.connect(self._invalidate)
            elif key in ("ssh_port",):
                f.valueChanged.connect(self._invalidate)
            elif key == "auth_type":
                f.currentIndexChanged.connect(self._invalidate)
            elif key == "demo":
                f.stateChanged.connect(self._invalidate)
        for f in (self.panel_url_edit, self.panel_login_edit, self.panel_password_edit):
            f.textChanged.connect(self._invalidate)
        self.b_demo.stateChanged.connect(self._invalidate)
        return page

    def _build_scan_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        top = QHBoxLayout()
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Сканируем сервер без изменений", "h2"))
        col.addWidget(label("Только чтение: версия WPP, службы, порты, домен, файрвол, свободное место и инвентаризация.", "muted", wrap=True))
        top.addLayout(col, 1)
        self.scan_badge = Badge("Выполняется", "info")
        top.addWidget(self.scan_badge, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(top)
        self.scan_banner = Banner("", "danger")
        self.scan_banner.setVisible(False)
        lay.addWidget(self.scan_banner)
        body = QHBoxLayout()
        body.setSpacing(14)
        stages_card = QFrame()
        stages_card.setObjectName("cardAlt")
        stages_card.setFixedWidth(300)
        sl = QVBoxLayout(stages_card)
        sl.setContentsMargins(14, 12, 14, 12)
        sl.setSpacing(8)
        sl.addWidget(label("Этапы", "h3"))
        self.stage_rows: dict[str, tuple[QLabel, QLabel]] = {}
        for code, title in SCAN_STAGES:
            row = QHBoxLayout()
            row.setSpacing(8)
            ico = QLabel("○")
            ico.setFixedWidth(26)
            ico.setAlignment(Qt.AlignmentFlag.AlignCenter)
            ico.setStyleSheet(f"color: {palette()['dim']}; font-size: 14px; font-weight: 700;")
            txt = label(title, "muted")
            row.addWidget(ico)
            row.addWidget(txt, 1)
            sl.addLayout(row)
            self.stage_rows[code] = (ico, txt)
        sl.addStretch(1)
        self.scan_progress = Badge("Ожидание", "neutral")
        sl.addWidget(self.scan_progress, 0, Qt.AlignmentFlag.AlignLeft)
        body.addWidget(stages_card)
        log_holder = QVBoxLayout()
        log_holder.setSpacing(8)
        self.scan_log = LiveLog(min_height=260)
        log_holder.addWidget(self.scan_log, 1)
        self.scan_result_strip = QHBoxLayout()
        log_holder.addLayout(self.scan_result_strip)
        body.addLayout(log_holder, 1)
        lay.addLayout(body, 1)
        self.scan_done_hint = label("После завершения откроется карта сервера. Вы сможете проверить найденное перед подключением.", "small", wrap=True)
        lay.addWidget(self.scan_done_hint)
        return page

    def _build_map_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        top = QHBoxLayout()
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Карта сервера", "h2"))
        col.addWidget(label("Проверьте, что найдено. Это тот сервер, который нужно подключить?", "muted", wrap=True))
        top.addLayout(col, 1)
        self.map_version_badge = Badge("WPP", "neutral")
        top.addWidget(self.map_version_badge, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(top)
        self.manual_frame = QFrame()
        self.manual_frame.setObjectName("cardAlt")
        manual_lay = QVBoxLayout(self.manual_frame)
        manual_lay.setContentsMargins(14, 12, 14, 12)
        manual_lay.setSpacing(8)
        manual_lay.addWidget(label("Ручная настройка состояния", "h3"))
        manual_lay.addWidget(label("Заполните то, что уже установлено на VPS. install.sh и другие изменяющие команды не запускаются.", "small", wrap=True))
        mf = QHBoxLayout()
        mf.setSpacing(14)
        mcol1 = QVBoxLayout()
        mcol1.setSpacing(6)
        self.manual_installed = QCheckBox("WPP установлена")
        self.manual_installed.setChecked(True)
        self.manual_version = QLineEdit(DEMO_LATEST)
        self.manual_version.setPlaceholderText("v3.0.3")
        self.manual_domain = QLineEdit()
        self.manual_domain.setPlaceholderText("panel.example.com (необязательно)")
        mcol1.addWidget(self.manual_installed)
        mcol1.addWidget(label("Версия WPP", "small"))
        mcol1.addWidget(self.manual_version)
        mcol1.addWidget(label("Домен панели", "small"))
        mcol1.addWidget(self.manual_domain)
        mf.addLayout(mcol1, 1)
        mcol2 = QVBoxLayout()
        mcol2.setSpacing(6)
        self.manual_ports = QLineEdit()
        self.manual_ports.setPlaceholderText("Доп. порты: 8443/tcp, 443/udp")
        mcol2.addWidget(label("Протоколы и порты", "small"))
        self.manual_proto_grid = QVBoxLayout()
        self.manual_proto_checks: dict[str, tuple[QCheckBox, QSpinBox]] = {}
        for spec in PROTOCOL_CATALOG:
            row = QHBoxLayout()
            row.setSpacing(6)
            check = QCheckBox(spec["name"])
            check.setChecked(spec["code"] in ("vless_xhttp", "vless_reality", "hysteria2"))
            port = QSpinBox()
            port.setRange(1, 65535)
            port.setValue(spec["port"])
            port.setFixedWidth(88)
            row.addWidget(check, 1)
            row.addWidget(port)
            row.addWidget(label(spec["transport"].upper(), "small"))
            self.manual_proto_checks[spec["code"]] = (check, port)
            self.manual_proto_grid.addLayout(row)
        mcol2.addLayout(self.manual_proto_grid)
        mcol2.addWidget(self.manual_ports)
        apply_row = QHBoxLayout()
        apply_row.addStretch(1)
        self.manual_apply = button("Применить ручные данные", icon_name="check", variant="secondary")
        self.manual_apply.clicked.connect(self._apply_manual)
        apply_row.addWidget(self.manual_apply)
        mcol2.addLayout(apply_row)
        mf.addLayout(mcol2, 1)
        manual_lay.addLayout(mf)
        lay.addWidget(self.manual_frame)
        # Карта
        map_card = QFrame()
        map_card.setObjectName("cardAlt")
        map_lay = QVBoxLayout(map_card)
        map_lay.setContentsMargins(8, 8, 8, 8)
        self.map_widget = ServerMapWidget(max_height=380)
        map_lay.addWidget(self.map_widget)
        lay.addWidget(map_card, 1)
        row = QHBoxLayout()
        self.confirm_map_check = QCheckBox("Это тот сервер, который нужно подключить")
        self.confirm_map_check.stateChanged.connect(self._validate_step)
        row.addWidget(self.confirm_map_check)
        row.addStretch(1)
        self.map_warnings = label("", "small")
        row.addWidget(self.map_warnings)
        lay.addLayout(row)
        return page

    def _build_mode_step(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        lay = QVBoxLayout(content)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(10)
        lay.addWidget(label("Режим управления и импорт", "h2"))
        lay.addWidget(label("Для действующего VPS по умолчанию выбрано «Управлять как есть» — без переустановки и перезаписи конфигурации. На сервере импорт ничего не меняет.", "muted", wrap=True))
        self.mode_radio_group = QButtonGroup(self)
        self.mode_radio_group.setExclusive(True)
        self.mode_radios: dict[str, QRadioButton] = {}
        options = [
            ("manage", "Управлять как есть", "Рекомендуется для действующих VPS", "Программа подключается, импортирует данные и берёт на себя мониторинг и безопасные операции. install.sh не запускается, конфиги не перезаписываются.", "shield", "accent", True),
            ("update", "Обновить до последней версии", "После подключения", "Будет предложено обновление: сначала автоматический бэкап, затем /usr/local/sbin/web-panel-proxy-update --ref <tag> и проверка.", "updates", "blue", False),
            ("readonly", "Только мониторинг", "Без права изменений", "Сервер и панель доступны для просмотра, пересканирования и диагностики. Обновление, установка, удаление и изменение протоколов запрещены.", "eye", "violet", False),
            ("reinstall", "Переустановить с нуля", "Опасно · данные будут потеряны", "Полная переустановка WPP. Потребуется отдельное подтверждение вводом слова ПЕРЕУСТАНОВИТЬ; перед этим будет создан бэкап. install.sh никогда не запускается автоматически.", "alert", "danger", False),
        ]
        for code, title, badge, text, icon_name, tone, default in options:
            card = QFrame()
            card.setObjectName("cardAlt")
            cl = QHBoxLayout(card)
            cl.setContentsMargins(14, 9, 14, 9)
            cl.setSpacing(12)
            # кликабельная вся карточка через радио-кнопку
            radio = QRadioButton(title)
            font = radio.font(); font.setBold(True); font.setPointSize(10); radio.setFont(font)
            radio.setChecked(default)
            radio.setCursor(Qt.CursorShape.PointingHandCursor)
            self.mode_radio_group.addButton(radio)
            self.mode_radios[code] = radio
            ic = IconTile(icon_name, tone, 38, 19)
            cl.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
            col = QVBoxLayout()
            col.setSpacing(4)
            trow = QHBoxLayout()
            trow.setSpacing(8)
            trow.addWidget(radio)
            b = Badge(badge, {"accent": "success", "blue": "info", "violet": "violet", "danger": "danger"}.get(tone, "neutral"))
            trow.addWidget(b)
            trow.addStretch(1)
            col.addLayout(trow)
            desc = label(text, "muted", wrap=True)
            col.addWidget(desc)
            cl.addLayout(col, 1)
            radio.toggled.connect(lambda checked, c=code: self._mode_selected(c, checked))
            lay.addWidget(card)
        self.reinstall_ack = QCheckBox("Я понимаю последствия переустановки и подтверждаю, что бэкап будет создан автоматически. Переустановка запустится только после отдельного подтверждения.")
        self.reinstall_ack.setVisible(False)
        self.reinstall_ack.stateChanged.connect(self._validate_step)
        lay.addWidget(self.reinstall_ack)
        self.mode_banner = Banner("", "warn")
        self.mode_banner.setVisible(False)
        lay.addWidget(self.mode_banner)
        # Импорт данных в локальную базу (на сервере ничего не меняется)
        import_card = QFrame()
        import_card.setObjectName("cardAlt")
        il = QVBoxLayout(import_card)
        il.setContentsMargins(15, 11, 15, 11)
        il.setSpacing(7)
        ih = QHBoxLayout()
        ih.setSpacing(8)
        ih.addWidget(IconTile("download", "blue", 30, 15))
        ih.addWidget(label("Импортировать в локальную базу", "h3"))
        ih.addStretch(1)
        ih.addWidget(label("На сервере эти действия ничего не меняют", "small"))
        il.addLayout(ih)
        checks_row = QHBoxLayout()
        checks_row.setSpacing(18)
        self.import_checks: dict[str, QCheckBox] = {}
        for code, title in (
            ("protocols", "Протоколы и подключения"), ("users", "Пользователи"),
            ("subscriptions", "Подписки"), ("nodes", "Ноды"), ("cascades", "Каскады"),
        ):
            check = QCheckBox(title)
            check.setChecked(True)
            self.import_checks[code] = check
            checks_row.addWidget(check)
        checks_row.addStretch(1)
        il.addLayout(checks_row)
        self.save_summary_label = label("", "muted", wrap=True)
        il.addWidget(self.save_summary_label)
        self.save_error = Banner("", "danger")
        self.save_error.setVisible(False)
        il.addWidget(self.save_error)
        il.addWidget(Banner("install.sh не запускается. Данные входа сохраняются в защищённом хранилище ОС, в журнале — только маскированные сведения.", "success", icon_name="shield"))
        lay.addWidget(import_card)
        lay.addStretch(1)
        scroll.setWidget(content)
        outer.addWidget(scroll)
        self.mode_radios["manage"].setChecked(True)
        return page

    def _build_done_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.setSpacing(10)
        lay.addSpacing(20)
        lay.addWidget(IconTile("check-circle", "accent", 70, 32), 0, Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(label("VPS подключён без переустановки", "h1", align=Qt.AlignmentFlag.AlignCenter))
        self.done_subtitle = label("", "muted", wrap=True, align=Qt.AlignmentFlag.AlignCenter)
        self.done_subtitle.setFixedWidth(760)
        self.done_subtitle.setMinimumHeight(68)
        lay.addWidget(self.done_subtitle, 0, Qt.AlignmentFlag.AlignCenter)
        self.done_card = QFrame()
        self.done_card.setObjectName("cardAlt")
        self.done_card.setMaximumWidth(690)
        self.done_layout = QVBoxLayout(self.done_card)
        self.done_layout.setContentsMargins(18, 14, 18, 14)
        self.done_layout.setSpacing(7)
        lay.addWidget(self.done_card, 0, Qt.AlignmentFlag.AlignCenter)
        self.done_extra = QVBoxLayout()
        self.done_extra.setSpacing(8)
        lay.addLayout(self.done_extra)
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addStretch(1)
        dash = button("На дашборд", icon_name="dashboard", variant="secondary")
        dash.clicked.connect(lambda: self._done_navigate("dashboard", {}))
        row.addWidget(dash)
        diag = button("Запустить диагностику", icon_name="activity", variant="secondary")
        diag.clicked.connect(lambda: self._done_navigate("servers", {"scan": self.server_id}))
        row.addWidget(diag)
        panel = button("Открыть панель", icon_name="external", variant="primary")
        panel.clicked.connect(lambda: _open_panel(self, self.ctx, self.core.server(self.server_id) or {}))
        row.addWidget(panel)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Начальные значения и режимы
    # ------------------------------------------------------------------
    def _apply_prefill(self) -> None:
        if self.new_server:
            self._set_mode("A", initial=True)
            self.modes_frame.setVisible(False)
            host = str(self.prefill.get("host", "") or "").strip()
            if host:
                self.fields_a["host"].setText(host)
                self.fields_a["name"].setText("VPS · " + host)
            if self.prefill.get("demo"):
                self.fields_a["name"].setText("Демо · новый VPS")
                self.fields_a["host"].setText(host or "203.0.113.77")
                self.fields_a["password"].setText("demo-only-password")
                self.fields_a["demo"].setChecked(True)
            self.stepper.setVisible(False)
            self._update_footer()
            return
        mode = str(self.prefill.get("mode", "A")).upper()
        if mode not in ("A", "B", "C"):
            mode = "A"
        self._set_mode(mode, initial=True)
        host = str(self.prefill.get("host", "") or "").strip()
        if host:
            fields = self.fields_b if mode == "B" else self.fields_c if mode == "C" else self.fields_a
            if mode != "B" and "host" in fields:
                fields["host"].setText(host)
        if mode == "B":
            url = str(self.prefill.get("panel_url", "") or "").strip()
            if url:
                self.panel_url_edit.setText(url)
            else:
                self._fill_demo_b()
        elif host:
            self.fields_a["host"].setText(host)
            self.fields_c["host"].setText(host)

    def _set_mode(self, code: str, *, initial: bool = False) -> None:
        self.mode = code
        self.access_stack.setCurrentIndex({"A": 0, "B": 1, "C": 2}[code])
        for c, chip in self.mode_buttons.items():
            chip.setChecked(c == code)
        self.mode_hint.setText({
            "A": "Рекомендуемый режим для действующего VPS",
            "B": "Импорт из веб-панели · демо-стенд",
            "C": "Если автообнаружение не сработало",
        }[code])
        self.check_button.setVisible(code != "B")
        self.fill_demo_button.setVisible(code in ("A", "C", "B"))
        self.fill_demo_button.setText("Заполнить демо-стенд" if code != "B" else "Подставить демо-панель")
        if code == "B":
            self.b_demo.setChecked(True)
            if not self.panel_url_edit.text():
                self._fill_demo_b()
        self.connection_ok = False
        self.panel_ok = False
        self._clear_checks()
        if not initial:
            self._update_footer()

    def _invalidate(self, *args) -> None:
        if self.mode == "B":
            self.panel_ok = False
        else:
            self.connection_ok = False
        self._clear_checks()
        self._update_footer()

    def _clear_checks(self) -> None:
        clear_layout(self.check_area)

    def _fill_demo(self) -> None:
        if self.mode == "B":
            self._fill_demo_b()
            return
        fields = self.fields_c if self.mode == "C" else self.fields_a
        fields["name"].setText("Демо · существующий VPS" if self.mode == "A" else "Демо · ручная настройка")
        fields["host"].setText("203.0.113.77")
        fields["ssh_port"].setValue(22)
        fields["ssh_user"].setText("root")
        fields["auth_type"].setCurrentIndex(0)
        fields["password"].setText("demo-only-password")
        fields["demo"].setChecked(True)
        if self.mode == "A":
            QTimer.singleShot(60, self._check_connection)
        else:
            self._update_footer()

    def _fill_demo_b(self) -> None:
        self.panel_url_edit.setText("https://panel.hel.demo.example.com")
        self.panel_login_edit.setText("admin")
        self.panel_password_edit.setText("demo-panel-password")
        self.b_demo.setChecked(True)
        self._update_footer()

    def _switch_b_to_a(self) -> None:
        url = self.panel_url_edit.text().strip()
        self._set_mode("A")
        if url:
            import re
            host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]
            self.fields_a["host"].setText(host)
            self.fields_a["name"].setText("VPS · " + (host or "новый"))
        self._update_footer()

    # ------------------------------------------------------------------
    # Шаг 1: поля, проверка подключения, панель
    # ------------------------------------------------------------------
    def _fields(self) -> dict:
        if self.mode == "B":
            return {
                "name": "Демо · импорт из панели" if self.b_demo.isChecked() else "VPS · импорт из панели",
                "host": "198.51.100.17", "ssh_port": 22, "ssh_user": "root", "auth_type": "password",
                "password": "demo-panel-import", "key_path": "", "passphrase": "", "demo": self.b_demo.isChecked(),
            }
        source = self.fields_c if self.mode == "C" else self.fields_a
        return {
            "name": source["name"].text().strip(), "host": source["host"].text().strip(),
            "ssh_port": source["ssh_port"].value(), "ssh_user": source["ssh_user"].text().strip(),
            "auth_type": source["auth_type"].currentData(), "password": source["password"].text(),
            "key_path": source["key_path"].text().strip(), "passphrase": source["passphrase"].text(),
            "demo": source["demo"].isChecked(),
        }

    def _validate_access_inputs(self, fields: dict) -> bool:
        if not fields["host"]:
            self._show_check_error("Укажите IP-адрес или домен VPS")
            return False
        if not fields["ssh_user"]:
            self._show_check_error("Укажите SSH-логин")
            return False
        if not fields["demo"]:
            if fields["auth_type"] == "password" and not fields["password"]:
                self._show_check_error("Введите пароль SSH или отметьте демо-стенд")
                return False
            if fields["auth_type"] == "key" and not fields["key_path"]:
                self._show_check_error("Укажите путь к приватному SSH-ключу")
                return False
        return True

    def _show_check_error(self, message: str) -> None:
        self._clear_checks()
        b = Banner(message, "danger")
        self.check_area.addWidget(b)

    def _check_connection(self) -> None:
        if self._busy:
            return
        self._clear_checks()
        if self.mode == "B":
            self._check_panel()
            return
        fields = self._fields()
        if not self._validate_access_inputs(fields):
            return
        self.connection_ok = False
        self._busy = True
        self.check_button.setEnabled(False)
        self.check_button.setText("Проверяем…")
        self._update_footer()
        checking = Banner("Проверяем ping/SSH-вход, ОС и архитектуру, root, curl/git, порт 443/tcp…", "info")
        self.check_area.addWidget(checking)
        # Поля для ядра: используем payload без имени
        payload = {k: fields[k] for k in ("host", "ssh_port", "ssh_user", "auth_type", "password", "key_path", "passphrase", "demo")}
        worker = FunctionWorker(lambda progress: self.core.test_connection(payload))
        self._check_worker = worker
        worker.succeeded.connect(self._on_check_done)
        worker.failed.connect(self._on_check_failed)
        worker.finished.connect(self._worker_finished)
        worker.start()

    def _on_check_done(self, result: dict) -> None:
        self._busy = False
        self.check_button.setEnabled(True)
        self.check_button.setText("Проверить подключение")
        self._clear_checks()
        checks = result.get("checks", [])
        ok = bool(result.get("ok"))
        self.connection_ok = ok
        for check in checks:
            self.check_area.addWidget(self._check_row(check))
        if not ok:
            self.check_area.addWidget(Banner(result.get("error", "Подключение не прошло. Исправьте доступы и повторите проверку."), "danger"))
        elif all(c.get("status") != "warn" for c in checks):
            self.ctx.toast.emit("Подключение проверено: все требования выполнены", "success")
        self._update_footer()

    def _on_check_failed(self, message: str, code: str, extra: dict) -> None:
        self._busy = False
        self.check_button.setEnabled(True)
        self.check_button.setText("Проверить подключение")
        self._show_check_error(message)
        self._update_footer()

    def _check_row(self, check: dict) -> QFrame:
        status = check.get("status", "warn")
        frame = QFrame()
        frame.setObjectName("cardAlt")
        frame.setFixedHeight(32)
        lay = QHBoxLayout(frame)
        lay.setContentsMargins(10, 3, 10, 3)
        lay.setSpacing(9)
        p = palette()
        color = {"ok": p["accent"], "warn": p["warn"], "fail": p["danger"]}.get(status, p["muted"])
        glyph = {"ok": "OK", "warn": "!", "fail": "X"}.get(status, "•")
        icon = QLabel(glyph)
        icon.setFixedSize(20, 20)
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setStyleSheet(f"background: {color}; color: {p['accent_ink'] if status=='ok' else '#0B1220'}; border-radius: 10px; font-weight: 700; font-size: 8px;")
        lay.addWidget(icon, 0, Qt.AlignmentFlag.AlignVCenter)
        title = label(check.get("label", ""), "body")
        title.setFixedWidth(230)
        title.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {p['text']}; background: transparent;")
        lay.addWidget(title, 0, Qt.AlignmentFlag.AlignVCenter)
        detail_text = str(check.get("detail", ""))
        if len(detail_text) > 112:
            detail_text = detail_text[:109].rstrip() + "…"
        detail = label(detail_text, "small")
        detail.setStyleSheet(f"font-size: 11px; color: {p['muted']}; background: transparent;")
        detail.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        detail.setToolTip(str(check.get("detail", "")))
        lay.addWidget(detail, 1, Qt.AlignmentFlag.AlignVCenter)
        return frame

    def _check_panel(self) -> None:
        if not self.b_demo.isChecked():
            self._clear_checks()
            self.panel_ok = False
            self.check_area.addWidget(Banner(
                "Импорт из реальной веб-панели в этой версии не поддерживается: у WPP нет полного публичного API, "
                "а встроенный headless-браузер не входит в сборку. Нажмите «Перейти к режиму A» — он прочитает данные по SSH.",
                "warn", title="Режим B недоступен для реального VPS",
            ))
            self._update_footer()
            return
        url = self.panel_url_edit.text().strip()
        if not url.startswith("https://"):
            self._show_check_error("Укажите HTTPS-адрес панели, например https://panel.example.com")
            return
        if not self.panel_login_edit.text().strip() or not self.panel_password_edit.text():
            self._show_check_error("Введите логин и пароль администратора панели (для демо-стенда они уже подставлены)")
            return
        self.panel_ok = True
        self._clear_checks()
        checks = [
            {"label": "Доступность панели", "status": "ok", "detail": "Демо-стенд: HTTPS-панель отвечает, сертификат действителен"},
            {"label": "Учётные данные администратора", "status": "ok", "detail": "Демо-стенд: вход выполнен, сессия администратора получена"},
            {"label": "Данные для импорта", "status": "ok", "detail": "Протоколы, пользователи, подписки, ноды и каскады будут прочитаны из демо-снимка"},
        ]
        for c in checks:
            self.check_area.addWidget(self._check_row(c))
        self.check_area.addWidget(Banner("Для демо-стенда импорт имитируется. На реальном VPS используйте режим A.", "info"))
        self._update_footer()

    def _worker_finished(self) -> None:
        worker = self.sender()
        if worker is self._check_worker:
            self._check_worker = None
            try:
                worker.deleteLater()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Сканирование
    # ------------------------------------------------------------------
    def _start_scan(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.scan = None
        self._stage_states = {}
        for code, (ico, title) in self.stage_rows.items():
            ico.setText("○")
            ico.setStyleSheet(f"color: {palette()['dim']}; font-size: 14px; font-weight: 700;")
            title.setObjectName("muted")
            repolish(title)
        self.scan_log.clear_log()
        self.scan_banner.setVisible(False)
        self.scan_result_strip and clear_layout(self.scan_result_strip)
        self.scan_badge.setText("Выполняется")
        self.scan_badge.set_tone("info")
        self.scan_progress.setText("Сканирование…")
        self.scan_progress.set_tone("info")
        fields = self._fields()
        self.scan_fields_cache = fields

        def job(progress_emit):
            if self.mode == "B":
                def cb(stage, line):
                    progress_emit((stage, line))
                scan = demo_scan(fields["host"], scenario="helsinki_drift", progress=cb, slow=True)
                scan["domain"] = self.panel_url_edit.text().strip().replace("https://", "").split("/")[0]
                scan["panel_url"] = self.panel_url_edit.text().strip()
                scan["cert"]["subject"] = scan["domain"]
                return scan
            if fields.get("demo"):
                def cb(stage, line):
                    progress_emit((stage, line))
                return demo_scan(fields["host"], scenario="frankfurt", progress=cb, slow=True)
            return self.core.scan_with_fields(fields, progress=lambda stage, line: progress_emit((stage, line)))

        self._scan_log_stage("ssh", active=True)
        worker = FunctionWorker(job)
        self._scan_worker = worker
        worker.progress.connect(self._on_scan_progress)
        worker.succeeded.connect(self._on_scan_done)
        worker.failed.connect(self._on_scan_failed)
        worker.finished.connect(self._scan_worker_finished)
        worker.start()

    def _stage_index(self, stage: str) -> int:
        if stage == "cert":
            return 4
        for i, (code, _) in enumerate(SCAN_STAGES):
            if code == stage:
                return i
        return -1

    def _scan_log_stage(self, stage: str, *, active: bool = False) -> None:
        index = self._stage_index(stage)
        if index < 0:
            return
        for i, (code, title) in enumerate(SCAN_STAGES):
            ico, txt = self.stage_rows[code]
            if i < index:
                ico.setText("OK")
                ico.setStyleSheet(f"color: {palette()['accent']}; font-size: 13px; font-weight: 700;")
                txt.setObjectName("muted")
            elif i == index:
                ico.setText("●" if active else "◔")
                ico.setStyleSheet(f"color: {palette()['blue']}; font-size: 12px; font-weight: 700;")
                txt.setObjectName("body")
            else:
                ico.setText("○")
                ico.setStyleSheet(f"color: {palette()['dim']}; font-size: 14px; font-weight: 700;")
                txt.setObjectName("muted")
            repolish(txt)

    def _on_scan_progress(self, event) -> None:
        if not isinstance(event, (tuple, list)) or len(event) != 2:
            return
        stage, line = event
        self._scan_log_stage(stage, active=True)
        self.scan_log.append_line(str(line))

    def _on_scan_done(self, scan: dict) -> None:
        self._busy = False
        self.scan = scan
        for code, (ico, txt) in self.stage_rows.items():
            ico.setText("OK")
            ico.setStyleSheet(f"color: {palette()['accent']}; font-size: 13px; font-weight: 700;")
            txt.setObjectName("muted")
            repolish(txt)
        self.scan_badge.setText("Готово")
        self.scan_badge.set_tone("success")
        self.scan_progress.setText("Сканирование завершено")
        self.scan_progress.set_tone("success")
        self.scan_log.append_line("")
        self.scan_log.append_line("OK: сканирование завершено. Сервер не изменялся.")
        installed = scan.get("wpp_installed")
        strip_items = [
            ("WPP " + (scan.get("wpp_version") or "не найдена"), "success" if installed else "neutral"),
            (f"Протоколов: {len(scan.get('protocols', []))}", "info"),
            (f"Пользователей: {len(scan.get('users', []))}", "info"),
            (f"Предупреждений: {len(scan.get('warnings', []))}", "warn" if scan.get("warnings") else "neutral"),
        ]
        for text, tone in strip_items:
            self.scan_result_strip.addWidget(Badge(text, tone))
        self.scan_result_strip.addStretch(1)
        self._populate_map_from_scan()
        self._update_footer()

    def _on_scan_failed(self, message: str, code: str, extra: dict) -> None:
        self._busy = False
        self.scan_badge.setText("Ошибка")
        self.scan_badge.set_tone("danger")
        self.scan_progress.setText("Сканирование прервано")
        self.scan_progress.set_tone("danger")
        self.scan_banner.set_tone("danger")
        self.scan_banner.set_title("Не удалось просканировать сервер")
        self.scan_banner.set_text(message)
        self.scan_banner.setVisible(True)
        self.scan_log.append_line("[ошибка] " + message)
        self._update_footer()

    def _scan_worker_finished(self) -> None:
        worker = self.sender()
        if worker is self._scan_worker:
            self._scan_worker = None
            try:
                worker.deleteLater()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Карта и ручной режим
    # ------------------------------------------------------------------
    def _populate_map_from_scan(self) -> None:
        scan = self.scan or {}
        self.map_widget.set_scan(scan)
        installed = scan.get("wpp_installed")
        self.map_version_badge.setText(("WPP " + (scan.get("wpp_version") or "—")) if installed else "WPP не найдена")
        self.map_version_badge.set_tone("success" if installed else "info")
        self.map_warnings.setText(f"Предупреждений: {len(scan.get('warnings', []))}" if scan.get("warnings") else "Критических замечаний нет")
        self.confirm_map_check.setChecked(False)
        self._sync_save_summary()

    def _apply_manual(self) -> None:
        fields = self._fields()
        installed = self.manual_installed.isChecked()
        version = self.manual_version.text().strip()
        if installed:
            if not version.startswith("v"):
                version = "v" + version
            if not is_stable_tag(version):
                self._manual_error("Версия WPP должна иметь вид vX.Y.Z, например v3.0.3")
                return
        domain = self.manual_domain.text().strip().lower()
        if domain:
            import re
            if not re.match(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", domain):
                self._manual_error("Домен указан некорректно, например panel.example.com")
                return
        protocols = []
        for spec in PROTOCOL_CATALOG:
            check, port = self.manual_proto_checks[spec["code"]]
            if check.isChecked():
                protocols.append({
                    "remote_id": spec["code"], "code": spec["code"], "name": spec["name"], "enabled": True,
                    "port": int(port.value()), "transport": spec["transport"], "status": "running", "config": {},
                })
        ports = []
        for spec in PORT_SPECS:
            observed = False
            if spec["key"] == "52000–52999/udp":
                observed = any(p["transport"] == "udp" and p["enabled"] and 52000 <= p["port"] <= 52999 for p in protocols)
            elif spec["key"] == "22/tcp":
                observed = True
            else:
                observed = any(p["transport"] == spec["proto"] and p["port"] == spec["port"] for p in protocols) or spec["key"] == "443/tcp"
            ports.append({"key": spec["key"], "port": spec["port"], "proto": spec["proto"], "label": spec["label"],
                          "state": "open" if observed and installed else "closed", "firewall": bool(observed and installed)})
        for extra in self.manual_ports.text().split(","):
            extra = extra.strip().lower()
            if extra:
                ports.append({"key": extra, "port": 0, "proto": "tcp", "label": "Указан вручную", "state": "open", "firewall": True})
        tmp = 512
        scan = {
            "source": "manual", "collected_at": "", "host": fields["host"], "hostname": fields["host"],
            "os_name": "Указано вручную", "os_id": "", "os_version_id": "", "kernel": "", "arch": "x86_64",
            "root": fields["ssh_user"] == "root", "ssh_user": fields["ssh_user"], "wpp_installed": installed,
            "wpp_version": version if installed else "", "latest_version": self.core.latest_stable(),
            "update_available": bool(installed and version != self.core.latest_stable()),
            "install_paths": [], "services": [],
            "domain": domain, "panel_url": f"https://{domain}" if domain else (f"https://{fields['host']}" if installed else ""),
            "cert": {"valid": bool(domain), "issuer": "не проверялся (ручной режим)", "days_left": None, "subject": domain},
            "tmp_free_mb": tmp, "vartmp_free_mb": None, "disk_risk": False,
            "firewall": {"backend": "не проверялся", "status": "unknown", "allowed": []},
            "ports": ports, "protocols": protocols if installed else [], "users": [], "subscriptions": [],
            "nodes": [], "cascades": [],
            "warnings": ["Ручной режим: состояние указано пользователем, автоматическая проверка не выполнялась."],
            "checks": [],
        }
        scan["checks"] = build_checks(scan)
        self.scan = scan
        self._populate_map_from_scan()
        self.ctx.toast.emit("Ручные данные применены к карте сервера", "info")
        self._update_footer()

    def _manual_error(self, text: str) -> None:
        MessageDialog(self, "Проверьте ручные данные", text, tone="warn").exec()

    # ------------------------------------------------------------------
    # Шаг 3: режим управления
    # ------------------------------------------------------------------
    def _mode_selected(self, code: str, checked: bool) -> None:
        if not checked:
            return
        self.management_intent = code
        danger = code == "reinstall"
        self.reinstall_ack.setVisible(danger)
        if danger:
            self.mode_banner.set_tone("danger")
            self.mode_banner.set_title("Переустановка с нуля")
            self.mode_banner.set_text(
                "После сохранения сервер будет подключён без переустановки. Кнопка переустановки появится на финальном экране и потребует "
                "ввести слово ПЕРЕУСТАНОВИТЬ. Перед запуском будет автоматически создан бэкап. install.sh не запускается на этом шаге."
            )
            self.mode_banner.setVisible(True)
        elif code == "readonly":
            self.mode_banner.set_tone("info")
            self.mode_banner.set_title("Только мониторинг")
            self.mode_banner.set_text("Можно пересканировать сервер и смотреть данные. Обновление, установка, удаление и изменение протоколов будут недоступны, пока режим не переключён на «Управлять как есть».")
            self.mode_banner.setVisible(True)
        elif code == "update":
            self.mode_banner.set_tone("warn")
            self.mode_banner.set_title("Обновление — отдельным подтверждением")
            self.mode_banner.set_text("На финальном экране появится кнопка «Перейти к обновлению». Обновление начнётся только после вашего подтверждения и автоматического бэкапа.")
            self.mode_banner.setVisible(True)
        else:
            self.mode_banner.setVisible(False)
        self._sync_save_summary()
        self._update_footer()

    # ------------------------------------------------------------------
    # Шаг 4: сохранение
    # ------------------------------------------------------------------
    def _sync_save_summary(self) -> None:
        if not hasattr(self, "save_summary_label"):
            return
        scan = self.scan or {}
        fields = self._fields()
        mode_text = {
            "manage": "управлять как есть", "update": "обновить после подключения",
            "readonly": "только мониторинг", "reinstall": "переустановить с нуля — только после отдельного подтверждения",
        }.get(self.management_intent, "управлять как есть")
        summary = (
            f"{fields['name'] or fields['host']} · {fields['ssh_user']}@{fields['host']}:{fields['ssh_port']} · "
            f"WPP {scan.get('wpp_version') or 'не найдена'} · домен: {scan.get('domain') or 'не привязан'} · "
            f"источник: {'ручная настройка' if self.mode == 'C' else 'автообнаружение'} · режим: {mode_text}. "
            f"К импорту: протоколов — {len(scan.get('protocols', []))}, пользователей — {len(scan.get('users', []))}, "
            f"подписок — {len(scan.get('subscriptions', []))}, нод — {len(scan.get('nodes', []))}, каскадов — {len(scan.get('cascades', []))}."
        )
        self.save_summary_label.setText(summary)

    def _save(self) -> None:
        if not self.scan:
            self.save_error.set_title("Нет данных для сохранения")
            self.save_error.set_text("Сначала завершите сканирование или примените ручные данные.")
            self.save_error.setVisible(True)
            return
        fields = self._fields()
        if not fields["host"]:
            self.save_error.setText("Не указан адрес сервера")
            self.save_error.setVisible(True)
            return
        items = tuple(code for code, check in self.import_checks.items() if check.isChecked())
        if self.mode == "C" and not self.scan.get("protocols") and not items:
            pass
        payload = {**fields}
        if self.mode == "B" and self.b_demo.isChecked():
            payload["name"] = "Демо · импорт из панели"
        mode = "monitor" if self.management_intent == "readonly" else "manage"
        try:
            server_id = self.core.connect_existing(
                payload, self.scan, management_mode=mode, import_items=items,
                panel_login=self.panel_login_edit.text().strip() if self.mode == "B" else "",
                panel_password=self.panel_password_edit.text() if self.mode == "B" else "",
                tag="existing,imported",
            )
        except Exception as exc:  # noqa: BLE001
            self.save_error.set_title("Не удалось сохранить сервер")
            self.save_error.set_text(str(exc))
            self.save_error.setVisible(True)
            return
        self.server_id = server_id
        self.saved_server = self.core.server(server_id)
        self.save_error.setVisible(False)
        self._show_done()

    def _show_done(self) -> None:
        self.step = len(STEP_NAMES)
        server = self.saved_server or {}
        scan = self.scan or {}
        self.stepper.set_current(len(STEP_NAMES))
        self.stack.setCurrentWidget(self.done_page)
        self.footer.setVisible(False)
        self.done_subtitle.setText(
            f"«{server.get('name')}» добавлен как «Существующий» · WPP {scan.get('wpp_version') or '—'}.\n"
            "install.sh не запускался, конфигурация на сервере не изменялась."
        )
        clear_layout(self.done_layout)
        from .widgets import Divider
        for key, value in (
            ("Сервер", f"{server.get('name', '—')} · {server.get('host', '—')}"),
            ("WPP", scan.get("wpp_version") or "не найдена"),
            ("Домен панели", scan.get("domain") or "не привязан"),
            ("Режим управления", {
                "readonly": "Только мониторинг",
                "update": "Управлять как есть · обновление — отдельным подтверждением",
                "reinstall": "Управлять как есть · переустановка — отдельным подтверждением",
            }.get(self.management_intent, "Управлять как есть")),
            ("Импортировано", f"протоколов: {len(self.core.db.protocols(self.server_id))} · пользователей: {len(self.core.db.users(self.server_id))} · подписок: {len(self.core.db.subscriptions(self.server_id))}"),
            ("Данные входа", "сохранены в защищённом хранилище ОС" if not server.get("demo") else "демо-стенд: реальные секреты не используются"),
        ):
            row = QHBoxLayout()
            row.addWidget(label(key, "muted"))
            row.addStretch(1)
            row.addWidget(label(value, "body"))
            self.done_layout.addLayout(row)
        clear_layout(self.done_extra)
        if self.management_intent == "update":
            self.done_extra.addWidget(Banner("Выбран режим «Обновить до последней версии». Автоматически обновление не запускалось. Перейдите к экрану обновлений, чтобы подтвердить его и создать бэкап.", "warn"))
            go = button("Перейти к обновлению", icon_name="updates", variant="primary")
            go.clicked.connect(lambda: self._done_navigate("updates", {"server_id": self.server_id}))
            self.done_extra.addWidget(go, 0, Qt.AlignmentFlag.AlignCenter)
        elif self.management_intent == "reinstall":
            self.done_extra.addWidget(Banner("Выбран режим «Переустановить с нуля», но переустановка НЕ запускалась. Для продолжения потребуется отдельное подтверждение; перед запуском будет создан бэкап.", "danger"))
            reinstall = button("Переустановить с нуля…", icon_name="alert", variant="dangerOutline")
            reinstall.clicked.connect(self._ask_reinstall)
            self.done_extra.addWidget(reinstall, 0, Qt.AlignmentFlag.AlignCenter)
        self.ctx.toast.emit("Существующий VPS подключён без переустановки", "success")

    def _ask_reinstall(self) -> None:
        server = self.core.server(self.server_id)
        if not server:
            return
        dialog = ConfirmDialog(
            self, "Переустановить WPP с нуля?",
            f"На сервере «{server['name']}» ({server['host']}) будет выполнена чистая установка WPP. "
            "Службы, пользователи, подписки, ключи и настройки панели будут заменены. Это действие нельзя отменить.",
            confirm_text="Переустановить", tone="danger", icon_name="alert",
            require_text="ПЕРЕУСТАНОВИТЬ",
            checkbox_text="Я понимаю последствия. Автоматический бэкап будет создан перед переустановкой.",
            details="install.sh будет запущен только после подтверждения. При ошибке установка остановится; резервная копия останется в приложении.",
        )
        if dialog.exec() == ConfirmDialog.DialogCode.Accepted and dialog.confirmed:
            self.ctx.navigate.emit("install", {"server_id": self.server_id, "reinstall": True})
            self.accept()

    def _done_navigate(self, target: str, payload: dict) -> None:
        self.ctx.navigate.emit(target, payload)
        self.accept()

    # ------------------------------------------------------------------
    # Навигация по шагам
    # ------------------------------------------------------------------
    def _go_step(self, step: int) -> None:
        self.step = step
        self.stack.setCurrentIndex(step)
        self.stepper.set_current(step)
        self.footer.setVisible(True)
        self._update_footer()
        if step == 0:
            pass
        elif step == 1:
            self.scan_badge.setText("Выполняется" if self._busy else ("Готово" if self.scan else "Ожидание"))
        elif step == 2:
            self.manual_frame.setVisible(self.mode == "C")
            self.confirm_map_check.setChecked(False)
            self._populate_map_from_scan()
        elif step == 3:
            self._sync_save_summary()

    def _update_footer(self) -> None:
        if self.step >= len(STEP_NAMES) or not hasattr(self, "footer"):
            return
        self.footer.setVisible(True)
        if self.new_server:
            self.step_label.setText("Новый VPS · проверка требований и SSH-доступа")
            self.back_button.setVisible(False)
            self.next_button.setText("Добавить VPS и перейти к установке")
            self.next_button.setIcon(self._icon("arrow-right"))
            self.next_button.setEnabled(self.connection_ok and not self._busy)
            self.next_button.setIconSize(QSize(16, 16))
            self.check_button.setVisible(self.step == 0)
            self.fill_demo_button.setVisible(True)
            self.mode_hint.setText("Новый сервер: после проверки откроется мастер установки WPP")
            return
        self.step_label.setText(f"Шаг {self.step + 1} из {len(STEP_NAMES)} · {STEP_NAMES[self.step]}")
        self.back_button.setVisible(self.step in (1, 2, 3))
        self.back_button.setEnabled(not self._busy and self.step != 1)
        if self.step == 0:
            self.next_button.setText("Продолжить")
            self.next_button.setIcon(QIcon())
            if self.mode == "A":
                self.next_button.setEnabled(self.connection_ok and not self._busy)
            elif self.mode == "B":
                self.next_button.setEnabled(self.panel_ok and not self._busy)
            else:
                self.next_button.setEnabled(not self._busy)
        elif self.step == 1:
            self.next_button.setText("К карте сервера")
            self.next_button.setIcon(self._icon("arrow-right"))
            self.next_button.setEnabled(bool(self.scan) and not self._busy)
        elif self.step == 2:
            self.next_button.setText("Выбрать режим")
            self.next_button.setIcon(self._icon("arrow-right"))
            self.next_button.setEnabled(bool(self.scan) and self.confirm_map_check.isChecked() and not self._busy)
        elif self.step == 3:
            self.next_button.setText("Подключить VPS")
            self.next_button.setIcon(self._icon("link"))
            enabled = not (self.management_intent == "reinstall" and not self.reinstall_ack.isChecked())
            self.next_button.setEnabled(enabled and not self._busy)
        self.next_button.setIconSize(QSize(16, 16))
        # Кнопка проверки видна только на шаге 0
        self.check_button.setVisible(self.step == 0 and self.mode != "B")
        self.fill_demo_button.setVisible(self.step == 0)
        self.scan_progress.setVisible(self.step == 1)
        # На шаге 3 и 4 скрытые элементы не мешают

    @staticmethod
    def _icon(name: str):
        from .icons import icon
        return icon(name, palette()["accent_ink"], 16)

    def _validate_step(self, *args) -> None:
        self._update_footer()

    def _go_back(self) -> None:
        if self._busy:
            return
        if self.step == 3:
            self._go_step(2)
        elif self.step == 2:
            self._go_step(0)
        elif self.step == 1:
            self._go_step(0)

    def _next(self) -> None:
        if self.step == 0:
            if self.new_server:
                if not self.connection_ok:
                    self._check_connection()
                    return
                self._save_new_server()
                return
            if self.mode == "C":
                fields = self._fields()
                if not self._validate_access_inputs(fields):
                    return
                self.manual_frame.setVisible(True)
                if not self.scan:
                    # Применяем ручные данные по умолчанию, чтобы карта не была пустой.
                    self._apply_manual_silent()
                self._go_step(2)
                return
            if self.mode == "B":
                if not self.panel_ok:
                    self._check_panel()
                    if not self.panel_ok:
                        return
            self._go_step(1)
            self._start_scan()
        elif self.step == 1:
            if self.scan and not self._busy:
                self._go_step(2)
        elif self.step == 2:
            if self.scan and self.confirm_map_check.isChecked():
                self._go_step(3)
                if self.mode == "C":
                    self.mode_radios["manage"].setChecked(True)
        elif self.step == 3:
            if self.management_intent == "reinstall" and not self.reinstall_ack.isChecked():
                return
            self._save()

    def _save_new_server(self) -> None:
        fields = self._fields()
        if not self.connection_ok:
            return
        try:
            server_id = self.core.create_server(
                name=fields["name"] or fields["host"], host=fields["host"], ssh_port=fields["ssh_port"],
                ssh_user=fields["ssh_user"], auth_type=fields["auth_type"], password=fields["password"],
                key_path=fields["key_path"], passphrase=fields["passphrase"], demo=bool(fields["demo"]),
                kind="new", status="online", tags="new",
            )
        except Exception as exc:  # noqa: BLE001
            MessageDialog(self, "Не удалось добавить VPS", str(exc), tone="danger").exec()
            return
        self.ctx.toast.emit("Новый VPS добавлен. Проверка требований пройдена", "success")
        self.ctx.navigate.emit("install", {"server_id": server_id})
        self.accept()

    def _apply_manual_silent(self) -> None:
        # Копия _apply_manual без модальных сообщений об ошибке (вызывается после валидации).
        before = self.scan
        try:
            self._apply_manual()
        except Exception:
            self.scan = before

    def _worker_finished_guard(self) -> None:
        return None

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._busy:
            event.ignore()
            self.ctx.toast.emit("Дождитесь завершения проверки или сканирования", "warn")
            return
        super().closeEvent(event)
