"""Экран «Панель»: протоколы, пользователи, подписки, ноды, каскад, домен, порты."""

from __future__ import annotations

import json

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QScrollArea,
    QSizePolicy, QTableWidget, QTabWidget, QVBoxLayout, QWidget,
)

from ..config import FIREWALL_PROVIDER_NOTE, PORT_SPECS, PROTOCOL_CATALOG, PROTOCOLS_BY_CODE
from ..dialogs import (
    AddNodeDialog, CascadeDialog, ConfirmDialog, DomainDialog, LinkDialog, MessageDialog,
    NodeRestoreDialog, ProtocolDialog, SubscriptionDialog, UserDialog,
)
from ..security import safe_filename
from ..servermap import ServerMapDialog, _open_panel
from ..theme import palette
from ..widgets import (
    Badge, Banner, Card, EmptyState, IconTile, PageHeader, ToggleSwitch, button, clear_layout,
    format_traffic, icon_button, label, setup_table,
)
from .base import BasePage


def _cell(widget: QWidget, margins: tuple[int, int, int, int] = (4, 2, 4, 2), spacing: int = 6) -> QWidget:
    holder = QWidget()
    lay = QHBoxLayout(holder)
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    lay.addWidget(widget)
    return holder


def _two_line(top: QWidget | str, bottom: str = "", *, bottom_tone: str = "small") -> QWidget:
    holder = QWidget()
    lay = QVBoxLayout(holder)
    lay.setContentsMargins(6, 2, 4, 2)
    lay.setSpacing(1)
    if isinstance(top, str):
        lay.addWidget(label(top, "body"))
    else:
        row = QHBoxLayout(); row.setSpacing(6); row.addWidget(top); row.addStretch(1)
        row.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(row)
    if bottom:
        lay.addWidget(label(bottom, bottom_tone))
    return holder


def _table_card(title: str = "", subtitle: str = "") -> tuple[Card, QVBoxLayout]:
    card = Card(margins=(16, 12, 16, 10), spacing=8)
    if title:
        card.body.addWidget(label(title, "h3"))
    if subtitle:
        card.body.addWidget(label(subtitle, "small", wrap=True))
    return card, card.body


class PanelPage(BasePage):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.current_server_id = ""
        self._populating = False
        self._refresh_pending = False
        self._build()

    # ------------------------------------------------------------------
    # Каркас
    # ------------------------------------------------------------------
    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 20)
        root.setSpacing(12)
        header = PageHeader(
            "Панель WPP",
            "Протоколы, пользователи, подписки, ноды, каскады, домен и порты установленной панели.",
            eyebrow="WPP CONTROL",
        )
        self.server_combo = QComboBox()
        self.server_combo.setMinimumWidth(280)
        self.server_combo.setMaximumWidth(340)
        self.server_combo.currentIndexChanged.connect(self._server_changed)
        header.actions.addWidget(label("Сервер:", "small"))
        header.actions.addWidget(self.server_combo)
        self.copy_button = icon_button("copy", "Скопировать HTTPS-адрес панели")
        self.copy_button.clicked.connect(self._copy_panel_url)
        header.actions.addWidget(self.copy_button)
        self.open_button = button("Открыть панель", icon_name="external", variant="primary")
        self.open_button.setObjectName("openPanelButton")
        self.open_button.clicked.connect(self._open_current_panel)
        header.actions.addWidget(self.open_button)
        root.addWidget(header)
        self.banner_holder = QVBoxLayout()
        self.banner_holder.setSpacing(8)
        root.addLayout(self.banner_holder)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.currentChanged.connect(lambda _: self._on_tab_changed())
        self.tabs.addTab(self._build_protocols_tab(), "Протоколы")
        self.tabs.addTab(self._build_users_tab(), "Пользователи")
        self.tabs.addTab(self._build_subscriptions_tab(), "Подписки")
        self.tabs.addTab(self._build_nodes_tab(), "Ноды")
        self.tabs.addTab(self._build_cascade_tab(), "Каскад")
        self.tabs.addTab(self._build_domain_tab(), "Домен")
        self.tabs.addTab(self._build_ports_tab(), "Порты и файрвол")
        root.addWidget(self.tabs, 1)

        self.empty_page = QWidget()
        empty_lay = QVBoxLayout(self.empty_page)
        empty_lay.setContentsMargins(0, 0, 0, 0)
        empty = EmptyState(
            "box", "Нет установленной панели WPP",
            "Установите WPP на новый VPS или подключите действующий сервер с уже установленной панелью.",
        )
        empty_lay.addWidget(empty)
        self.empty_actions = QHBoxLayout()
        self.empty_actions.addStretch(1)
        to_install = button("Установить WPP", icon_name="install", variant="primary")
        to_install.clicked.connect(lambda: self.ctx.navigate.emit("install", {}))
        self.empty_actions.addWidget(to_install)
        to_connect = button("Подключить существующий", icon_name="link", variant="secondary")
        to_connect.clicked.connect(lambda: self.ctx.open_connect_wizard.emit({}))
        self.empty_actions.addWidget(to_connect)
        self.empty_actions.addStretch(1)
        empty_lay.addLayout(self.empty_actions)
        root.addWidget(self.empty_page, 1)

    # ------------------------------------------------------------------
    # Вкладки
    # ------------------------------------------------------------------
    def _build_protocols_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(0, 10, 0, 0)
        lay.setSpacing(8)
        head = QHBoxLayout()
        head.addWidget(label("Подключения и протоколы", "h3"))
        self.proto_summary = label("", "small")
        head.addWidget(self.proto_summary)
        head.addStretch(1)
        self.proto_hint = label("", "small")
        head.addWidget(self.proto_hint)
        lay.addLayout(head)
        self.proto_banner_holder = QVBoxLayout()
        lay.addLayout(self.proto_banner_holder)
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.proto_table = QTableWidget()
        setup_table(self.proto_table, ["Протокол", "Включён", "Порт", "Статус", "Источник", ""], stretch_col=0, row_height=54)
        for col, w in ((1, 86), (2, 112), (3, 132), (4, 138), (5, 130)):
            self.proto_table.setColumnWidth(col, w)
        self.proto_table.setMinimumHeight(300)
        card.body.addWidget(self.proto_table)
        lay.addWidget(card, 1)
        return tab

    def _build_users_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(0, 10, 0, 0)
        lay.setSpacing(8)
        head = QHBoxLayout()
        head.addWidget(label("Пользователи и ключи", "h3"))
        self.users_summary = label("", "small")
        head.addWidget(self.users_summary)
        head.addStretch(1)
        self.user_search = QLineEdit()
        self.user_search.setPlaceholderText("Поиск по имени или протоколу…")
        self.user_search.setFixedWidth(240)
        self.user_search.textChanged.connect(self._render_users)
        head.addWidget(self.user_search)
        self.add_user_button = button("Создать пользователя", icon_name="plus", variant="primary")
        self.add_user_button.clicked.connect(self._create_user)
        head.addWidget(self.add_user_button)
        lay.addLayout(head)
        self.users_banner_holder = QVBoxLayout()
        lay.addLayout(self.users_banner_holder)
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.users_table = QTableWidget()
        setup_table(self.users_table, ["Пользователь", "Протокол", "Лимит", "Трафик", "Статус", "Источник", ""], stretch_col=0, row_height=58)
        for col, w in ((1, 148), (2, 104), (3, 96), (4, 110), (5, 138), (6, 128)):
            self.users_table.setColumnWidth(col, w)
        self.users_table.setMinimumHeight(280)
        card.body.addWidget(self.users_table)
        self.users_empty_holder = QVBoxLayout()
        card.body.addLayout(self.users_empty_holder)
        lay.addWidget(card, 1)
        return tab

    def _build_subscriptions_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(0, 10, 0, 0)
        lay.setSpacing(8)
        head = QHBoxLayout()
        head.addWidget(label("Подписки", "h3"))
        self.subs_summary = label("", "small")
        head.addWidget(self.subs_summary)
        head.addStretch(1)
        self.add_sub_button = button("Создать подписку", icon_name="plus", variant="primary")
        self.add_sub_button.clicked.connect(self._create_subscription)
        head.addWidget(self.add_sub_button)
        lay.addLayout(head)
        self.subs_banner_holder = QVBoxLayout()
        lay.addLayout(self.subs_banner_holder)
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.subs_table = QTableWidget()
        setup_table(self.subs_table, ["Подписка", "Протоколы", "Устройства", "Трафик", "Включена", "Источник", ""], stretch_col=0, row_height=58)
        for col, w in ((1, 160), (2, 96), (3, 100), (4, 92), (5, 132), (6, 128)):
            self.subs_table.setColumnWidth(col, w)
        self.subs_table.setMinimumHeight(280)
        card.body.addWidget(self.subs_table)
        self.subs_empty_holder = QVBoxLayout()
        card.body.addLayout(self.subs_empty_holder)
        lay.addWidget(card, 1)
        return tab

    def _build_nodes_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(0, 10, 0, 0)
        lay.setSpacing(8)
        head = QHBoxLayout()
        head.addWidget(label("Ноды", "h3"))
        self.nodes_summary = label("", "small")
        head.addWidget(self.nodes_summary)
        head.addStretch(1)
        self.add_node_button = button("Добавить ноду", icon_name="plus", variant="secondary")
        self.add_node_button.clicked.connect(self._add_node)
        head.addWidget(self.add_node_button)
        lay.addLayout(head)
        lay.addWidget(Banner(
            "Нода — это другой VPS с установленной WPP и доменом. Если ноду переустановили на новом домене, обновите Node API token, не удаляя запись: имя и привязки каскадов сохранятся.",
            "info", icon_name="info",
        ))
        self.nodes_banner_holder = QVBoxLayout()
        lay.addLayout(self.nodes_banner_holder)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.nodes_container = QWidget()
        self.nodes_layout = QVBoxLayout(self.nodes_container)
        self.nodes_layout.setContentsMargins(0, 0, 6, 0)
        self.nodes_layout.setSpacing(8)
        scroll.setWidget(self.nodes_container)
        lay.addWidget(scroll, 1)
        return tab

    def _build_cascade_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(0, 10, 0, 0)
        lay.setSpacing(8)
        head = QHBoxLayout()
        head.addWidget(label("Каскад · SSH-мост", "h3"))
        self.cascade_summary = label("", "small")
        head.addWidget(self.cascade_summary)
        head.addStretch(1)
        self.add_cascade_button = button("Настроить каскад", icon_name="plus", variant="primary")
        self.add_cascade_button.clicked.connect(self._create_cascade)
        head.addWidget(self.add_cascade_button)
        lay.addLayout(head)
        self.cascade_banner_holder = QVBoxLayout()
        lay.addLayout(self.cascade_banner_holder)
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.cascade_table = QTableWidget()
        setup_table(self.cascade_table, ["Каскад", "Протокол", "Вход → выход", "Статус", "Последняя проверка", ""], stretch_col=0, row_height=60)
        for col, w in ((1, 128), (2, 220), (3, 148), (4, 130), (5, 182)):
            self.cascade_table.setColumnWidth(col, w)
        self.cascade_table.setMinimumHeight(260)
        card.body.addWidget(self.cascade_table)
        self.cascade_empty_holder = QVBoxLayout()
        card.body.addLayout(self.cascade_empty_holder)
        lay.addWidget(card, 1)
        return tab

    def _build_domain_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(0, 10, 0, 0)
        lay.setSpacing(10)
        self.domain_card = Card(margins=(20, 16, 20, 16), spacing=8)
        self.domain_card_holder = self.domain_card.body
        lay.addWidget(self.domain_card)
        steps = Card(margins=(20, 14, 20, 14), spacing=7)
        steps.body.addWidget(label("Как привязать домен к панели", "h3"))
        for index, text in enumerate((
            "Создайте A-запись домена и укажите в ней публичный IPv4 вашего VPS. Дождитесь обновления DNS.",
            "В DNS-провайдере включите режим «Только DNS»: Cloudflare — Proxy status → DNS only (серая тучка). Проксирование CDN для домена панели не подходит.",
            "Откройте веб-панель WPP → «Настройки → Домен панели» и подключите домен. Панель перевыпустит сертификат и покажет новый HTTPS-адрес.",
            "Если установка была по IP, после привязки домена обновите адрес панели в приложении пересканированием или вручную здесь.",
        ), start=1):
            row = QHBoxLayout()
            row.setSpacing(10)
            num = QLabel(str(index))
            num.setFixedSize(22, 22)
            num.setAlignment(Qt.AlignmentFlag.AlignCenter)
            num.setStyleSheet(f"background: {palette()['accent_soft']}; color: {palette()['accent']}; border-radius: 11px; font-weight: 700; font-size: 11px;")
            row.addWidget(num, 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(label(text, "muted", wrap=True), 1)
            steps.body.addLayout(row)
        lay.addWidget(steps)
        lay.addStretch(1)
        return tab

    def _build_ports_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(0, 10, 0, 0)
        lay.setSpacing(8)
        lay.addWidget(Banner(FIREWALL_PROVIDER_NOTE, "warn", title="Порт открывается в двух местах", icon_name="shield"))
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.ports_table = QTableWidget()
        setup_table(self.ports_table, ["Порт", "Назначение", "Прослушивается на VPS", "Файрвол VPS", "Firewall провайдера", ""], stretch_col=1, row_height=58)
        for col, w in ((0, 150), (2, 164), (3, 128), (4, 150), (5, 128)):
            self.ports_table.setColumnWidth(col, w)
        self.ports_table.setMinimumHeight(300)
        card.body.addWidget(self.ports_table)
        lay.addWidget(card, 1)
        self.ports_note = label("Данные о прослушиваемых портах и правилах файрвола берутся из последнего сканирования. «Firewall провайдера» приложение проверить не может — откройте порт в панели хостинга вручную.", "small", wrap=True)
        lay.addWidget(self.ports_note)
        return tab

    # ------------------------------------------------------------------
    # Сервер и обновление
    # ------------------------------------------------------------------
    def _installed_servers(self) -> list[dict]:
        return [s for s in self.core.servers() if s.get("linked") and s.get("wpp_installed")]

    def current_server(self) -> dict | None:
        if not self.current_server_id:
            return None
        return self.core.server(self.current_server_id)

    def _editable(self, server: dict | None) -> bool:
        return bool(server and server.get("demo") and server.get("linked") and server.get("management_mode") != "readonly")

    def _guard_edit(self, action: str = "Изменение данных") -> bool:
        server = self.current_server()
        if not server:
            return False
        if server.get("management_mode") == "readonly":
            self.message(
                "Режим «Только мониторинг»",
                f"{action} запрещено, пока сервер находится в режиме только мониторинга. Переключите режим на «Управлять как есть» на экране «Серверы» или в карте сервера.",
                tone="warn", icon_name="eye",
            )
            return False
        if not server.get("demo"):
            choice = self.message(
                "Изменения на реальном VPS",
                f"{action} протоколов, пользователей, подписок, нод и каскадов на реальном VPS выполняется в веб-панели WPP: у неё нет полного публичного API. "
                "Приложение не изменяет конфигурацию в обход панели. Открыть веб-панель?",
                tone="info", icon_name="external", primary_text="Понятно", secondary_text="Открыть панель",
            )
            if choice == 1:
                _open_panel(self, self.ctx, server)
            return False
        return True

    def on_show(self) -> None:
        servers = self._installed_servers()
        self._populating = True
        self.server_combo.blockSignals(True)
        self.server_combo.clear()
        for server in servers:
            suffix = " · DEMO" if server.get("demo") else ""
            version = server.get("wpp_version") or "без версии"
            self.server_combo.addItem(f"{server['name']} · {version}{suffix}", server["id"])
        # сохранить текущий выбор
        index = self.server_combo.findData(self.current_server_id)
        if index < 0:
            index = 0
        if index >= 0:
            self.server_combo.setCurrentIndex(index)
            self.current_server_id = self.server_combo.itemData(index)
        else:
            self.current_server_id = ""
        self.server_combo.blockSignals(False)
        self._populating = False
        has = bool(servers) and bool(self.current_server_id)
        self.tabs.setVisible(has)
        self.empty_page.setVisible(not has)
        self.open_button.setEnabled(has)
        self.copy_button.setEnabled(has)
        self.server_combo.setEnabled(has)
        if not has:
            clear_layout(self.banner_holder)
            self.current_server_id = ""
            return
        self._refresh_all()

    def _server_changed(self, index: int) -> None:
        if self._populating or index < 0:
            return
        sid = self.server_combo.itemData(index)
        if not sid:
            return
        self.current_server_id = sid
        self._refresh_all()

    def _on_tab_changed(self) -> None:
        if not self._populating:
            # При переключении вкладки достаточно перерисовать текущую.
            self._refresh_all()

    def _refresh_all(self) -> None:
        if self._refresh_pending or not self.isVisible():
            return
        self._refresh_pending = True
        QTimer.singleShot(0, self._do_refresh)

    def _do_refresh(self) -> None:
        self._refresh_pending = False
        server = self.current_server()
        if not server:
            return
        self._render_banners(server)
        self._render_protocols(server)
        self._render_users(server)
        self._render_subscriptions(server)
        self._render_nodes(server)
        self._render_cascades(server)
        self._render_domain(server)
        self._render_ports(server)

    def _render_banners(self, server: dict) -> None:
        clear_layout(self.banner_holder)
        if server.get("drift"):
            b = Banner(
                f"На сервере есть изменения вне GUI ({len(server['drift'])}). Локальные таблицы могут отличаться от реального состояния.",
                "warn", title="Дрейф конфигурации",
            )
            sync = button(f"Синхронизировать ({len(server['drift'])})", icon_name="refresh", variant="secondary")
            sync.clicked.connect(self._sync_drift)
            b.actions.addWidget(sync)
            self.banner_holder.addWidget(b)
        if server.get("management_mode") == "readonly":
            self.banner_holder.addWidget(Banner("Режим «Только мониторинг»: просмотр и диагностика доступны, изменения запрещены.", "info", icon_name="eye"))
        if not server.get("demo"):
            self.banner_holder.addWidget(Banner(
                "Реальный VPS: протоколы, пользователи, подписки, ноды и каскады изменяются в веб-панели WPP — полного публичного API у неё нет. "
                "Приложение безопасно выполняет установку, обновление, бэкап и удаление, а данные панели импортирует по SSH.",
                "info", icon_name="info",
            ))
        elif self._editable(server):
            self.banner_holder.addWidget(Banner(
                "Демо-стенд: изменения протоколов, пользователей и подписок применяются к локальной базе и не требуют сети. Ссылки и QR-коды синтетические.",
                "violet", icon_name="sparkles",
            ))

    def _sync_drift(self) -> None:
        try:
            count = self.core.synchronize_server(self.current_server_id)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось синхронизировать", str(exc))
            return
        self.toast(f"Локальные данные обновлены: {count} расхождений", "success")
        self._refresh_all()

    def _copy_panel_url(self) -> None:
        server = self.current_server()
        if not server or not server.get("panel_url"):
            return
        from PySide6.QtGui import QGuiApplication
        QGuiApplication.clipboard().setText(server["panel_url"])
        self.toast("HTTPS-адрес панели скопирован", "success")

    def _open_current_panel(self) -> None:
        server = self.current_server()
        if server:
            _open_panel(self, self.ctx, server)

    # ------------------------------------------------------------------
    # Протоколы
    # ------------------------------------------------------------------
    def _render_protocols(self, server: dict) -> None:
        clear_layout(self.proto_banner_holder)
        rows = {p["code"]: p for p in self.core.db.protocols(server["id"])}
        editable = self._editable(server)
        items = list(PROTOCOL_CATALOG)
        self.proto_table.setRowCount(len(items))
        enabled_total = 0
        for row, spec in enumerate(items):
            proto = rows.get(spec["code"])
            enabled = bool(proto and proto.get("enabled"))
            enabled_total += 1 if enabled else 0
            port = int(proto["port"]) if proto else spec["port"]
            transport = proto["transport"] if proto else spec["transport"]
            port_text = f"{port}/{transport}"
            if proto and proto.get("source") == "imported":
                src_badge = Badge("Импортировано", "violet")
            elif proto:
                src_badge = Badge("Настроен в GUI", "neutral")
            else:
                src_badge = Badge("Не настроен", "outline")
            # Протокол
            self.proto_table.setCellWidget(row, 0, _two_line(spec["name"], spec.get("description", "")))
            # Toggle
            toggle = ToggleSwitch(checked=enabled)
            toggle.setEnabled(editable)
            if not editable:
                toggle.setToolTip("Изменение протокола на реальном VPS или в read-only режиме недоступно")
            toggle.toggled.connect(lambda checked, code=spec["code"], p=proto: self._toggle_protocol(code, checked, p))
            self.proto_table.setCellWidget(row, 1, _cell(toggle))
            # Порт
            self.proto_table.setCellWidget(row, 2, _cell(Badge(port_text, "neutral")))
            # Статус
            if enabled:
                status_badge = Badge("● Работает", "success")
            elif proto:
                status_badge = Badge("○ Выключен", "neutral")
            else:
                status_badge = Badge("Не настроен", "outline")
            self.proto_table.setCellWidget(row, 3, _cell(status_badge))
            self.proto_table.setCellWidget(row, 4, _cell(src_badge))
            if editable:
                edit_btn = button("Настроить", icon_name="sliders", variant="secondary")
                edit_btn.setFixedHeight(32)
                edit_btn.setStyleSheet("QPushButton { min-height: 30px; max-height: 32px; padding: 0 10px; font-size: 12px; }")
                edit_btn.clicked.connect(lambda checked=False, code=spec["code"], p=proto: self._configure_protocol_dialog(code, p))
            else:
                edit_btn = button("В веб-панели", icon_name="external", variant="secondary")
                edit_btn.setFixedHeight(32)
                edit_btn.setStyleSheet("QPushButton { min-height: 30px; max-height: 32px; padding: 0 10px; font-size: 12px; }")
                edit_btn.clicked.connect(self._open_current_panel)
            self.proto_table.setCellWidget(row, 5, _cell(edit_btn))
        self.proto_summary.setText(f"{enabled_total} активно из {len(items)}")
        self.proto_hint.setText("Демо-стенд" if server.get("demo") else "Только просмотр · изменения в веб-панели")

    def _toggle_protocol(self, code: str, checked: bool, proto: dict | None) -> None:
        server = self.current_server()
        if not server or not self._editable(server):
            self._refresh_all()
            return
        try:
            self.core.configure_protocol(
                server["id"], code, enabled=checked,
                port=int(proto["port"]) if proto else None,
                transport=proto.get("transport") if proto else None,
            )
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось изменить протокол", str(exc))
        self._refresh_all()

    def _configure_protocol_dialog(self, code: str, proto: dict | None) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Настройка протоколов"):
            return
        spec = PROTOCOLS_BY_CODE[code]
        dialog = ProtocolDialog(self, spec=spec, payload={
            "enabled": bool(proto.get("enabled")) if proto else False,
            "port": proto["port"] if proto else spec["port"],
            "transport": proto["transport"] if proto else spec["transport"],
        })
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != ProtocolDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.configure_protocol(server["id"], code, enabled=values["enabled"], port=values["port"], transport=values["transport"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось настроить протокол", str(exc))
        self._refresh_all()

    # ------------------------------------------------------------------
    # Пользователи
    # ------------------------------------------------------------------
    def _render_users(self, server: dict | None = None, *args) -> None:
        if not isinstance(server, dict):
            server = self.current_server()
        if not server:
            return
        clear_layout(self.users_banner_holder)
        clear_layout(self.users_empty_holder)
        users = self.core.db.users(server["id"])
        query = self.user_search.text().strip().lower() if hasattr(self, "user_search") else ""
        if query:
            users = [u for u in users if query in u["name"].lower() or query in PROTOCOLS_BY_CODE.get(u["protocol_code"], {}).get("name", "").lower()]
        editable = self._editable(server)
        self.add_user_button.setEnabled(True)
        self.add_user_button.setText("Создать пользователя" if editable else "Создать в веб-панели")
        self.users_summary.setText(f"{len(self.core.db.users(server['id']))} профилей")
        self.users_table.setRowCount(len(users))
        self.users_table.setVisible(bool(users))
        if not users:
            empty = EmptyState(
                "users", "Пользователей пока нет" if not query else "Ничего не найдено",
                "Создайте первого пользователя: приложение сгенерирует ссылку, QR-код и .conf для выбранного протокола." if not query else "Измените поисковый запрос.",
            )
            if not query:
                act = button("Создать пользователя", icon_name="plus", variant="primary")
                act.clicked.connect(self._create_user)
                empty.layout().addWidget(act, 0, Qt.AlignmentFlag.AlignCenter)
            self.users_empty_holder.addWidget(empty)
            return
        for row, user in enumerate(users):
            spec = PROTOCOLS_BY_CODE.get(user["protocol_code"], {})
            # имя
            self.users_table.setCellWidget(row, 0, _two_line(user["name"], "импортирован из панели" if user["source"] == "imported" else "создан в приложении"))
            # протокол
            self.users_table.setCellWidget(row, 1, _cell(label(spec.get("name", user["protocol_code"]), "body")))
            # лимит
            limit = float(user.get("traffic_limit_gb") or 0)
            self.users_table.setCellWidget(row, 2, _cell(label("Без лимита" if limit <= 0 else f"{limit:g} ГБ", "body")))
            # трафик
            used = float(user.get("traffic_used_gb") or 0)
            self.users_table.setCellWidget(row, 3, _cell(label(format_traffic(used), "body")))
            # статус
            self.users_table.setCellWidget(row, 4, _cell(Badge("● Активен", "success") if user.get("status") == "active" else Badge("○ Отключён", "neutral")))
            # источник
            self.users_table.setCellWidget(row, 5, _cell(Badge("Импортировано", "violet") if user["source"] == "imported" else Badge("Создан в GUI", "neutral")))
            # действия
            actions = QWidget()
            al = QHBoxLayout(actions)
            al.setContentsMargins(2, 2, 2, 2)
            al.setSpacing(2)
            link_btn = icon_button("qr", "Показать ссылку, QR и .conf")
            link_btn.clicked.connect(lambda checked=False, u=user: self._show_user_link(u))
            edit_btn = icon_button("edit", "Редактировать пользователя")
            edit_btn.clicked.connect(lambda checked=False, u=user: self._edit_user(u))
            del_btn = icon_button("trash", "Удалить пользователя")
            del_btn.clicked.connect(lambda checked=False, u=user: self._delete_user(u))
            al.addWidget(link_btn)
            al.addWidget(edit_btn)
            al.addWidget(del_btn)
            self.users_table.setCellWidget(row, 6, actions)

    def _show_user_link(self, user: dict) -> None:
        server = self.current_server()
        if not server:
            return
        if not user.get("link") and not user.get("conf"):
            choice = self.message(
                "Ключи не импортированы", "Ссылки и секретные ключи подключений не импортируются из соображений безопасности. "
                "Откройте веб-панель WPP, чтобы скопировать ссылку, QR или .conf этого пользователя.", tone="info",
                icon_name="external", secondary_text="Открыть панель",
            )
            if choice == 1:
                _open_panel(self, self.ctx, server)
            return
        spec = PROTOCOLS_BY_CODE.get(user["protocol_code"], {})
        limit_value = float(user.get("traffic_limit_gb") or 0)
        limit_text = "без лимита" if limit_value <= 0 else f"{limit_value:g} ГБ"
        dialog = LinkDialog(
            self, title=f"Пользователь · {user['name']}",
            subtitle=f"{spec.get('name', user['protocol_code'])} · {server['name']} · " + ("демо-данные" if server.get("demo") else "рабочий профиль"),
            link=user.get("link", ""), conf=user.get("conf", ""), conf_name=f"{safe_filename(user['name'])}-wpp.conf",
            info_lines=[
                f"Протокол: {spec.get('name', user['protocol_code'])}",
                f"Лимит трафика: {limit_text}",
                f"Статус: {'активен' if user.get('status') == 'active' else 'отключён'}",
                "Импортируйте ссылку, QR или файл .conf в клиентское приложение." + (" Для AWG откройте профиль в разделе «Ключи»." if user["protocol_code"].startswith("awg") else ""),
            ],
            show_qr=True,
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    def _create_user(self) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Создание пользователей"):
            return
        protocols = self.core.db.protocols(server["id"])
        dialog = UserDialog(self, protocols=protocols)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != UserDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            user = self.core.create_user(server["id"], values["name"], values["protocol_code"], values["limit_gb"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось создать пользователя", str(exc))
            self._refresh_all()
            return
        self._refresh_all()
        self.toast(f"Пользователь {user['name']} создан", "success")
        self._show_user_link(self.core.db.user(user["id"]) or user)
        self._refresh_all()

    def _edit_user(self, user: dict) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Изменение пользователей"):
            return
        if user.get("source") == "imported":
            if not self.confirm(
                "Изменить импортированного пользователя?",
                f"Пользователь «{user['name']}» создан вне GUI и импортирован с действующего сервера. Изменение затронет его профиль, лимит и статус на сервере (демо-стенд).",
                confirm_text="Продолжить", tone="warn", icon_name="alert",
                checkbox_text="Я понимаю, что изменение затронет действующий сервер.",
                details="Для реального VPS изменения выполняются в веб-панели WPP; это демонстрационный сервер.",
            ):
                return
        protocols = self.core.db.protocols(server["id"])
        dialog = UserDialog(self, protocols=protocols, payload=user, imported=user.get("source") == "imported")
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != UserDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.update_user(user["id"], name=values["name"], protocol_code=values["protocol_code"],
                                  limit_gb=values["limit_gb"], status=values["status"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось изменить пользователя", str(exc))
            self._refresh_all()
            return
        self.toast("Пользователь обновлён", "success")
        self._refresh_all()

    def _delete_user(self, user: dict) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Удаление пользователей"):
            return
        imported = user.get("source") == "imported"
        ok = self.confirm(
            "Удалить пользователя?",
            f"Пользователь «{user['name']}» будет удалён. " + (
                "Запись импортирована с действующего сервера — удаление затронет реальный профиль и отзовёт выданные ключи (демо-стенд)."
                if imported else "Выданные ему ссылки, QR-коды и .conf перестанут работать."
            ),
            confirm_text="Удалить пользователя", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что ключи будут отозваны и пользователь потеряет доступ." + (" Изменение затронет действующий сервер." if imported else ""),
        )
        if not ok:
            return
        try:
            self.core.delete_user(user["id"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось удалить пользователя", str(exc))
        self._refresh_all()

    # ------------------------------------------------------------------
    # Подписки
    # ------------------------------------------------------------------
    def _render_subscriptions(self, server: dict) -> None:
        clear_layout(self.subs_banner_holder)
        clear_layout(self.subs_empty_holder)
        subs = self.core.db.subscriptions(server["id"])
        editable = self._editable(server)
        self.add_sub_button.setText("Создать подписку" if editable else "Создать в веб-панели")
        self.subs_summary.setText(f"{len(subs)} подписок · {sum(1 for s in subs if s.get('enabled'))} включено")
        self.subs_table.setVisible(bool(subs))
        self.subs_table.setRowCount(len(subs))
        if not subs:
            empty = EmptyState("link", "Подписок пока нет", "Создайте подписку, чтобы выдавать одну ссылку для VLESS XHTTP и Hysteria2 с лимитом устройств.")
            self.subs_empty_holder.addWidget(empty)
            return
        for row, sub in enumerate(subs):
            protocols = json.loads(sub.get("protocols_json") or "[]")
            names = ", ".join(PROTOCOLS_BY_CODE.get(c, {}).get("name", c) for c in protocols)
            self.subs_table.setCellWidget(row, 0, _two_line(sub["name"], "подписка с HWID-лимитом" if sub.get("max_devices") else "общий ключ без привязки"))
            self.subs_table.setCellWidget(row, 1, _cell(label(names or "—", "body")))
            devices = f"{sub.get('device_count', 0)} / {sub.get('max_devices', 0)}" if sub.get("max_devices") else "без лимита"
            self.subs_table.setCellWidget(row, 2, _cell(label(devices, "body")))
            self.subs_table.setCellWidget(row, 3, _cell(label(format_traffic(sub.get("traffic_used_gb", 0)), "body")))
            toggle = ToggleSwitch(checked=bool(sub.get("enabled")))
            toggle.setEnabled(editable)
            toggle.toggled.connect(lambda checked, sid=sub["id"]: self._toggle_subscription(sid, checked))
            self.subs_table.setCellWidget(row, 4, _cell(toggle))
            self.subs_table.setCellWidget(row, 5, _cell(Badge("Импортировано", "violet") if sub.get("source") == "imported" else Badge("Создана в GUI", "neutral")))
            actions = QWidget()
            al = QHBoxLayout(actions)
            al.setContentsMargins(2, 2, 2, 2)
            al.setSpacing(2)
            link_btn = icon_button("qr", "Показать ссылку подписки и QR")
            link_btn.clicked.connect(lambda checked=False, s=sub: self._show_sub_link(s))
            edit_btn = icon_button("edit", "Редактировать подписку")
            edit_btn.clicked.connect(lambda checked=False, s=sub: self._edit_subscription(s))
            del_btn = icon_button("trash", "Удалить подписку")
            del_btn.clicked.connect(lambda checked=False, s=sub: self._delete_subscription(s))
            al.addWidget(link_btn)
            al.addWidget(edit_btn)
            al.addWidget(del_btn)
            self.subs_table.setCellWidget(row, 6, actions)

    def _toggle_subscription(self, sub_id: str, checked: bool) -> None:
        server = self.current_server()
        if not server or not self._editable(server):
            self._refresh_all()
            return
        try:
            self.core.toggle_subscription(sub_id, checked)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось изменить подписку", str(exc))
        self._refresh_all()

    def _show_sub_link(self, sub: dict) -> None:
        server = self.current_server()
        if not server:
            return
        url = self.core.subscription_url(sub) if sub.get("token") else ""
        if not url:
            self.message(
                "Ссылка подписки недоступна", "Токен подписки не импортируется из соображений безопасности. Откройте веб-панель WPP → «Пользователи / Подписки», чтобы скопировать ссылку или показать QR.",
                tone="info", icon_name="external", secondary_text="Открыть панель",
            )
            return
        protocols = json.loads(sub.get("protocols_json") or "[]")
        names = ", ".join(PROTOCOLS_BY_CODE.get(c, {}).get("name", c) for c in protocols)
        dialog = LinkDialog(
            self, title=f"Подписка · {sub['name']}",
            subtitle=f"{server['name']} · {names} · {'включена' if sub.get('enabled') else 'выключена'}",
            link=url, show_qr=True,
            info_lines=[
                f"Лимит устройств (HWID): {sub.get('max_devices', 0) or 'без привязки'}",
                f"Активных устройств: {sub.get('device_count', 0)}",
                "Ссылка подписки — секрет. Не публикуйте её. При смене ссылки старые ключи устройств отзываются.",
            ],
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    def _create_subscription(self) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Создание подписок"):
            return
        dialog = SubscriptionDialog(self, protocols=self.core.db.protocols(server["id"]))
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != SubscriptionDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            sub = self.core.create_subscription(server["id"], values["name"], values["max_devices"], values["protocols"])
            if not values["enabled"]:
                self.core.toggle_subscription(sub["id"], False)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось создать подписку", str(exc))
            self._refresh_all()
            return
        self._refresh_all()
        self.toast("Подписка создана", "success")
        self._show_sub_link(self.core.db.subscription(sub["id"]) or sub)
        self._refresh_all()

    def _edit_subscription(self, sub: dict) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Изменение подписок"):
            return
        payload = dict(sub)
        payload["protocols"] = json.loads(sub.get("protocols_json") or "[]")
        dialog = SubscriptionDialog(self, protocols=self.core.db.protocols(server["id"]), payload=payload)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != SubscriptionDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.update_subscription(sub["id"], name=values["name"], max_devices=values["max_devices"],
                                          protocols=values["protocols"], enabled=values["enabled"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось изменить подписку", str(exc))
        self.toast("Подписка обновлена", "success")
        self._refresh_all()

    def _delete_subscription(self, sub: dict) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Удаление подписок"):
            return
        ok = self.confirm(
            "Удалить подписку?",
            f"Подписка «{sub['name']}» будет удалена, её ссылка отозвана, устройства потеряют доступ. "
            + ("Запись импортирована с действующего сервера — изменение затронет реальные данные (демо-стенд)." if sub.get("source") == "imported" else ""),
            confirm_text="Удалить подписку", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что ссылка будет отозвана и устройства потеряют доступ." + (" Изменение затронет действующий сервер." if sub.get("source") == "imported" else ""),
        )
        if not ok:
            return
        try:
            self.core.delete_subscription(sub["id"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось удалить подписку", str(exc))
        self._refresh_all()

    # ------------------------------------------------------------------
    # Ноды
    # ------------------------------------------------------------------
    def _render_nodes(self, server: dict) -> None:
        clear_layout(self.nodes_banner_holder)
        clear_layout(self.nodes_layout)
        nodes = self.core.db.nodes(server["id"])
        editable = self._editable(server)
        self.nodes_summary.setText(f"{len(nodes)} нод · {sum(1 for n in nodes if n.get('status') == 'connected')} подключено")
        self.add_node_button.setEnabled(True)
        self.add_node_button.setText("Добавить ноду" if editable else "Добавить в веб-панели")
        if not nodes:
            empty = EmptyState(
                "server", "Нод пока нет",
                "Объедините несколько VPS в одну подписку: добавьте сервер с установленной WPP и привязанным доменом как выходную ноду.",
            )
            if editable:
                act = button("Добавить ноду", icon_name="plus", variant="primary")
                act.clicked.connect(self._add_node)
                empty.layout().addWidget(act, 0, Qt.AlignmentFlag.AlignCenter)
            self.nodes_layout.addWidget(empty)
            self.nodes_layout.addStretch(1)
            return
        for node in nodes:
            card = QFrame()
            card.setObjectName("cardAlt")
            cl = QHBoxLayout(card)
            cl.setContentsMargins(15, 12, 15, 12)
            cl.setSpacing(12)
            cl.addWidget(IconTile("server", "blue", 38, 19), 0, Qt.AlignmentFlag.AlignTop)
            col = QVBoxLayout()
            col.setSpacing(3)
            top = QHBoxLayout()
            top.setSpacing(8)
            top.addWidget(label(node["name"], "h3"))
            if node["status"] == "connected":
                top.addWidget(Badge("● Подключена", "success"))
            elif node["status"] == "unlinked":
                top.addWidget(Badge("Отвязана только здесь", "warn"))
            else:
                top.addWidget(Badge(node["status"], "neutral"))
            if node.get("source") == "imported":
                top.addWidget(Badge("Импортирована", "violet"))
            top.addStretch(1)
            col.addLayout(top)
            col.addWidget(label(f"{node.get('domain') or 'домен не указан'} · роль: {node.get('role', 'output')}", "muted"))
            cl.addLayout(col, 1)
            restore = button("Восстановление ноды", icon_name="key", variant="secondary")
            restore.clicked.connect(lambda checked=False, n=node: self._restore_node(n))
            cl.addWidget(restore)
            unlink = button("Отвязать только здесь", icon_name="unlink", variant="dangerOutline")
            unlink.setEnabled(node.get("status") != "unlinked")
            unlink.clicked.connect(lambda checked=False, n=node: self._unlink_node(n))
            cl.addWidget(unlink)
            self.nodes_layout.addWidget(card)
        self.nodes_layout.addStretch(1)

    def _add_node(self) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Добавление нод"):
            return
        targets = [s for s in self._installed_servers() if s["id"] != server["id"]]
        dialog = AddNodeDialog(self, targets=targets, current_server_id=server["id"])
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != AddNodeDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.add_node(server["id"], values["target_server_id"], values["name"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось добавить ноду", str(exc))
            return
        self.toast("Нода добавлена", "success")
        self._refresh_all()

    def _restore_node(self, node: dict) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Восстановление ноды"):
            return
        dialog = NodeRestoreDialog(self, node=node)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != NodeRestoreDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.restore_node(node["id"], values["token"], values["domain"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось восстановить ноду", str(exc))
            return
        self.toast("Node API token обновлён, домен проверен (демо)", "success")
        self._refresh_all()

    def _unlink_node(self, node: dict) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Отвязка ноды"):
            return
        ok = self.confirm(
            "Отвязать ноду только здесь?",
            f"Нода «{node['name']}» будет исключена из подписок на этом компьютере. На самом сервере ничего не изменится. "
            "Ранее выданные на ноде ключи могут остаться активными. Если нода входит в действующий каскад, сначала уберите её из настроек каскада.",
            confirm_text="Отвязать только здесь", tone="warn", icon_name="unlink",
            checkbox_text="Я понимаю, что ранее выданные ключи могут остаться активными.",
        )
        if not ok:
            return
        try:
            self.core.unlink_node(node["id"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось отвязать ноду", str(exc))
            return
        self.toast("Нода отвязана локально", "warn")
        self._refresh_all()

    # ------------------------------------------------------------------
    # Каскады
    # ------------------------------------------------------------------
    def _render_cascades(self, server: dict) -> None:
        clear_layout(self.cascade_banner_holder)
        clear_layout(self.cascade_empty_holder)
        rows = self.core.db.cascades(server["id"])
        editable = self._editable(server)
        self.cascade_summary.setText(f"{len(rows)} каскадов")
        self.add_cascade_button.setEnabled(True)
        self.add_cascade_button.setText("Настроить каскад" if editable else "Настроить в веб-панели")
        self.cascade_table.setVisible(bool(rows))
        self.cascade_table.setRowCount(len(rows))
        if not rows:
            empty = EmptyState("route", "Каскадов пока нет", "Настройте SSH-мост: входной VPS принимает подключение, выходной VPS выпускает трафик в интернет. После настройки проверьте маршрут по внешнему IP.")
            self.cascade_empty_holder.addWidget(empty)
            return
        self.cascade_banner_holder.addWidget(Banner(
            "Проверка маршрута: с подключённого устройства внешний IP должен совпасть с адресом выходного VPS. После изменения каскада скачайте свежий .conf или QR — Endpoint должен указывать на входной VPS.",
            "info", icon_name="route",
        ))
        for row, cascade in enumerate(rows):
            self.cascade_table.setCellWidget(row, 0, _two_line(cascade["name"], "SSH-мост"))
            spec = PROTOCOLS_BY_CODE.get(cascade["protocol_code"], {})
            self.cascade_table.setCellWidget(row, 1, _cell(Badge(spec.get("name", cascade["protocol_code"]), "violet" if "awg" in cascade["protocol_code"] else "info")))
            self.cascade_table.setCellWidget(row, 2, _two_line(f"{cascade.get('entry_host') or '—'} → {cascade.get('exit_host') or '—'}", "вход → выход"))
            status = cascade.get("status")
            if status == "verified":
                badge = Badge("Маршрут подтверждён", "success")
            elif status == "mismatch":
                badge = Badge("Не совпадает", "danger")
            else:
                badge = Badge("Настроен", "info")
            self.cascade_table.setCellWidget(row, 3, _cell(badge))
            last = cascade.get("last_check") or ""
            self.cascade_table.setCellWidget(row, 4, _cell(label(cascade.get("route_exit_ip") or ("проверка не выполнялась" if not last else "—"), "small")))
            actions = QWidget()
            al = QHBoxLayout(actions)
            al.setContentsMargins(2, 2, 2, 2)
            al.setSpacing(2)
            check_btn = icon_button("activity", "Проверить маршрут каскада")
            check_btn.clicked.connect(lambda checked=False, c=cascade: self._check_cascade(c))
            del_btn = icon_button("trash", "Удалить каскад")
            del_btn.clicked.connect(lambda checked=False, c=cascade: self._delete_cascade(c))
            al.addWidget(check_btn)
            al.addWidget(del_btn)
            self.cascade_table.setCellWidget(row, 5, actions)

    def _create_cascade(self) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Настройка каскада"):
            return
        targets = [s for s in self._installed_servers() if s["id"] != server["id"]]
        dialog = CascadeDialog(self, servers=targets, current_server=server)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != CascadeDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.create_cascade(server["id"], values["name"], values["entry_server_id"], values["protocol_code"], values["exit_host"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось настроить каскад", str(exc))
            return
        self.toast("Каскад настроен. Не забудьте проверить маршрут", "success")
        self._refresh_all()

    def _check_cascade(self, cascade: dict) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Проверка маршрута каскада"):
            return
        try:
            row = self.core.check_cascade_route(cascade["id"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось проверить маршрут", str(exc))
            return
        ok = row.get("status") == "verified"
        self.message(
            "Маршрут каскада подтверждён" if ok else "Маршрут не подтверждён",
            (
                f"Внешний IP с подключённого устройства совпал с адресом выходного VPS: {row.get('route_exit_ip')}.\n\n"
                if ok else
                f"Внешний IP не совпал с ожидаемым адресом выходного VPS {row.get('exit_host')}. Проверьте настройки SSH-моста и повторите проверку.\n\n"
            ) + "Это демонстрационная проверка маршрута. На реальном VPS она выполняется из веб-панели WPP в разделе «Каскад».",
            tone="success" if ok else "warn", icon_name="check-circle" if ok else "alert",
        )
        self._refresh_all()

    def _delete_cascade(self, cascade: dict) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Удаление каскада"):
            return
        ok = self.confirm(
            "Удалить каскад?",
            f"Каскад «{cascade['name']}» будет удалён. Подключения, использующие его как маршрут, могут потерять доступ к интернету.",
            confirm_text="Удалить каскад", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что подключения через этот каскад могут перестать работать.",
        )
        if not ok:
            return
        try:
            self.core.delete_cascade(cascade["id"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось удалить каскад", str(exc))
        self._refresh_all()

    # ------------------------------------------------------------------
    # Домен
    # ------------------------------------------------------------------
    def _render_domain(self, server: dict) -> None:
        clear_layout(self.domain_card_holder)
        domain = server.get("domain") or ""
        cert = server.get("cert") or {}
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("globe", "blue" if domain else "neutral", 44, 21), 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(domain or "Домен пока не привязан", "h2"))
        col.addWidget(label(f"Панель доступна по адресу: {server.get('panel_url') or '—'}", "muted", wrap=True))
        head.addLayout(col, 1)
        if domain:
            head.addWidget(Badge("Привязан", "success"), 0, Qt.AlignmentFlag.AlignTop)
        else:
            head.addWidget(Badge("Только IP", "neutral"), 0, Qt.AlignmentFlag.AlignTop)
        self.domain_card_holder.addLayout(head)
        self.domain_card_holder.addWidget(Banner(
            "Напоминание: для домена панели в DNS должен быть режим «Только DNS» (без проксирования CDN). A-запись должна указывать на публичный IPv4 этого VPS.",
            "info", icon_name="info",
        ))
        info = QHBoxLayout()
        info.setSpacing(20)
        cert_text = "не проверялся" if not cert else (
            f"действителен, осталось {cert.get('days_left')} дн." if cert.get("valid") else "не подтверждён с этой машины"
        )
        for caption, value in (("Сертификат", cert_text), ("Издатель", (cert or {}).get("issuer") or "—"),
                               ("IPv4 VPS", server["host"]), ("Режим", "Демо-стенд" if server.get("demo") else "Реальный VPS")):
            block = QVBoxLayout(); block.setSpacing(1)
            block.addWidget(label(caption, "small"))
            block.addWidget(label(str(value), "body"))
            info.addLayout(block)
        info.addStretch(1)
        self.domain_card_holder.addLayout(info)
        row = QHBoxLayout()
        row.addStretch(1)
        if not server.get("demo") or server.get("management_mode") == "readonly":
            note = button("Открыть веб-панель для привязки", icon_name="external", variant="secondary")
            note.clicked.connect(self._open_current_panel)
            row.addWidget(note)
        elif self._editable(server):
            change = button("Сменить домен" if domain else "Привязать домен", icon_name="globe", variant="primary")
            change.clicked.connect(self._change_domain)
            row.addWidget(change)
        self.domain_card_holder.addLayout(row)

    def _change_domain(self) -> None:
        server = self.current_server()
        if not server or not self._guard_edit("Смена домена панели"):
            return
        dialog = DomainDialog(self, server=server)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != DomainDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.set_server_domain(server["id"], values["domain"])
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось привязать домен", str(exc))
            return
        self.toast(f"Домен {values['domain']} привязан к панели (демо-стенд)", "success")
        self._refresh_all()

    # ------------------------------------------------------------------
    # Порты
    # ------------------------------------------------------------------
    @staticmethod
    def _fw_allows(allowed: list, port: int, proto: str) -> bool | None:
        if not allowed:
            return None
        for raw in allowed:
            text = str(raw).lower().strip()
            rule_proto = ""
            if "/" in text:
                text, rule_proto = text.split("/", 1)
            if rule_proto and rule_proto != proto:
                continue
            if ":" in text:
                parts = text.split(":", 1)
                try:
                    if int(parts[0]) <= port <= int(parts[1]):
                        return True
                except ValueError:
                    continue
            else:
                try:
                    if int(text) == port:
                        return True
                except ValueError:
                    continue
        return False

    def _render_ports(self, server: dict) -> None:
        specs = []
        for spec in PORT_SPECS:
            item = dict(spec)
            if spec["key"] == "22/tcp":
                ssh_port = int(server.get("ssh_port", 22))
                item["key"] = f"{ssh_port}/tcp"
                item["port"] = ssh_port
                item["label"] = "SSH-доступ (ваш порт)"
            specs.append(item)
        ports = {p.get("key"): p for p in server.get("ports", [])}
        firewall = server.get("firewall") or {}
        allowed = list(firewall.get("allowed") or [])
        self.ports_table.setRowCount(len(specs))
        for row, spec in enumerate(specs):
            key = spec["key"]
            port = spec["port"]
            proto = spec["proto"]
            observed = ports.get(key)
            if observed is None and proto == "tcp" and port == int(server.get("ssh_port", 22)):
                state = "open" if server.get("status") == "online" and server.get("linked") else "unknown"
            else:
                state = (observed or {}).get("state", "unknown")
            fw_allows = self._fw_allows(allowed, port, proto)
            self.ports_table.setCellWidget(row, 0, _cell(Badge(key, "neutral")))
            self.ports_table.setCellWidget(row, 1, _two_line(spec["label"], "Обязательно для установки" if spec.get("required") else "Открывайте при использовании протокола"))
            if state == "open":
                self.ports_table.setCellWidget(row, 2, _cell(Badge("● Прослушивается", "success")))
            elif state == "closed":
                self.ports_table.setCellWidget(row, 2, _cell(Badge("○ Не прослушивается", "warn")))
            else:
                self.ports_table.setCellWidget(row, 2, _cell(Badge("Нет данных", "neutral")))
            if fw_allows is True:
                self.ports_table.setCellWidget(row, 3, _cell(Badge("Разрешён", "success")))
            elif fw_allows is False:
                self.ports_table.setCellWidget(row, 3, _cell(Badge("Не найден", "warn")))
            else:
                self.ports_table.setCellWidget(row, 3, _cell(Badge("Неизвестно", "neutral")))
            self.ports_table.setCellWidget(row, 4, _cell(Badge("У провайдера", "outline")))
            btn = button("Как открыть", icon_name="info", variant="ghost")
            btn.clicked.connect(lambda checked=False, s=spec: self._port_instruction(s))
            self.ports_table.setCellWidget(row, 5, _cell(btn))

    def _port_instruction(self, spec: dict) -> None:
        server = self.current_server()
        if not server:
            return
        self.message(
            f"Как открыть {spec['key']}",
            FIREWALL_PROVIDER_NOTE,
            tone="info", icon_name="shield",
            details=(
                f"Назначение: {spec['label']}.\n\n"
                "На VPS (пример для ufw):\n"
                f"  ufw allow {spec['port']}/{spec['proto']}\n"
                "Для nftables/iptables добавьте правило для этого порта и протокола.\n\n"
                "У хостинг-провайдера: откройте раздел «Сеть», «Firewall» или «Security Group» в панели управления VPS "
                f"и добавьте входящее правило {spec['proto'].upper()} {spec['key']}. "
                "Если внешний firewall провайдера включён, правила внутри VPS не откроют порт снаружи.\n\n"
                "Проверка: пересканируйте сервер в приложении и убедитесь, что порт прослушивается и разрешён в файрволе VPS. "
                "Доступность снаружи можно проверить с другого компьютера."
            ),
        )
