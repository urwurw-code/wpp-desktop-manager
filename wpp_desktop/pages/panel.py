"""Экран «Панель»: управление установленной панелью WPP.

Страница показывает последний снимок, полученный по SSH, и позволяет
создавать, изменять и удалять подключения, пользователей, подписки, ноды и
мост через внутренний HTTP API самой панели WPP (по SSH). Дополнительные
функции (домен, пароль, резервная копия, OpenFlux, CDN Doctor, маршрутизация)
вынесены в окно «Ещё»; часть функций остаётся в веб-панели.
"""

from __future__ import annotations

import json

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QComboBox, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMenu, QScrollArea, QTableWidget,
    QTabWidget, QVBoxLayout, QWidget,
)

from ..config import FIREWALL_PROVIDER_NOTE, PORT_SPECS, PROTOCOLS_BY_CODE
from ..dialogs import OperationDialog
from ..panel_dialogs import (
    AccessLinkDialog, CascadeDialog, ConnectionDialog, DirectAccountDialog, NodeAddDialog,
    SubscriptionDialog,
)
from ..panel_extras import PanelExtrasDialog
from ..servermap import _open_panel
from ..server_admin import ServerAdminDialog
from ..theme import palette
from ..widgets import (
    Badge, Banner, Card, EmptyState, IconTile, PageHeader, button, clear_layout,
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
            "Управление подключениями, пользователями и подписками установленной панели WPP. "
            "Операции выполняются через собственный API панели на VPS, после каждого изменения карта обновляется.",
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
        self.more_button = button("Ещё", icon_name="more", variant="secondary")
        self.more_button.setToolTip("Дополнительные функции WPP и управление сервером по SSH")
        more_menu = QMenu(self)
        more_menu.addAction("Дополнительные функции WPP…", self._open_panel_extras)
        more_menu.addSeparator()
        more_menu.addAction("Управление сервером (SSH)…", lambda: self._open_server_admin(0))
        more_menu.addAction("Встроенная SSH-консоль…", lambda: self._open_server_admin(4))
        self.more_button.setMenu(more_menu)
        header.actions.addWidget(self.more_button)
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
        self.proto_hint = label("Изменения применяются панелью WPP", "small")
        head.addWidget(self.proto_hint)
        self.add_connection_button = button("Добавить подключение", icon_name="plus", variant="primary")
        self.add_connection_button.clicked.connect(self._add_connection)
        head.addWidget(self.add_connection_button)
        lay.addLayout(head)
        self.proto_banner_holder = QVBoxLayout()
        lay.addLayout(self.proto_banner_holder)
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.proto_table = QTableWidget()
        setup_table(self.proto_table, ["Протокол", "Состояние", "Порт", "На сервере", "Источник", ""], stretch_col=0, row_height=54)
        for col, w in ((1, 122), (2, 104), (3, 150), (4, 138), (5, 130)):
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
        self.add_user_button = button("Добавить пользователя", icon_name="plus", variant="primary")
        self.add_user_button.clicked.connect(self._add_user)
        head.addWidget(self.add_user_button)
        lay.addLayout(head)
        lay.addWidget(label("Здесь создаются и изменяются отдельные пользователи WPP. Профили подписок управляются на вкладке «Подписки».", "small", wrap=True))
        self.users_banner_holder = QVBoxLayout()
        lay.addLayout(self.users_banner_holder)
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.users_table = QTableWidget()
        setup_table(self.users_table, ["Пользователь", "Протокол", "Лимит", "Трафик", "Статус", "Источник", ""], stretch_col=0, row_height=58)
        for col, w in ((1, 148), (2, 104), (3, 96), (4, 110), (5, 138), (6, 120)):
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
        self.add_sub_button = button("Добавить подписку", icon_name="plus", variant="primary")
        self.add_sub_button.clicked.connect(self._add_subscription)
        head.addWidget(self.add_sub_button)
        lay.addLayout(head)
        lay.addWidget(label("Одна ссылка для выбранных подключений VLESS/Hysteria2; лимит устройств и набор подключений задаются здесь.", "small", wrap=True))
        self.subs_banner_holder = QVBoxLayout()
        lay.addLayout(self.subs_banner_holder)
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.subs_table = QTableWidget()
        setup_table(self.subs_table, ["Подписка", "Протоколы", "Устройства", "Трафик", "Состояние", "Источник", ""], stretch_col=0, row_height=58)
        for col, w in ((1, 160), (2, 96), (3, 100), (4, 110), (5, 132), (6, 130)):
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
        self.add_node_button = button("Добавить ноду", icon_name="plus", variant="primary")
        self.add_node_button.clicked.connect(self._add_node)
        head.addWidget(self.add_node_button)
        lay.addLayout(head)
        lay.addWidget(Banner(
            "Нода — это другой VPS с установленной WPP и доменом. Для добавления вставьте Node API token с другой панели WPP.",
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
        self.add_cascade_button = button("Настроить мост", icon_name="route", variant="primary")
        self.add_cascade_button.clicked.connect(self._configure_cascade)
        head.addWidget(self.add_cascade_button)
        lay.addLayout(head)
        self.cascade_banner_holder = QVBoxLayout()
        lay.addLayout(self.cascade_banner_holder)
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.cascade_table = QTableWidget()
        setup_table(self.cascade_table, ["Каскад", "Протокол", "Вход → выход", "Статус", "Последняя проверка"], stretch_col=0, row_height=60)
        for col, w in ((1, 128), (2, 220), (3, 148), (4, 170)):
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
            "Если установка была по IP, после привязки домена пересканируйте сервер на экране «Серверы» — адрес панели в приложении обновится.",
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

    def on_show(self) -> None:
        servers = self._installed_servers()
        self._populating = True
        self.server_combo.blockSignals(True)
        self.server_combo.clear()
        for server in servers:
            version = server.get("wpp_version") or "без версии"
            self.server_combo.addItem(f"{server['name']} · {version}", server["id"])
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
        editable = self._is_editable(server)
        for widget in getattr(self, "add_connection_button", None), getattr(self, "add_user_button", None), \
                getattr(self, "add_sub_button", None), getattr(self, "add_node_button", None), \
                getattr(self, "add_cascade_button", None):
            if widget is not None:
                widget.setEnabled(editable)
                widget.setToolTip("" if editable else "Сервер в режиме «Только мониторинг»: изменения отключены")
        self._render_banners(server)
        self._render_protocols(server)
        self._render_users(server)
        self._render_subscriptions(server)
        self._render_nodes(server)
        self._render_cascades(server)
        self._render_domain(server)
        self._render_ports(server)

    @staticmethod
    def _is_editable(server: dict | None) -> bool:
        return bool(server and server.get("linked") and server.get("wpp_installed")
                    and server.get("management_mode") != "readonly")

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
            self.banner_holder.addWidget(Banner(
                "Режим «Только мониторинг»: создание, изменение и удаление данных панели отключены. "
                "Переключите режим на «Управлять как есть» на экране «Серверы», чтобы управлять WPP из приложения.",
                "info", icon_name="eye",
            ))
        self.banner_holder.addWidget(Banner(
            "Подключения, пользователи, подписки и ноды изменяются через API установленной панели WPP — те же операции, что в её веб-интерфейсе. "
            "Панель сама пересобирает Xray/Caddy и перезапускает службы; после операции приложение обновляет карту сервера.",
            "info", icon_name="info",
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

    def _open_panel_extras(self) -> None:
        server = self.current_server()
        if not server:
            return
        if not server.get("linked"):
            self.message("Сервер отвязан", "Сначала восстановите привязку на экране «Серверы».", tone="warn", icon_name="unlink")
            return
        if not server.get("wpp_installed"):
            self.message("На VPS не установлена WPP", "Дополнительные функции доступны после установки панели.", tone="warn", icon_name="alert")
            return
        if not self.ensure_ssh_credentials(server["id"]):
            return
        state = self._load_panel_state(server["id"])
        if state is None:
            return
        dialog = PanelExtrasDialog(self, self.ctx, server, state)
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self._refresh_all()

    def _open_server_admin(self, tab: int = 0) -> None:
        server = self.current_server()
        if not server:
            return
        if not server.get("linked"):
            self.message("Сервер отвязан", "Сначала восстановите привязку на экране «Серверы».", tone="warn", icon_name="unlink")
            return
        if not self.ensure_ssh_credentials(server["id"]):
            return
        dialog = ServerAdminDialog(self, self.ctx, server, initial_tab=tab)
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    # ------------------------------------------------------------------
    # Изменяющие операции панели WPP
    # ------------------------------------------------------------------
    def _require_panel_editable(self) -> dict | None:
        server = self.current_server()
        if not server:
            return None
        if not server.get("linked"):
            self.message("Сервер отвязан", "Сначала восстановите привязку на экране «Серверы».", tone="warn", icon_name="unlink")
            return None
        if server.get("management_mode") == "readonly":
            self.message(
                "Режим «Только мониторинг»",
                "Создание, изменение и удаление данных панели отключены. Переключите режим на «Управлять как есть» на экране «Серверы».",
                tone="warn", icon_name="eye",
            )
            return None
        if not server.get("wpp_installed"):
            self.message("На VPS не установлена WPP", "Управление пользователями и подписками доступно после установки панели.", tone="warn", icon_name="alert")
            return None
        if not self.ensure_ssh_credentials(server["id"]):
            return None
        return server

    def _load_panel_state(self, server_id: str) -> dict | None:
        try:
            state = self.core.panel_state(server_id)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось получить состояние WPP", str(exc))
            return None
        if not isinstance(state, dict):
            self.error("Не удалось получить состояние WPP", "Панель вернула некорректный ответ.")
            return None
        return state

    def _run_panel_operation(self, *, title: str, description: str, fn, success_text: str):
        dialog = OperationDialog(
            self, title=title, description=description, fn=fn, icon_name="sliders", tone="blue",
            success_text=success_text, start_text="Операция выполняется через панель WPP…",
            width=780, height=580,
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        result = dialog.result
        if result is not None:
            if isinstance(result, dict) and result.get("refresh_error"):
                self.toast("Операция выполнена, но карта не обновлена: " + str(result["refresh_error"]), "warn")
            else:
                self.toast(success_text, "success")
        self._refresh_all()
        return result

    @staticmethod
    def _remote_row_id(row: dict) -> str:
        raw = str(row.get("id", ""))
        marker = ":imported:"
        if marker in raw:
            return raw.split(marker, 1)[1]
        return str(row.get("remote_id") or row.get("code") or raw)

    def _find_remote_connection(self, server_id: str, remote_id: str) -> tuple[dict | None, dict | None]:
        state = self._load_panel_state(server_id)
        if state is None:
            return None, None
        for item in state.get("connections", []) or []:
            if isinstance(item, dict) and str(item.get("id")) == remote_id:
                return item, state
        self.error("Подключение не найдено", "Возможно, оно уже удалено в WPP. Пересканируйте сервер.")
        return None, state

    # -- подключения -------------------------------------------------------
    def _add_connection(self) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        dialog = ConnectionDialog(self)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != ConnectionDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self._run_panel_operation(
            title="Новое подключение WPP",
            description="Панель WPP создаст подключение, пересоберёт Xray/Caddy и при необходимости перезапустит службы.",
            fn=lambda progress: self.core.save_connection(server["id"], progress=progress, **values),
            success_text="Подключение создано",
        )

    def _edit_connection(self, row: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(row)
        connection, state = self._find_remote_connection(server["id"], remote_id)
        if connection is None or state is None:
            return
        dialog = ConnectionDialog(self, connection=connection)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != ConnectionDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self._run_panel_operation(
            title="Настройка подключения WPP",
            description=f"Изменение «{connection.get('name') or remote_id}». Ключи клиентов, привязанных к подключению, сохраняются; панель пересоберёт конфигурацию.",
            fn=lambda progress: self.core.save_connection(server["id"], progress=progress, **values),
            success_text="Подключение изменено",
        )

    def _toggle_connection(self, row: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(row)
        enabled = bool(row.get("enabled"))
        self._run_panel_operation(
            title="Включить подключение" if not enabled else "Выключить подключение",
            description=f"Подключение «{row.get('name') or remote_id}» будет {'включено' if not enabled else 'выключено'} в панели WPP. Пользователи этого подключения могут потерять доступ.",
            fn=lambda progress: self.core.toggle_connection(server["id"], remote_id, progress=progress),
            success_text="Состояние подключения изменено",
        )

    def _delete_connection(self, row: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(row)
        name = row.get("name") or remote_id
        if not self.confirm(
            "Удалить подключение?",
            f"Подключение «{name}» будет удалено из панели WPP. Связанные с ним профили и подписки могут потерять доступ. Это действие нельзя отменить.",
            confirm_text="Удалить подключение", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что подключение и связанные с ним ключи перестанут работать.",
            details="Операция выполняется самой панелью WPP; предварительный резервный архив панель не создаёт.",
        ):
            return
        self._run_panel_operation(
            title="Удаление подключения WPP",
            description=f"Удаление «{name}» и пересборка конфигурации панелью WPP.",
            fn=lambda progress: self.core.delete_connection(server["id"], remote_id, progress=progress),
            success_text="Подключение удалено",
        )

    # -- пользователи ------------------------------------------------------
    def _add_user(self) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        state = self._load_panel_state(server["id"])
        if state is None:
            return
        dialog = DirectAccountDialog(self, connections=state.get("connections", []) or [])
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != DirectAccountDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self._run_panel_operation(
            title="Новый пользователь WPP",
            description=f"Создание отдельного доступа «{values['name']}» ({values['protocol']}). Панель WPP создаст ключи и применит конфигурацию.",
            fn=lambda progress: self.core.create_direct_account(server["id"], progress=progress, **values),
            success_text="Пользователь создан",
        )

    def _edit_direct_user(self, user: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(user)
        name, ok = QInputDialog.getText(self, "Переименовать пользователя", "Новое имя:", text=str(user.get("name", "")))
        if not ok:
            return
        name = (name or "").strip()
        if not name or len(name) > 80:
            self.error("Некорректное имя", "Имя должно содержать от 1 до 80 символов.")
            return
        self._run_panel_operation(
            title="Переименование пользователя WPP",
            description=f"Новое имя: «{name}». Ключи и ссылки пользователя не изменятся.",
            fn=lambda progress: self.core.rename_direct_account(server["id"], remote_id, name, progress=progress),
            success_text="Пользователь переименован",
        )

    def _toggle_direct_user(self, user: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(user)
        enable = user.get("status") != "active"
        self._run_panel_operation(
            title="Включить пользователя" if enable else "Отключить пользователя",
            description=f"Доступ «{user.get('name')}» будет {'включён' if enable else 'отключён'} в панели WPP.",
            fn=lambda progress: self.core.set_direct_account_enabled(server["id"], remote_id, enable, progress=progress),
            success_text="Доступ пользователя изменён",
        )

    def _delete_direct_user(self, user: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(user)
        if user.get("subscription_id"):
            self.message("Профиль подписки", "Этот профиль создан подпиской. Управляйте им на вкладке «Подписки».", tone="info", icon_name="link")
            return
        if not self.confirm(
            "Удалить пользователя?",
            f"Отдельный доступ «{user.get('name')}» будет удалён из панели WPP. Его ключи и ссылки перестанут работать.",
            confirm_text="Удалить пользователя", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что ключи пользователя будут отозваны.",
        ):
            return
        self._run_panel_operation(
            title="Удаление пользователя WPP",
            description=f"Удаление «{user.get('name')}» и отзыв его ключей панелью WPP.",
            fn=lambda progress: self.core.delete_direct_account(server["id"], remote_id, progress=progress),
            success_text="Пользователь удалён",
        )

    # -- подписки ----------------------------------------------------------
    def _add_subscription(self) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        state = self._load_panel_state(server["id"])
        if state is None:
            return
        dialog = SubscriptionDialog(self, connections=state.get("connections", []) or [])
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != SubscriptionDialog.DialogCode.Accepted:
                return
            values = dialog.values()
            values.pop("subscription_id", None)
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self._run_panel_operation(
            title="Новая подписка WPP",
            description=f"Подписка «{values['name']}», устройств: {values['max_devices'] or 'без лимита'}. Панель WPP создаст ссылку и ключи.",
            fn=lambda progress: self.core.create_subscription(server["id"], progress=progress, **values),
            success_text="Подписка создана",
        )

    def _edit_subscription(self, sub: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        state = self._load_panel_state(server["id"])
        if state is None:
            return
        remote_id = self._remote_row_id(sub)
        payload = next((item for item in state.get("subscriptions", []) or [] if isinstance(item, dict) and str(item.get("id")) == remote_id), None)
        if payload is None:
            self.error("Подписка не найдена", "Возможно, она уже удалена в WPP. Пересканируйте сервер.")
            return
        dialog = SubscriptionDialog(self, connections=state.get("connections", []) or [], subscription=payload)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != SubscriptionDialog.DialogCode.Accepted:
                return
            values = dialog.values()
            values.pop("subscription_id", None)
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self._run_panel_operation(
            title="Настройка подписки WPP",
            description=f"Изменение «{values['name']}», устройств: {values['max_devices'] or 'без лимита'}. При смене лимита или подключений панель пересоздаст ключи.",
            fn=lambda progress: self.core.update_subscription(server["id"], subscription_id=remote_id, progress=progress, **values),
            success_text="Подписка изменена",
        )

    def _toggle_subscription(self, sub: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(sub)
        self._run_panel_operation(
            title="Доступ подписки",
            description=f"Доступ подписки «{sub.get('name')}» будет {'включён' if not sub.get('enabled') else 'отключён'} в панели WPP.",
            fn=lambda progress: self.core.subscription_action(server["id"], remote_id, "toggle", progress=progress),
            success_text="Состояние подписки изменено",
        )

    def _rotate_subscription(self, sub: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(sub)
        if not self.confirm(
            "Сменить ссылку подписки?",
            f"Ссылка подписки «{sub.get('name')}» будет заменена, а ключи всех её устройств — отозваны. Клиентам придётся заново импортировать новую ссылку.",
            confirm_text="Сменить ссылку", tone="danger", icon_name="refresh",
            checkbox_text="Я понимаю, что прежние ключи устройств перестанут работать.",
        ):
            return
        self._run_panel_operation(
            title="Ротация ссылки подписки",
            description=f"Панель WPP заменит ссылку «{sub.get('name')}» и отзовёт ключи всех устройств.",
            fn=lambda progress: self.core.subscription_action(server["id"], remote_id, "rotate", progress=progress),
            success_text="Ссылка подписки заменена",
        )

    def _delete_subscription(self, sub: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(sub)
        if not self.confirm(
            "Удалить подписку?",
            f"Подписка «{sub.get('name')}» будет удалена из панели WPP, её ссылка и ключи устройств перестанут работать.",
            confirm_text="Удалить подписку", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что ссылка и ключи подписки будут отозваны.",
        ):
            return
        self._run_panel_operation(
            title="Удаление подписки WPP",
            description=f"Удаление подписки «{sub.get('name')}» и её профилей панелью WPP.",
            fn=lambda progress: self.core.subscription_action(server["id"], remote_id, "delete", progress=progress),
            success_text="Подписка удалена",
        )

    # -- ноды --------------------------------------------------------------
    def _add_node(self) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        dialog = NodeAddDialog(self)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != NodeAddDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self._run_panel_operation(
            title="Подключение ноды WPP",
            description="Панель WPP проверит Node API token, домен и доступность удалённой панели.",
            fn=lambda progress: self.core.add_node(server["id"], values["connection_token"], progress=progress),
            success_text="Нода добавлена",
        )

    def _delete_node(self, node: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(node)
        if not self.confirm(
            "Удалить ноду?",
            f"Нода «{node.get('name')}» будет удалена из панели WPP. Если она используется в мосте, панель откажет в удалении.",
            confirm_text="Удалить ноду", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что подписки перестанут получать профили этой ноды.",
        ):
            return
        self._run_panel_operation(
            title="Удаление ноды WPP",
            description=f"Удаление ноды «{node.get('name')}» из панели WPP.",
            fn=lambda progress: self.core.delete_node(server["id"], remote_id, progress=progress),
            success_text="Нода удалена",
        )

    # -- мост/каскад --------------------------------------------------------
    def _configure_cascade(self) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        state = self._load_panel_state(server["id"])
        if state is None:
            return
        dialog = CascadeDialog(
            self, connections=state.get("connections", []) or [], nodes=state.get("nodes", []) or [],
        )
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != CascadeDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self._run_panel_operation(
            title="Настройка моста WPP",
            description=f"Подключение «{values['connection_name']}»: режим {values['mode']}. Панель WPP применит цепочку серверов и пересоберёт маршрут.",
            fn=lambda progress: self.core.save_cascade(server["id"], progress=progress, **values),
            success_text="Мост настроен" if values["mode"] != "direct" else "Мост отключён",
        )

    # -- ссылки/ключи доступа ----------------------------------------------
    def _load_panel_links(self, server_id: str) -> dict | None:
        try:
            links = self.core.panel_links(server_id)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось получить ссылки WPP", str(exc))
            return None
        return links if isinstance(links, dict) else None

    def _show_subscription_link(self, sub: dict) -> None:
        server = self.current_server()
        if not server or not self.ensure_ssh_credentials(server["id"]):
            return
        links = self._load_panel_links(server["id"])
        if links is None:
            return
        remote_id = self._remote_row_id(sub)
        item = next((x for x in links.get("subscriptions", []) if str(x.get("id")) == remote_id), None)
        if not item:
            self.error("Ссылка подписки недоступна", "Панель WPP не вернула ссылку. Возможно, подписка удалена; пересканируйте сервер.")
            return
        dialog = AccessLinkDialog(
            self, title="Ссылка подписки WPP", name=str(sub.get("name", "")), link=str(item.get("url", "")),
            note="Импортируйте ссылку в клиентское приложение (Happ, v2rayNG, Hiddify и т. п.).",
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    def _show_direct_link(self, user: dict) -> None:
        server = self.current_server()
        if not server or not self.ensure_ssh_credentials(server["id"]):
            return
        links = self._load_panel_links(server["id"])
        if links is None:
            return
        item = (links.get("profiles") or {}).get(self._remote_row_id(user))
        if not item:
            self.error("Ключ недоступен", "Панель WPP не вернула ссылку для этого пользователя. Возможно, он отключён или удалён; пересканируйте сервер.")
            return
        dialog = AccessLinkDialog(
            self, title="Ключ пользователя WPP", name=str(user.get("name", "")), link=str(item.get("link", "")),
            note="Для AWG это готовая конфигурация клиента. Скопируйте её в .conf или импортируйте ссылку в клиент.",
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    # ------------------------------------------------------------------
    # Протоколы
    # ------------------------------------------------------------------
    def _render_protocols(self, server: dict) -> None:
        clear_layout(self.proto_banner_holder)
        rows = self.core.db.protocols(server["id"])
        ports = {p.get("key"): p for p in server.get("ports", [])}
        editable = self._is_editable(server)
        self.proto_table.setRowCount(len(rows))
        enabled_total = 0
        if not rows:
            self.proto_banner_holder.addWidget(Banner(
                "В панели WPP пока нет подключений. Нажмите «Добавить подключение», чтобы создать VLESS XHTTP, Hysteria2, AmneziaWG или другой протокол.",
                "info", icon_name="info",
            ))
        for row_index, row in enumerate(rows):
            code = str(row.get("code", ""))
            spec = PROTOCOLS_BY_CODE.get(code, {})
            enabled = bool(row.get("enabled"))
            enabled_total += 1 if enabled else 0
            port = int(row.get("port") or 0)
            transport = str(row.get("transport") or "tcp")
            port_text = f"{port}/{transport}"
            # Название и протокол
            self.proto_table.setCellWidget(row_index, 0, _two_line(
                str(row.get("name") or spec.get("name") or code),
                spec.get("name") or code,
            ))
            # Состояние
            if enabled:
                state_badge = Badge("● Включён", "success")
            else:
                state_badge = Badge("○ Выключен", "neutral")
            self.proto_table.setCellWidget(row_index, 1, _cell(state_badge))
            self.proto_table.setCellWidget(row_index, 2, _cell(Badge(port_text, "neutral")))
            # Наблюдаемое состояние порта (только для включённых)
            observed_state = self._observed_port_state(ports, port, transport)
            if not enabled:
                status_badge = Badge("—", "outline")
            elif observed_state == "open":
                status_badge = Badge("● Прослушивается", "success")
            elif observed_state == "closed":
                status_badge = Badge("○ Не прослушивается", "warn")
            else:
                status_badge = Badge("Нет данных", "neutral")
            self.proto_table.setCellWidget(row_index, 3, _cell(status_badge))
            source = str(row.get("source") or "")
            self.proto_table.setCellWidget(row_index, 4, _cell(
                Badge("WPP", "violet") if source == "imported" else Badge("Локально", "neutral")
            ))
            actions = QWidget()
            lay = QHBoxLayout(actions)
            lay.setContentsMargins(2, 2, 2, 2)
            lay.setSpacing(2)
            if editable:
                edit_btn = icon_button("edit", "Редактировать подключение")
                edit_btn.clicked.connect(lambda checked=False, r=row: self._edit_connection(r))
                toggle_btn = icon_button("power", "Выключить подключение" if enabled else "Включить подключение")
                toggle_btn.clicked.connect(lambda checked=False, r=row: self._toggle_connection(r))
                del_btn = icon_button("trash", "Удалить подключение")
                del_btn.clicked.connect(lambda checked=False, r=row: self._delete_connection(r))
                lay.addWidget(edit_btn)
                lay.addWidget(toggle_btn)
                lay.addWidget(del_btn)
            else:
                btn = button("В панели", icon_name="external", variant="secondary")
                btn.setFixedHeight(32)
                btn.setStyleSheet("QPushButton { min-height: 30px; max-height: 32px; padding: 0 10px; font-size: 12px; }")
                btn.clicked.connect(self._open_current_panel)
                lay.addWidget(btn)
            self.proto_table.setCellWidget(row_index, 5, actions)
        if rows:
            self.proto_summary.setText(f"{enabled_total} включено из {len(rows)}")
        else:
            self.proto_summary.setText("Подключений нет")

    @staticmethod
    def _observed_port_state(ports: dict, port: int, transport: str) -> str:
        """Ищет наблюдаемое состояние порта, учитывая диапазоны (AWG 52000–52999)."""
        exact = ports.get(f"{port}/{transport}")
        if exact:
            return str(exact.get("state", ""))
        for spec in PORT_SPECS:
            if spec.get("proto") != transport or "–" not in str(spec.get("key", "")):
                continue
            try:
                start, end = (int(part) for part in str(spec["key"]).split("/", 1)[0].split("–", 1))
            except (TypeError, ValueError):
                continue
            if start <= port <= end:
                observed = ports.get(spec["key"]) or {}
                return str(observed.get("state", ""))
        return ""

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
        editable = self._is_editable(server)
        self.users_summary.setText(f"{len(self.core.db.users(server['id']))} профилей")
        self.users_table.setRowCount(len(users))
        self.users_table.setVisible(bool(users))
        if not users:
            empty = EmptyState(
                "users", "Пользователей нет" if not query else "Ничего не найдено",
                ("Нажмите «Добавить пользователя», чтобы создать отдельный доступ WPP." if editable
                 else "Пользователи создаются в панели WPP; для управления переключите режим на «Управлять как есть».")
                if not query else "Измените поисковый запрос.",
            )
            self.users_empty_holder.addWidget(empty)
            return
        for row, user in enumerate(users):
            spec = PROTOCOLS_BY_CODE.get(user["protocol_code"], {})
            is_subscription = bool(user.get("subscription_id"))
            self.users_table.setCellWidget(row, 0, _two_line(
                user["name"], "профиль подписки" if is_subscription else "отдельный ключ",
            ))
            self.users_table.setCellWidget(row, 1, _cell(label(spec.get("name", user["protocol_code"]), "body")))
            limit = float(user.get("traffic_limit_gb") or 0)
            self.users_table.setCellWidget(row, 2, _cell(label("Без лимита" if limit <= 0 else f"{limit:g} ГБ", "body")))
            used = float(user.get("traffic_used_gb") or 0)
            self.users_table.setCellWidget(row, 3, _cell(label(format_traffic(used), "body")))
            self.users_table.setCellWidget(row, 4, _cell(
                Badge("● Активен", "success") if user.get("status") == "active" else Badge("○ Отключён", "neutral")
            ))
            self.users_table.setCellWidget(row, 5, _cell(
                Badge("WPP", "violet") if user.get("source") == "imported" else Badge("Локально", "neutral")
            ))
            actions = QWidget()
            lay = QHBoxLayout(actions)
            lay.setContentsMargins(2, 2, 2, 2)
            lay.setSpacing(2)
            if is_subscription:
                lay.addWidget(label("Через подписку", "small"))
            else:
                link_btn = icon_button("qr", "Показать ключ/ссылку")
                link_btn.clicked.connect(lambda checked=False, u=user: self._show_direct_link(u))
                lay.addWidget(link_btn)
                if editable:
                    edit_btn = icon_button("edit", "Переименовать пользователя")
                    edit_btn.clicked.connect(lambda checked=False, u=user: self._edit_direct_user(u))
                    toggle_btn = icon_button("power", "Отключить пользователя" if user.get("status") == "active" else "Включить пользователя")
                    toggle_btn.clicked.connect(lambda checked=False, u=user: self._toggle_direct_user(u))
                    del_btn = icon_button("trash", "Удалить пользователя")
                    del_btn.clicked.connect(lambda checked=False, u=user: self._delete_direct_user(u))
                    lay.addWidget(edit_btn)
                    lay.addWidget(toggle_btn)
                    lay.addWidget(del_btn)
            self.users_table.setCellWidget(row, 6, actions)

    # ------------------------------------------------------------------
    # Подписки
    # ------------------------------------------------------------------
    def _render_subscriptions(self, server: dict) -> None:
        clear_layout(self.subs_banner_holder)
        clear_layout(self.subs_empty_holder)
        subs = self.core.db.subscriptions(server["id"])
        editable = self._is_editable(server)
        self.subs_summary.setText(f"{len(subs)} подписок · {sum(1 for s in subs if s.get('enabled'))} включено")
        self.subs_table.setVisible(bool(subs))
        self.subs_table.setRowCount(len(subs))
        if not subs:
            empty = EmptyState(
                "link", "Подписок нет",
                ("Нажмите «Добавить подписку», чтобы создать её через панель WPP." if editable
                 else "Подписки создаются в панели WPP; для управления переключите режим на «Управлять как есть»."),
            )
            self.subs_empty_holder.addWidget(empty)
            return
        for row, sub in enumerate(subs):
            protocols = json.loads(sub.get("protocols_json") or "[]")
            names = ", ".join(PROTOCOLS_BY_CODE.get(c, {}).get("name", c) for c in protocols)
            self.subs_table.setCellWidget(row, 0, _two_line(
                sub["name"], "подписка с HWID-лимитом" if sub.get("max_devices") else "общий ключ без привязки",
            ))
            self.subs_table.setCellWidget(row, 1, _cell(label(names or "—", "body")))
            devices = f"{sub.get('device_count', 0)} / {sub.get('max_devices', 0)}" if sub.get("max_devices") else "без лимита"
            self.subs_table.setCellWidget(row, 2, _cell(label(devices, "body")))
            self.subs_table.setCellWidget(row, 3, _cell(label(format_traffic(sub.get("traffic_used_gb", 0)), "body")))
            self.subs_table.setCellWidget(row, 4, _cell(
                Badge("● Включена", "success") if sub.get("enabled") else Badge("○ Выключена", "neutral")
            ))
            self.subs_table.setCellWidget(row, 5, _cell(
                Badge("WPP", "violet") if sub.get("source") == "imported" else Badge("Локально", "neutral")
            ))
            actions = QWidget()
            lay = QHBoxLayout(actions)
            lay.setContentsMargins(2, 2, 2, 2)
            lay.setSpacing(2)
            link_btn = icon_button("qr", "Показать ссылку подписки")
            link_btn.clicked.connect(lambda checked=False, s=sub: self._show_subscription_link(s))
            lay.addWidget(link_btn)
            if editable:
                edit_btn = icon_button("edit", "Редактировать подписку")
                edit_btn.clicked.connect(lambda checked=False, s=sub: self._edit_subscription(s))
                toggle_btn = icon_button("power", "Отключить подписку" if sub.get("enabled") else "Включить подписку")
                toggle_btn.clicked.connect(lambda checked=False, s=sub: self._toggle_subscription(s))
                rotate_btn = icon_button("refresh", "Сменить ссылку подписки и отозвать ключи")
                rotate_btn.clicked.connect(lambda checked=False, s=sub: self._rotate_subscription(s))
                del_btn = icon_button("trash", "Удалить подписку")
                del_btn.clicked.connect(lambda checked=False, s=sub: self._delete_subscription(s))
                lay.addWidget(edit_btn)
                lay.addWidget(toggle_btn)
                lay.addWidget(rotate_btn)
                lay.addWidget(del_btn)
            else:
                lay.addWidget(label("Только мониторинг", "small"))
            self.subs_table.setCellWidget(row, 6, actions)

    # ------------------------------------------------------------------
    # Ноды
    # ------------------------------------------------------------------
    def _render_nodes(self, server: dict) -> None:
        clear_layout(self.nodes_banner_holder)
        clear_layout(self.nodes_layout)
        nodes = self.core.db.nodes(server["id"])
        editable = self._is_editable(server)
        self.nodes_summary.setText(f"{len(nodes)} нод · {sum(1 for n in nodes if n.get('status') == 'connected')} подключено")
        if not nodes:
            empty = EmptyState(
                "server", "Нод нет",
                ("Нажмите «Добавить ноду» и вставьте Node API token другой панели WPP." if editable
                 else "Ноды настраиваются в панели WPP; для управления переключите режим на «Управлять как есть»."),
            )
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
                top.addWidget(Badge(str(node["status"]), "neutral"))
            if node.get("source") == "imported":
                top.addWidget(Badge("WPP", "violet"))
            top.addStretch(1)
            col.addLayout(top)
            col.addWidget(label(f"{node.get('domain') or 'домен не указан'} · роль: {node.get('role', 'output')}", "muted"))
            cl.addLayout(col, 1)
            if editable:
                restore_btn = icon_button("refresh", "Восстановить Node API token")
                restore_btn.clicked.connect(lambda checked=False, n=node: self._restore_node_token(n))
                cl.addWidget(restore_btn, 0, Qt.AlignmentFlag.AlignTop)
                del_btn = icon_button("trash", "Удалить ноду")
                del_btn.clicked.connect(lambda checked=False, n=node: self._delete_node(n))
                cl.addWidget(del_btn, 0, Qt.AlignmentFlag.AlignTop)
            self.nodes_layout.addWidget(card)
        self.nodes_layout.addStretch(1)

    def _restore_node_token(self, node: dict) -> None:
        server = self._require_panel_editable()
        if not server:
            return
        remote_id = self._remote_row_id(node)
        dialog = QInputDialog(self)
        dialog.setWindowTitle("Восстановить Node API token")
        dialog.setLabelText(
            f"Новый Node API token для ноды «{node.get('name', '')}». "
            "Он заменит сохранённый токен и восстановит управление нодой."
        )
        dialog.setTextEchoMode(QLineEdit.EchoMode.Password)
        dialog.setOkButtonText("Проверить и заменить")
        dialog.setCancelButtonText("Отмена")
        if dialog.exec() != QInputDialog.DialogCode.Accepted:
            return
        token = dialog.textValue().strip()
        if not token:
            self.error("Не указан токен", "Вставьте новый Node API token.")
            return
        self._run_panel_operation(
            title="Восстановление токена ноды",
            description=f"Новый Node API token для ноды «{node.get('name', '')}». Панель проверит его и восстановит доступ.",
            fn=lambda progress: self.core.restore_node_token(server["id"], remote_id, token, progress=progress),
            success_text="Токен ноды восстановлен",
        )

    # ------------------------------------------------------------------
    # Каскады
    # ------------------------------------------------------------------
    def _render_cascades(self, server: dict) -> None:
        clear_layout(self.cascade_banner_holder)
        clear_layout(self.cascade_empty_holder)
        rows = self.core.db.cascades(server["id"])
        self.cascade_summary.setText(f"{len(rows)} каскадов")
        self.cascade_table.setVisible(bool(rows))
        self.cascade_table.setRowCount(len(rows))
        if not rows:
            empty = EmptyState(
                "route", "Каскадов нет",
                "Нажмите «Настроить мост», выберите подключение VLESS/Hysteria2 и цепочку нод. "
                "После сохранения панель WPP применит маршрут.",
            )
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
                               ("IPv4 VPS", server["host"]),
                               ("Режим", "Только мониторинг" if server.get("management_mode") == "readonly" else "Управлять как есть")):
            block = QVBoxLayout(); block.setSpacing(1)
            block.addWidget(label(caption, "small"))
            block.addWidget(label(str(value), "body"))
            info.addLayout(block)
        info.addStretch(1)
        self.domain_card_holder.addLayout(info)
        row = QHBoxLayout()
        row.addStretch(1)
        note = button("Открыть веб-панель для привязки", icon_name="external", variant="secondary")
        note.clicked.connect(self._open_current_panel)
        row.addWidget(note)
        self.domain_card_holder.addLayout(row)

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
