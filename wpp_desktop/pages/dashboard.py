"""Экран «Дашборд»: сводка по VPS, быстрые действия и лента событий."""

from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QLabel, QScrollArea, QSizePolicy, QVBoxLayout, QWidget,
)

from ..icons import icon_label_pixmap
from ..theme import palette
from ..widgets import (
    Badge, Banner, Card, EmptyState, FlowLayout, IconTile, PageHeader, StatCard, button,
    clear_layout, format_date_short, format_traffic, icon_button, label,
)
from .base import BasePage


def _port_badges(server: dict) -> list[tuple[str, str]]:
    ports = server.get("ports") or []
    open_ports = [p for p in ports if p.get("state") == "open"]
    result = [(p.get("key", "—"), "neutral") for p in open_ports[:3]]
    if len(open_ports) > 3:
        result.append((f"+{len(open_ports) - 3}", "outline"))
    return result


class DashboardServerCard(QFrame):
    def __init__(self, page: "DashboardPage", server: dict, parent: QWidget | None = None):
        super().__init__(parent)
        self.page = page
        self.ctx = page.ctx
        self.server = server
        self.setObjectName("serverCard")
        self.setMinimumHeight(250)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(9)
        installed = bool(server.get("wpp_installed"))

        # Заголовок карточки
        top = QHBoxLayout()
        top.setSpacing(9)
        top.addWidget(IconTile("server" if installed else "box", "accent" if installed else "blue", 36, 18), 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(1)
        name_label = label(server["name"], "h3")
        name_label.setToolTip(server["name"])
        col.addWidget(name_label)
        col.addWidget(label(f"{server['host']} · SSH {server.get('ssh_port', 22)}", "small"))
        top.addLayout(col, 1)
        outer.addLayout(top)

        # Бейджи в потоковой строке: переносятся, не обрезая название сервера.
        badges_wrap = QWidget()
        badges_wrap.setMinimumHeight(54)
        badges_wrap.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        badges_flow = FlowLayout(badges_wrap, margin=0, h_spacing=5, v_spacing=5)
        if server.get("kind") == "existing":
            badges_flow.addWidget(Badge("Существующий", "violet"))
        else:
            badges_flow.addWidget(Badge("Новый", "info"))
        if server.get("demo"):
            badges_flow.addWidget(Badge("ДЕМО", "neutral"))
        status = server.get("status")
        if status == "online":
            badges_flow.addWidget(Badge("● Онлайн", "success"))
        elif status == "unlinked":
            badges_flow.addWidget(Badge("Отвязан", "warn"))
        else:
            badges_flow.addWidget(Badge("○ Офлайн", "neutral"))
        if installed:
            badges_flow.addWidget(Badge("WPP " + (server.get("wpp_version") or "—"), "info"))
        else:
            badges_flow.addWidget(Badge("WPP не установлена", "neutral"))
        if server.get("drift"):
            drift_btn = button(f"Дрейф: {len(server['drift'])}", variant="chip", tooltip="Открыть карту сервера и показать расхождения")
            drift_btn.setMinimumHeight(24)
            drift_btn.setStyleSheet(
                f"QPushButton {{ background: {palette()['warn_soft']}; color: {palette()['warn']}; "
                f"border: 1px solid {palette()['warn']}; border-radius: 9px; padding: 0 8px; min-height: 22px; font-size: 11px; }}"
            )
            drift_btn.clicked.connect(lambda: self.ctx.navigate.emit("servers", {"map": server["id"]}))
            badges_flow.addWidget(drift_btn)
        outer.addWidget(badges_wrap)

        # Мини-показатели
        stats = QHBoxLayout()
        stats.setSpacing(6)
        users = str(server.get("users_count", 0)) if installed and status == "online" else "—"
        traffic = format_traffic(server.get("traffic_today", 0)) if installed and status == "online" else "—"
        tmp = f"{server.get('tmp_free_mb')} МБ" if server.get("tmp_free_mb") is not None else "—"
        for index, (caption, value) in enumerate((("Профили", users), ("Трафик", traffic), ("/tmp", tmp))):
            block = QVBoxLayout()
            block.setSpacing(0)
            val = label(value, "h3")
            if caption == "/tmp" and server.get("tmp_free_mb") is not None and server.get("tmp_free_mb") < 256:
                val.setStyleSheet(f"color: {palette()['warn']}; font-size: 15px; font-weight: 700;")
            block.addWidget(val)
            block.addWidget(label(caption, "small"))
            stats.addLayout(block, 1)
            if index < 2:
                sep = QFrame()
                sep.setObjectName("vdivider")
                sep.setFixedHeight(28)
                stats.addWidget(sep, 0, Qt.AlignmentFlag.AlignVCenter)
        outer.addLayout(stats)

        # Порты
        port_row = QHBoxLayout()
        port_row.setSpacing(5)
        port_row.addWidget(label("Порты", "small"))
        for text, tone in _port_badges(server):
            port_row.addWidget(Badge(text, tone))
        if not _port_badges(server):
            port_row.addWidget(label("нет данных", "small"))
        port_row.addStretch(1)
        outer.addLayout(port_row)

        # Уведомление об обновлении
        latest = self.page.core.latest_stable()
        version = server.get("wpp_version") or ""
        update_available = bool(installed and version and latest and latest != version and self.page._version_newer(latest, version))
        if update_available:
            notice = QLabel(f"↑ Доступно обновление {latest}")
            notice.setStyleSheet(
                f"background: {palette()['warn_soft']}; color: {palette()['warn']}; border-radius: 8px; "
                "padding: 5px 9px; font-size: 11px; font-weight: 600;"
            )
            outer.addWidget(notice)

        # Действия
        actions = QHBoxLayout()
        actions.setSpacing(6)
        if installed:
            open_btn = button("Открыть панель", icon_name="external", variant="soft")
            open_btn.setObjectName("openPanelButton")
            open_btn.clicked.connect(lambda: self.page.open_panel(self.ctx.core.server(server["id"]) or server))
            actions.addWidget(open_btn, 1)
        else:
            install_btn = button("Установить WPP", icon_name="install", variant="primary")
            install_btn.setObjectName(f"installServerButton_{server['id']}")
            install_btn.clicked.connect(lambda: self.ctx.navigate.emit("install", {"server_id": server["id"]}))
            actions.addWidget(install_btn, 1)
        scan_btn = icon_button("refresh", "Пересканировать сервер")
        scan_btn.clicked.connect(lambda: self.ctx.navigate.emit("servers", {"scan": server["id"]}))
        actions.addWidget(scan_btn)
        outer.addLayout(actions)


class EventRow(QFrame):
    def __init__(self, event: dict, parent: QWidget | None = None):
        super().__init__(parent)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 5, 0, 5)
        lay.setSpacing(10)
        self.setFixedHeight(50)
        action = event.get("action", "")
        level = event.get("level", "info")
        result = event.get("result", "ok")
        icon_name = "info"
        tone = "blue"
        if "дрейф" in action.lower():
            icon_name, tone = "alert", "warn"
        elif "обновлен" in action.lower() or "откат" in action.lower():
            icon_name, tone = "updates", "accent"
        elif "резервн" in action.lower() or "бэкап" in action.lower():
            icon_name, tone = "download", "blue"
        elif "сканирован" in action.lower() or "проверк" in action.lower():
            icon_name, tone = "refresh", "violet"
        elif "подключ" in action.lower():
            icon_name, tone = "link", "accent"
        elif "удален" in action.lower() or "удалён" in action.lower():
            icon_name, tone = "trash", "danger"
        elif "vps добавлен" in action.lower():
            icon_name, tone = "server", "info"
        elif level == "error" or result == "error":
            icon_name, tone = "alert", "danger"
        elif level == "warn" or result == "warn":
            icon_name, tone = "alert", "warn"
        lay.addWidget(IconTile(icon_name, tone, 32, 16), 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(1)
        top = QHBoxLayout()
        title = label(action, "body")
        font = title.font(); font.setBold(True); title.setFont(font)
        title.setWordWrap(False)
        title.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        if len(action) > 27:
            title.setText(action[:25].rstrip() + "…")
        top.addWidget(title, 1)
        time_label = label(format_date_short(event.get("ts", "")), "small")
        time_label.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Preferred)
        top.addWidget(time_label, 0, Qt.AlignmentFlag.AlignTop)
        col.addLayout(top)
        detail_text = event.get("details", "")
        if len(detail_text) > 46:
            detail_text = detail_text[:44].rstrip() + "…"
        detail = label(detail_text, "small", wrap=False)
        detail.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        col.addWidget(detail)
        lay.addLayout(col, 1)
        full_text = f"{event.get('server_name') or 'Приложение'} · {action}\n{event.get('details', '')}"
        self.setToolTip(full_text[:900])


class DashboardPage(BasePage):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self._reflow_columns = 0
        self._cards: list[DashboardServerCard] = []
        self._build()

    @staticmethod
    def _version_newer(candidate: str, current: str) -> bool:
        def key(v):
            import re
            m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", v or "")
            return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
        return key(candidate) > key(current)

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.content = QWidget()
        self.body = QVBoxLayout(self.content)
        self.body.setContentsMargins(26, 22, 26, 24)
        self.body.setSpacing(16)
        scroll.setWidget(self.content)
        root.addWidget(scroll)

        # Заголовок
        greeting = self._greeting()
        self.header = PageHeader(greeting, self.ctx.tr(
            "Вот что происходит с вашими VPS и панелями WPP сегодня.",
            "Here is what is happening with your VPS and WPP panels today.",
        ), eyebrow=self.ctx.tr("ЦЕНТР УПРАВЛЕНИЯ", "CONTROL CENTER"))
        refresh_btn = icon_button("refresh", "Обновить данные из локальной базы")
        refresh_btn.clicked.connect(self._refresh_data)
        self.header.actions.addWidget(refresh_btn)
        connect_btn = button(self.ctx.tr("Подключить существующий", "Connect existing"), icon_name="link", variant="primary")
        connect_btn.setObjectName("connectExistingButton")
        connect_btn.clicked.connect(lambda: self.ctx.open_connect_wizard.emit({}))
        self.header.actions.addWidget(connect_btn)
        self.body.addWidget(self.header)

        # Быстрые действия
        quick = QFrame()
        quick.setObjectName("hero")
        ql = QHBoxLayout(quick)
        ql.setContentsMargins(18, 12, 16, 12)
        ql.setSpacing(10)
        ql.addWidget(IconTile("zap", "accent", 38, 19))
        qtext = QVBoxLayout()
        qtext.setSpacing(1)
        qtext.addWidget(label(self.ctx.tr("Быстрые действия", "Quick actions"), "kpiTitle"))
        self.quick_subtitle = label("Установите новую панель, проверьте обновления или запустите диагностику.", "muted")
        qtext.addWidget(self.quick_subtitle)
        ql.addLayout(qtext, 1)
        install_btn = button("Установить WPP", icon_name="install", variant="secondary")
        install_btn.clicked.connect(lambda: self.ctx.navigate.emit("install", {}))
        ql.addWidget(install_btn)
        update_btn = button("Обновления", icon_name="updates", variant="secondary")
        update_btn.clicked.connect(lambda: self.ctx.navigate.emit("updates", {}))
        ql.addWidget(update_btn)
        diag_btn = button("Диагностика", icon_name="activity", variant="secondary")
        diag_btn.clicked.connect(self._diagnostics)
        ql.addWidget(diag_btn)
        self.body.addWidget(quick)

        # KPI
        self.kpi_row = QHBoxLayout()
        self.kpi_row.setSpacing(12)
        self.body.addLayout(self.kpi_row)

        # Основная область: серверы + события
        main = QHBoxLayout()
        main.setSpacing(16)
        left = QVBoxLayout()
        left.setSpacing(10)
        server_head = QHBoxLayout()
        server_head.addWidget(label(self.ctx.tr("Серверы", "Servers"), "h2"))
        self.server_count_label = label("", "small")
        server_head.addWidget(self.server_count_label)
        server_head.addStretch(1)
        all_btn = button("Все серверы", icon_name="arrow-right", variant="ghost")
        all_btn.clicked.connect(lambda: self.ctx.navigate.emit("servers", {}))
        server_head.addWidget(all_btn)
        left.addLayout(server_head)
        self.server_grid = QGridLayout()
        self.server_grid.setContentsMargins(0, 0, 0, 0)
        self.server_grid.setHorizontalSpacing(12)
        self.server_grid.setVerticalSpacing(12)
        left.addLayout(self.server_grid)
        self.empty_holder = QVBoxLayout()
        left.addLayout(self.empty_holder)
        left.addStretch(1)
        main.addLayout(left, 1)

        right = QVBoxLayout()
        right.setSpacing(12)
        events_card = Card(margins=(16, 14, 16, 12), spacing=6)
        self.events_card = events_card
        events_card.setMinimumHeight(330)
        head = QHBoxLayout()
        head.addWidget(IconTile("activity", "violet", 32, 16), 0, Qt.AlignmentFlag.AlignVCenter)
        head.addWidget(label("Лента событий", "h3"), 1)
        all_logs = button("Все логи", variant="link")
        all_logs.clicked.connect(lambda: self.ctx.navigate.emit("logs", {}))
        head.addWidget(all_logs)
        events_card.body.addLayout(head)
        self.events_layout = QVBoxLayout()
        self.events_layout.setSpacing(0)
        events_card.body.addLayout(self.events_layout)
        right.addWidget(events_card)

        # Плитка подключения существующего сервера
        cta = QFrame()
        cta.setObjectName("cardAlt")
        cl = QVBoxLayout(cta)
        cl.setContentsMargins(16, 14, 16, 14)
        cl.setSpacing(6)
        ctop = QHBoxLayout()
        ctop.setSpacing(9)
        ctop.addWidget(IconTile("link", "accent", 34, 17))
        ctitle = QVBoxLayout()
        ctitle.setSpacing(0)
        ctitle.addWidget(label("Уже есть панель?", "h3"))
        ctitle.addWidget(label("Подключите действующий VPS", "small"))
        ctop.addLayout(ctitle, 1)
        cl.addLayout(ctop)
        cbtn = button("Подключить существующий сервер", icon_name="plus", variant="soft")
        cbtn.setObjectName("connectExistingTileButton")
        cbtn.clicked.connect(lambda: self.ctx.open_connect_wizard.emit({}))
        cl.addWidget(cbtn)
        cl.addWidget(label("Без переустановки и перезаписи конфигурации. По умолчанию — «Управлять как есть».", "small", wrap=True))
        right.addWidget(cta)
        right.addStretch(1)
        right_wrapper = QWidget()
        right_wrapper.setFixedWidth(316)
        right_wrapper.setLayout(right)
        right.setContentsMargins(0, 0, 0, 0)
        main.addWidget(right_wrapper, 0)
        self.body.addLayout(main, 1)
        self._right_col = right

    def _greeting(self) -> str:
        if self.ctx.language == "en":
            return "Infrastructure overview"
        hour = datetime.now().hour
        if hour < 5:
            part = "Доброй ночи"
        elif hour < 12:
            part = "Доброе утро"
        elif hour < 18:
            part = "Добрый день"
        else:
            part = "Добрый вечер"
        name = (self.core.setting("profile_name", "Алексей") or "").strip()
        return f"{part}, {name}" if name else part

    def _refresh_data(self) -> None:
        self.on_show()
        self.toast("Данные обновлены из локальной базы", "info")

    def _diagnostics(self) -> None:
        servers = [s for s in self.core.servers() if s.get("linked") and s.get("demo") or (
            s.get("linked") and s.get("status") == "online")]
        if not servers:
            self.message("Нет серверов для диагностики", "Сначала добавьте или подключите VPS с установленной WPP.", tone="info")
            return
        self.ctx.navigate.emit("servers", {"scan": servers[0]["id"]})

    def on_show(self) -> None:
        if not self.isVisible() and self._first_show_done:
            return
        self._first_show_done = True
        self._render()

    def _render(self) -> None:
        servers = [s for s in self.core.servers() if s.get("linked")]
        # KPI
        clear_layout(self.kpi_row)
        online = sum(1 for s in servers if s.get("status") == "online")
        panels = sum(1 for s in servers if s.get("wpp_installed"))
        latest = self.core.latest_stable()
        updates = sum(1 for s in servers if s.get("wpp_installed") and s.get("wpp_version") and self._version_newer(latest, s["wpp_version"]))
        users_rows = []
        for s in servers:
            if s.get("wpp_installed"):
                users_rows.extend(self.core.db.users(s["id"]))
        users_total = len(users_rows)
        active_total = sum(1 for u in users_rows if u.get("status") == "active")
        traffic = sum(float(s.get("traffic_today") or 0) for s in servers if s.get("wpp_installed"))
        kpis = [
            StatCard(self.ctx.tr("VPS онлайн", "VPS online"), f"{online} / {len(servers)}", icon_name="server", tone="accent",
                     hint=f"{panels} с WPP · {len(servers) - online} не в сети"),
            StatCard(self.ctx.tr("Панели WPP", "WPP panels"), str(panels), icon_name="box", tone="violet",
                     hint=(f"{updates} доступно обновление" if updates else "все панели актуальны")),
            StatCard(self.ctx.tr("Пользователи", "Users"), str(users_total), icon_name="users", tone="blue",
                     hint=f"{active_total} активных · {max(0, users_total - active_total)} отключено"),
            StatCard(self.ctx.tr("Трафик за сутки", "Traffic today"), format_traffic(traffic), icon_name="activity", tone="warn",
                     hint=f"по данным {panels} панелей"),
        ]
        for card in kpis:
            self.kpi_row.addWidget(card, 1)

        # Серверы
        self.server_count_label.setText(f"{online} онлайн · {len(servers)} всего" + (" · есть дрейф конфигурации" if any(s.get("drift") for s in servers) else ""))
        for card in self._cards:
            card.setParent(None)
            card.deleteLater()
        self._cards = []
        clear_layout(self.empty_holder)
        if servers:
            for server in servers:
                card = DashboardServerCard(self, server)
                self._cards.append(card)
            self._reflow(force=True)
        else:
            clear_layout(self.server_grid)
            empty = EmptyState(
                "server", "Пока нет серверов", "Добавьте новый VPS или подключите действующий сервер с уже установленной WPP.",
                action_text="Подключить существующий", action_icon="link",
            )
            if empty.action:
                empty.action.clicked.connect(lambda: self.ctx.open_connect_wizard.emit({}))
            self.empty_holder.addWidget(empty)

        # События
        clear_layout(self.events_layout)
        events = self.core.db.logs(6)
        for i, event in enumerate(events[:5]):
            self.events_layout.addWidget(EventRow(event))
            if i < min(len(events[:5]), 5) - 1:
                line = QFrame()
                line.setObjectName("divider")
                self.events_layout.addWidget(line)
        if not events:
            self.events_layout.addWidget(label("Событий пока нет.", "muted"))

    def _reflow(self, *, force: bool = False) -> None:
        if not self._cards:
            clear_layout(self.server_grid)
            return
        columns = 3 if self.width() >= 1160 else 2
        if not force and columns == self._reflow_columns:
            return
        self._reflow_columns = columns
        while self.server_grid.count():
            item = self.server_grid.takeAt(0)
            if item.widget():
                item.widget().setParent(self.content)
        for index, card in enumerate(self._cards):
            self.server_grid.addWidget(card, index // columns, index % columns)
        for c in range(columns):
            self.server_grid.setColumnStretch(c, 1)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        if self._cards:
            QTimer.singleShot(0, self._reflow)
