"""Экран «Серверы (VPS)»: таблица, фильтры, контекстное меню и безопасные действия."""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QHBoxLayout, QHeaderView, QMenu, QTableWidget, QVBoxLayout,
    QWidget,
)

from ..dialogs import EditServerDialog, OperationDialog
from ..icons import icon
from ..security import safe_filename
from ..servermap import ServerMapDialog, _open_panel
from ..server_admin import ServerAdminDialog
from ..theme import palette
from ..widgets import (
    Badge, Card, EmptyState, IconTile, PageHeader, SearchField, button, format_date_short, icon_button,
    label, setup_table, clear_layout,
)
from .base import BasePage


FILTERS = [
    ("all", "Все"), ("online", "Онлайн"), ("offline", "Не в сети"),
    ("existing", "Существующие"), ("new", "Новые"), ("update", "С обновлением"), ("drift", "С дрейфом"),
]

PROTO_SHORT = {
    "vless_xhttp": "VLESS", "vless_reality": "REALITY", "hysteria2": "Hysteria2",
    "awg20": "AWG 2.0", "awg31": "AWG 3.1", "naive": "Naive", "mieru": "Mieru",
    "mtproto": "MTProto", "tg_web": "TG Web", "openflux": "OpenFlux",
}


class ServersPage(BasePage):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.filter = "all"
        self._rows: list[dict] = []
        self._build()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 22)
        root.setSpacing(14)
        header = PageHeader(
            "Серверы (VPS)",
            "Новые машины для установки и действующие панели, подключённые без переустановки.",
            eyebrow="ИНФРАСТРУКТУРА",
        )
        add_new = button("+ Добавить новый", icon_name="plus", variant="secondary")
        add_new.setObjectName("addNewServerButton")
        add_new.clicked.connect(lambda: self.ctx.open_connect_wizard.emit({"new_server": True}))
        header.actions.addWidget(add_new)
        connect_existing = button("+ Подключить существующий", icon_name="link", variant="primary")
        connect_existing.setObjectName("connectExistingButton")
        connect_existing.clicked.connect(lambda: self.ctx.open_connect_wizard.emit({}))
        header.actions.addWidget(connect_existing)
        root.addWidget(header)

        # Фильтры
        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)
        self.search = SearchField("Поиск по имени, адресу, домену, тегу…", width=300)
        self.search.edit.textChanged.connect(self.on_show)
        filter_row.addWidget(self.search)
        self.filter_group = []
        for code, title in FILTERS:
            chip = button(title, variant="chip")
            chip.setCheckable(True)
            chip.setChecked(code == "all")
            chip.clicked.connect(lambda checked=False, c=code: self._set_filter(c))
            self.filter_group.append((code, chip))
            filter_row.addWidget(chip)
        filter_row.addStretch(1)
        self.count_label = label("", "small")
        filter_row.addWidget(self.count_label)
        root.addLayout(filter_row)

        # Таблица
        table_card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.table = QTableWidget()
        setup_table(self.table, ["VPS", "Тип", "Статус", "WPP", "Протоколы / порты", "Обновление", ""], stretch_col=0, row_height=68)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.table.setShowGrid(False)
        widths = {1: 150, 2: 118, 3: 112, 4: 152, 5: 142, 6: 130}
        for col, width in widths.items():
            self.table.setColumnWidth(col, width)
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        self.table.setMinimumHeight(210)
        table_card.body.addWidget(self.table)
        self.empty_holder = QVBoxLayout()
        table_card.body.addLayout(self.empty_holder)
        root.addWidget(table_card, 0)

        # Поясняющие карточки под таблицей
        guides = QHBoxLayout()
        guides.setSpacing(12)
        for icon_name, tone, title, text, action, callback in (
            ("link", "accent", "Существующий VPS", "Подключите панель как есть: автообнаружение, карта сервера и импорт данных. install.sh при этом не запускается.", "Подключить", lambda: self.ctx.open_connect_wizard.emit({})),
            ("install", "blue", "Новый VPS", "Проверьте требования по SSH и установите WPP через прозрачный мастер: параметры, точная команда, живой журнал.", "Добавить VPS", lambda: self.ctx.open_connect_wizard.emit({"new_server": True})),
            ("shield", "violet", "Данные под защитой", "Пароли и ключи шифруются средствами ОС, действия пишутся в аудит, а обновление и удаление невозможны без бэкапа и подтверждения.", "Настроить хранилище", lambda: self.navigate_settings()),
        ):
            card = QFrame()
            card.setObjectName("cardAlt")
            gl = QVBoxLayout(card)
            gl.setContentsMargins(16, 14, 16, 13)
            gl.setSpacing(6)
            top = QHBoxLayout(); top.setSpacing(9)
            top.addWidget(IconTile(icon_name, tone, 34, 17))
            top.addWidget(label(title, "h3"), 1)
            gl.addLayout(top)
            gl.addWidget(label(text, "muted", wrap=True), 1)
            btn = button(action, variant="ghost")
            btn.setStyleSheet("QPushButton { text-align: left; padding: 0 2px; color: " + palette()["accent"] + "; }")
            btn.clicked.connect(lambda checked=False, cb=callback: cb())
            gl.addWidget(btn, 0, Qt.AlignmentFlag.AlignLeft)
            guides.addWidget(card, 1)
        root.addLayout(guides)
        root.addStretch(1)

        # Нижняя подсказка
        self.bottom_hint = label(
            "Действия с существующими VPS по умолчанию безопасны: пересканирование и импорт ничего не меняют на сервере. "
            "Удаление панели, переустановка и обновление требуют отдельного подтверждения и предварительного бэкапа.",
            "small", wrap=True,
        )
        root.addWidget(self.bottom_hint)

    def _set_filter(self, code: str) -> None:
        self.filter = code
        for c, chip in self.filter_group:
            chip.setChecked(c == code)
        self.on_show()

    def on_show(self) -> None:
        servers = self.core.servers(include_unlinked=True)
        query = self.search.edit.text().strip().lower()
        latest = self.core.latest_stable()
        filtered: list[dict] = []
        for s in servers:
            if query:
                hay = " ".join([s.get("name", ""), s.get("host", ""), s.get("domain", ""), s.get("tags", ""),
                                s.get("wpp_version", ""), s.get("os_name", "")]).lower()
                if query not in hay:
                    continue
            status = s.get("status")
            if self.filter == "online" and status != "online":
                continue
            if self.filter == "offline" and status == "online":
                continue
            if self.filter == "existing" and s.get("kind") != "existing":
                continue
            if self.filter == "new" and s.get("kind") != "new":
                continue
            if self.filter == "update":
                if not (s.get("wpp_installed") and s.get("wpp_version") and latest != s.get("wpp_version") and self._newer(latest, s["wpp_version"])):
                    continue
            if self.filter == "drift" and not s.get("drift"):
                continue
            filtered.append(s)
        self._rows = filtered
        self.count_label.setText(f"Показано: {len(filtered)} из {len(servers)}")
        clear_layout(self.empty_holder)
        self.table.setRowCount(0)
        if not filtered:
            self.table.setVisible(False)
            self.table.setFixedHeight(210)
            empty = EmptyState(
                "server" if servers else "link",
                "Ничего не найдено" if servers else "Список VPS пуст",
                "Измените фильтр или поисковый запрос." if servers else "Добавьте новый сервер или подключите действующий VPS с установленной панелью.",
            )
            self.empty_holder.addWidget(empty)
            return
        self.table.setVisible(True)
        self.table.setFixedHeight(min(472, 42 + len(filtered) * 68 + 4))
        self.table.setRowCount(len(filtered))
        for row, server in enumerate(filtered):
            self._fill_row(row, server)

    @staticmethod
    def _newer(candidate: str, current: str) -> bool:
        import re
        def key(v):
            m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", v or "")
            return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
        return key(candidate) > key(current)

    def _fill_row(self, row: int, server: dict) -> None:
        sid = server["id"]
        palette()
        # VPS
        vps = QWidget()
        hl = QHBoxLayout(vps)
        hl.setContentsMargins(8, 2, 4, 2)
        hl.setSpacing(9)
        installed = bool(server.get("wpp_installed"))
        hl.addWidget(IconTile("server" if installed else "box", "accent" if installed else "blue", 34, 17))
        col = QVBoxLayout()
        col.setSpacing(0)
        col.addWidget(label(server["name"], "body"))
        meta_line = f"{server['host']}:{server.get('ssh_port', 22)}"
        if server.get("os_name"):
            meta_line += " · " + server["os_name"].split(" (")[0][:24]
        col.addWidget(label(meta_line, "small"))
        hl.addLayout(col, 1)
        self.table.setCellWidget(row, 0, vps)

        # Тип
        typ = QWidget()
        tl = QVBoxLayout(typ)
        tl.setContentsMargins(4, 2, 4, 2)
        tl.setSpacing(3)
        tl.addWidget(Badge("Существующий" if server.get("kind") == "existing" else "Новый", "violet" if server.get("kind") == "existing" else "info"), 0, Qt.AlignmentFlag.AlignLeft)
        tl.addWidget(label("SSH-доступ", "small"), 0, Qt.AlignmentFlag.AlignLeft)
        self.table.setCellWidget(row, 1, typ)

        # Статус
        st = QWidget()
        sl = QHBoxLayout(st)
        sl.setContentsMargins(4, 2, 4, 2)
        status = server.get("status")
        if status == "online":
            sl.addWidget(Badge("● Онлайн", "success"))
        elif status == "unlinked":
            sl.addWidget(Badge("Отвязан", "warn"))
        else:
            sl.addWidget(Badge("○ Не в сети", "neutral"))
        sl.addStretch(1)
        self.table.setCellWidget(row, 2, st)

        # WPP
        wpp = QWidget()
        wl = QVBoxLayout(wpp)
        wl.setContentsMargins(4, 2, 4, 2)
        wl.setSpacing(1)
        if installed:
            wl.addWidget(label(server.get("wpp_version") or "—", "body"))
            wl.addWidget(label("WPP установлена", "small"))
        else:
            wl.addWidget(label("—", "muted"))
            wl.addWidget(label("не установлена", "small"))
        self.table.setCellWidget(row, 3, wpp)

        # Протоколы / порты
        pr = QWidget()
        pl = QVBoxLayout(pr)
        pl.setContentsMargins(4, 2, 4, 2)
        pl.setSpacing(1)
        enabled = [x for x in self.core.db.protocols(sid) if x.get("enabled")]
        if enabled:
            names = ", ".join(PROTO_SHORT.get(x["code"], x["name"]) for x in enabled[:2]) + (f" +{len(enabled) - 2}" if len(enabled) > 2 else "")
            ports = [x.get("key", "—") for x in server.get("ports", []) if x.get("state") == "open"]
            port_text = " · ".join(ports[:2]) + (f" +{len(ports) - 2}" if len(ports) > 2 else "")
            pl.addWidget(label(names, "body"))
            pl.addWidget(label(port_text or f"{len(enabled)} активно", "small"))
        else:
            pl.addWidget(label("—", "muted"))
            pl.addWidget(label("нет данных о протоколах" if installed else "после установки", "small"))
        self.table.setCellWidget(row, 4, pr)

        # Обновление / дрейф
        up = QWidget()
        ul = QVBoxLayout(up)
        ul.setContentsMargins(4, 2, 4, 2)
        ul.setSpacing(2)
        if server.get("drift") and server.get("linked"):
            ul.addWidget(Badge(f"Дрейф: {len(server['drift'])}", "warn"), 0, Qt.AlignmentFlag.AlignLeft)
            ul.addWidget(label("есть расхождения", "small"), 0, Qt.AlignmentFlag.AlignLeft)
        elif installed and server.get("wpp_version") and self._newer(self.core.latest_stable(), server["wpp_version"]):
            ul.addWidget(Badge(f"→ {self.core.latest_stable()}", "info"), 0, Qt.AlignmentFlag.AlignLeft)
            ul.addWidget(label("доступно обновление", "small"), 0, Qt.AlignmentFlag.AlignLeft)
        elif installed:
            ul.addWidget(Badge("Актуально", "success"), 0, Qt.AlignmentFlag.AlignLeft)
            ul.addWidget(label(format_date_short(server.get("last_seen", "")), "small"), 0, Qt.AlignmentFlag.AlignLeft)
        else:
            ul.addWidget(label("—", "muted"))
        self.table.setCellWidget(row, 5, up)

        # Действия
        actions = QWidget()
        al = QHBoxLayout(actions)
        al.setContentsMargins(2, 2, 2, 2)
        al.setSpacing(2)
        edit_btn = icon_button("edit", "Редактировать VPS")
        edit_btn.clicked.connect(lambda checked=False, s=sid: self._edit_server(s))
        al.addWidget(edit_btn)
        scan_btn = icon_button("refresh", "Пересканировать сервер")
        scan_btn.setEnabled(bool(server.get("linked")))
        scan_btn.clicked.connect(lambda checked=False, s=sid: self._scan_server(s))
        al.addWidget(scan_btn)
        more_btn = icon_button("more", "Действия с сервером")
        more_btn.clicked.connect(lambda checked=False, s=sid, b=more_btn: self._show_menu(s, b.mapToGlobal(QPoint(0, b.height()))))
        al.addWidget(more_btn)
        self.table.setCellWidget(row, 6, actions)

    def navigate_settings(self) -> None:
        self.ctx.navigate.emit("settings", {})

    # ------------------------------------------------------------------
    # Меню действий
    # ------------------------------------------------------------------
    def _context_menu(self, pos: QPoint) -> None:
        index = self.table.indexAt(pos)
        if not index.isValid() or index.row() >= len(self._rows):
            return
        server = self._rows[index.row()]
        self._show_menu(server["id"], self.table.viewport().mapToGlobal(pos))

    def _show_menu(self, server_id: str, global_pos: QPoint) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        menu = QMenu(self)
        p = palette()
        linked = bool(server.get("linked"))
        installed = bool(server.get("wpp_installed"))

        def add(icon_name: str, text: str, callback, *, enabled: bool = True, danger: bool = False) -> None:
            action = QAction(icon(icon_name, p["danger"] if danger else p["muted"], 16), text, menu)
            action.setEnabled(enabled)
            action.triggered.connect(callback)
            menu.addAction(action)

        if installed:
            add("external", "Открыть панель", lambda: _open_panel(self, self.ctx, self.core.server(server_id) or server))
        add("edit", "Редактировать VPS…", lambda: self._edit_server(server_id))
        add("refresh", "Пересканировать", lambda: self._scan_server(server_id), enabled=linked)
        add("layers", "Карта сервера", lambda: self._open_map(server_id), enabled=bool(server.get("snapshot")))
        if installed and linked:
            add("download", "Сделать бэкап", lambda: self.start_backup(server_id, "Резервная копия из контекстного меню"))
        add("updates", "Обновить…", lambda: self.ctx.navigate.emit("updates", {"server_id": server_id}), enabled=installed and linked)
        add("server", "Управление сервером (SSH)…", lambda: self._open_server_admin(server_id, 0), enabled=linked)
        add("terminal", "Встроенная SSH-консоль…", lambda: self._open_server_admin(server_id, 4), enabled=linked)
        add("terminal", "Открыть системный терминал", lambda: self._open_terminal(server_id), enabled=linked)
        add("save", "Экспортировать конфиг", lambda: self._export_config(server_id))
        menu.addSeparator()
        if installed:
            add("install", "Переустановить…", lambda: self.ctx.navigate.emit("install", {"server_id": server_id, "reinstall": True}), enabled=linked)
        else:
            add("install", "Установить WPP", lambda: self.ctx.navigate.emit("install", {"server_id": server_id}), enabled=linked)
        if linked:
            add("unlink", "Отвязать (только здесь)", lambda: self._unlink(server_id), enabled=True)
        else:
            add("link", "Восстановить привязку", lambda: self._relink(server_id))
        menu.addSeparator()
        add("trash", "Удалить из списка", lambda: self._delete_local(server_id), danger=True)
        menu.exec(global_pos)

    # ------------------------------------------------------------------
    # Действия
    # ------------------------------------------------------------------
    def _open_server_admin(self, server_id: str, tab: int = 0) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        if not self.ensure_ssh_credentials(server_id):
            return
        dialog = ServerAdminDialog(self, self.ctx, server, initial_tab=tab)
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    def _scan_server(self, server_id: str) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        if not server.get("linked"):
            self.message("Сервер отвязан", "Сначала восстановите привязку, затем пересканируйте сервер.", tone="warn")
            return
        if not self.ensure_ssh_credentials(server_id):
            return
        state = {"drift": 0}

        def on_success(scan):
            drift = self.core.apply_scan(server_id, scan, import_data=False)
            state["drift"] = len(drift)
            if drift:
                self.toast(f"Сканирование завершено: обнаружено расхождений — {len(drift)}", "warn")
            else:
                self.toast("Сканирование завершено, расхождений нет", "success")

        dialog = OperationDialog(
            self, title=f"Диагностика · {server['name']}", icon_name="activity", tone="violet",
            description="Пересканирование сервера в режиме только чтения: WPP, службы, порты, домен, файрвол, место на диске и инвентаризация.",
            fn=lambda progress: self.core.scan_server(server_id, progress=lambda stage, line: progress(line)),
            success_text="Сканирование завершено. Данные карты сервера обновлены",
            on_success=on_success,
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        if state["drift"]:
            current = self.core.server(server_id)
            if current:
                map_dialog = ServerMapDialog(self, self.ctx, current)
                self._dialogs.append(map_dialog)
                try:
                    map_dialog.exec()
                finally:
                    if map_dialog in self._dialogs:
                        self._dialogs.remove(map_dialog)

    def _edit_server(self, server_id: str) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        dialog = EditServerDialog(self, server=server)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != EditServerDialog.DialogCode.Accepted:
                return
            values = dialog.values()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        try:
            self.core.update_server_record(server_id, **values)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось сохранить VPS", str(exc))
            return
        self.toast("Запись VPS обновлена", "success")
        self.on_show()

    def _open_map(self, server_id: str) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        dialog = ServerMapDialog(self, self.ctx, server)
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self.on_show()

    def _open_terminal(self, server_id: str) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        command = ["ssh", "-p", str(server.get("ssh_port", 22)), f"{server.get('ssh_user', 'root')}@{server['host']}"]
        try:
            if sys.platform.startswith("win"):
                subprocess.Popen(["cmd.exe", "/c", "start", "", "cmd.exe", "/k", " ".join(command)])
            elif sys.platform == "darwin":
                script = " ".join(shlex.quote(x) for x in command)
                subprocess.Popen(["osascript", "-e", f'tell application "Terminal" to do script "{script}"'])
            else:
                subprocess.Popen(command)
        except Exception as exc:  # noqa: BLE001
            self.message("Не удалось открыть терминал", f"Запустите вручную:\n\n{' '.join(command)}\n\n{exc}", tone="warn")

    def _export_config(self, server_id: str) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        # Экспортируем конфигурацию в том же формате, что и «Настройки → Экспорт»,
        # но только для одного сервера. Секреты в файл не включаются.
        full = self.core.db.export_config()
        payload = dict(full)
        payload["servers"] = [s for s in full["servers"] if s["id"] == server_id]
        payload["inventory"] = {server_id: full["inventory"].get(server_id, {})}
        payload["update_history"] = [h for h in full.get("update_history", []) if h.get("server_id") == server_id]
        payload["backups"] = []
        default = str(self.core.data_dir / f"{safe_filename(server['name'])}-wpp-config.json")
        path, _ = QFileDialog.getSaveFileName(self, "Экспортировать конфиг сервера", default, "JSON (*.json)")
        if not path:
            return
        try:
            Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            self.error("Не удалось экспортировать", str(exc))
            return
        self.core.log("Конфигурация сервера экспортирована", details=f"{Path(path).name}; секреты не включены", server=server)
        self.toast("Конфигурация экспортирована без секретов", "success")

    def _unlink(self, server_id: str) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        ok = self.confirm(
            "Отвязать VPS только здесь?",
            f"Сервер «{server['name']}» будет исключён из управления на этом компьютере. На самом VPS ничего не изменится: панель, пользователи и подписки продолжат работать.",
            confirm_text="Отвязать только здесь", tone="warn", icon_name="unlink",
            checkbox_text="Я понимаю, что ранее выданные ключи и подписки могут остаться активными на сервере.",
            details="Запись и история сохранятся. Привязку можно восстановить позже. Локальные копии секретов будут сохранены до удаления записи.",
        )
        if not ok:
            return
        try:
            self.core.unlink_server_local(server_id)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось отвязать сервер", str(exc))
            return
        self.toast("Сервер отвязан локально. На VPS ничего не изменялось", "warn")

    def _relink(self, server_id: str) -> None:
        try:
            self.core.relink_server_local(server_id)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось восстановить привязку", str(exc))
            return
        self.toast("Привязка восстановлена. Пересканируйте сервер для проверки доступности", "info")

    def _delete_local(self, server_id: str) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        ok = self.confirm(
            "Удалить VPS из списка?",
            f"Запись «{server['name']}» ({server['host']}) и её локальная инвентаризация будут удалены с этого компьютера. На сервере ничего не изменится. Сохранённые пароли и ключи для этого VPS будут удалены из защищённого хранилища; для повторного подключения их придётся ввести заново.",
            confirm_text="Удалить из списка", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что запись и локальные секреты будут удалены без возможности восстановления.",
            details="Резервные копии и журнал действий остаются. Если сервер нужен снова, используйте «Подключить существующий» — панель на VPS не пострадает.",
        )
        if not ok:
            return
        try:
            self.core.delete_server_local(server_id)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось удалить запись", str(exc))
            return
        self.toast("Сервер удалён из локального списка", "warn")

    def on_payload(self, payload) -> None:
        if not isinstance(payload, dict):
            return
        if payload.get("scan"):
            sid = payload["scan"]
            QTimer.singleShot(160, lambda: self._scan_server(sid))
        elif payload.get("map"):
            sid = payload["map"]
            QTimer.singleShot(160, lambda: self._open_map(sid))
        elif payload.get("query"):
            self.search.edit.setText(str(payload["query"]))
            QTimer.singleShot(60, self.on_show)
