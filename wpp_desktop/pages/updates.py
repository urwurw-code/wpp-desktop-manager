"""Экран «Обновления»: версии, безопасное обновление/откат, история и резервные копии."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QTableWidget, QVBoxLayout, QWidget,
)

from ..config import update_command, update_workaround_command, version_key
from ..dialogs import ConfirmDialog, MessageDialog, OperationDialog
from ..theme import palette
from ..widgets import (
    Badge, Banner, Card, EmptyState, IconTile, PageHeader, button, clear_layout, format_date_short,
    format_datetime_full, format_bytes_human, icon_button, label, setup_table,
)
from .base import BasePage


class UpdatesPage(BasePage):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.current_server_id = ""
        self._populating = False
        self._release_worker = None
        self._build()

    # ------------------------------------------------------------------
    # Каркас
    # ------------------------------------------------------------------
    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 20)
        root.setSpacing(12)
        header = PageHeader(
            "Обновления и резервные копии",
            "Безопасный цикл: резервная копия → обновление или откат → проверка. Для действующих VPS бэкап обязателен.",
            eyebrow="ЖИЗНЕННЫЙ ЦИКЛ",
        )
        self.refresh_button = button("Проверить релизы", icon_name="refresh", variant="secondary")
        self.refresh_button.clicked.connect(self._refresh_releases)
        header.actions.addWidget(self.refresh_button)
        self.download_button = button("Скачать бэкап", icon_name="download", variant="primary")
        self.download_button.clicked.connect(self._download_backup_for_current)
        header.actions.addWidget(self.download_button)
        root.addWidget(header)
        self.banner_holder = QVBoxLayout()
        self.banner_holder.setSpacing(8)
        root.addLayout(self.banner_holder)

        self.content = QWidget()
        cl = QVBoxLayout(self.content)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(12)
        root.addWidget(self.content, 1)

        # Карточка обновления
        update_card = Card(margins=(18, 14, 18, 14), spacing=9)
        top = QHBoxLayout()
        top.setSpacing(9)
        top.addWidget(IconTile("updates", "accent", 36, 18))
        top.addWidget(label("Обновление панели", "h3"))
        self.server_combo = QComboBox()
        self.server_combo.setMinimumWidth(270)
        self.server_combo.currentIndexChanged.connect(self._server_changed)
        top.addWidget(self.server_combo)
        top.addStretch(1)
        self.release_status = label("", "small")
        top.addWidget(self.release_status)
        update_card.body.addLayout(top)
        info = QHBoxLayout()
        info.setSpacing(18)
        self.current_v_box = QVBoxLayout()
        self.current_v_box.setSpacing(1)
        self.current_v_box.addWidget(label("ТЕКУЩАЯ ВЕРСИЯ", "kpiTitle"))
        self.current_version_label = label("—", "h2")
        self.current_v_box.addWidget(self.current_version_label)
        info.addLayout(self.current_v_box)
        self.update_state_label = label("", "small", wrap=True)
        info.addWidget(self.update_state_label, 1)
        self.target_combo = QComboBox()
        self.target_combo.setMinimumWidth(190)
        self.target_combo.currentIndexChanged.connect(self._target_changed)
        info.addWidget(label("Цель:", "small"))
        info.addWidget(self.target_combo)
        self.action_button = button("Обновить", icon_name="updates", variant="primary")
        self.action_button.clicked.connect(self._run_selected_update)
        info.addWidget(self.action_button)
        update_card.body.addLayout(info)
        note_row = QHBoxLayout()
        note_row.setSpacing(8)
        note_row.addWidget(IconTile("shield", "accent", 26, 13))
        self.update_note = label(
            "Перед изменением автоматически создаётся резервная копия. Для действующего VPS без бэкапа операция не начнётся. "
            "Если обновление прервётся из-за заполненного /tmp, приложение предложит обходной путь из README через /var/tmp.",
            "small", wrap=True,
        )
        note_row.addWidget(self.update_note, 1)
        update_card.body.addLayout(note_row)
        cl.addWidget(update_card)

        # История и бэкапы
        split = QHBoxLayout()
        split.setSpacing(12)
        history_card = Card(margins=(14, 12, 14, 10), spacing=7)
        hh = QHBoxLayout()
        hh.setSpacing(8)
        hh.addWidget(IconTile("updates", "violet", 30, 15))
        hh.addWidget(label("История обновлений", "h3"))
        self.history_count = label("", "small")
        hh.addWidget(self.history_count)
        hh.addStretch(1)
        self.history_scope = label("все серверы", "small")
        hh.addWidget(self.history_scope)
        history_card.body.addLayout(hh)
        self.history_table = QTableWidget()
        setup_table(self.history_table, ["Дата", "Сервер", "Версии", "Тип", "Статус", ""], stretch_col=1, row_height=50)
        for col, w in ((0, 104), (2, 118), (3, 114), (4, 92), (5, 92)):
            self.history_table.setColumnWidth(col, w)
        self.history_table.setMinimumHeight(230)
        history_card.body.addWidget(self.history_table, 1)
        split.addWidget(history_card, 17)
        backups_card = Card(margins=(14, 12, 14, 10), spacing=7)
        bh = QHBoxLayout()
        bh.setSpacing(8)
        bh.addWidget(IconTile("download", "blue", 30, 15))
        bh.addWidget(label("Резервные копии", "h3"))
        self.backup_count = label("", "small")
        bh.addWidget(self.backup_count)
        bh.addStretch(1)
        self.backup_scope = label("локально", "small")
        bh.addWidget(self.backup_scope)
        backups_card.body.addLayout(bh)
        self.backups_table = QTableWidget()
        setup_table(self.backups_table, ["Дата", "Резервная копия", "Размер", ""], stretch_col=1, row_height=50)
        for col, w in ((0, 82), (2, 64), (3, 76)):
            self.backups_table.setColumnWidth(col, w)
        self.backups_table.setMinimumHeight(230)
        backups_card.body.addWidget(self.backups_table, 1)
        split.addWidget(backups_card, 9)
        cl.addLayout(split, 1)
        self.content.setVisible(False)

        # Пустое состояние
        self.empty_widget = QWidget()
        el = QVBoxLayout(self.empty_widget)
        el.setContentsMargins(0, 0, 0, 0)
        empty = EmptyState(
            "updates", "Нет панелей для обновления",
            "Установите WPP на новый VPS или подключите действующий сервер с установленной панелью — здесь появится история версий и резервные копии.",
        )
        el.addWidget(empty)
        row = QHBoxLayout()
        row.addStretch(1)
        install = button("Установить WPP", icon_name="install", variant="primary")
        install.clicked.connect(lambda: self.ctx.navigate.emit("install", {}))
        row.addWidget(install)
        connect_btn = button("Подключить существующий", icon_name="link", variant="secondary")
        connect_btn.clicked.connect(lambda: self.ctx.open_connect_wizard.emit({}))
        row.addWidget(connect_btn)
        row.addStretch(1)
        el.addLayout(row)
        el.addStretch(1)
        root.addWidget(self.empty_widget, 1)

    # ------------------------------------------------------------------
    # Обновление данных
    # ------------------------------------------------------------------
    def _installed(self) -> list[dict]:
        return [s for s in self.core.servers() if s.get("linked") and s.get("wpp_installed")]

    def current_server(self) -> dict | None:
        return self.core.server(self.current_server_id) if self.current_server_id else None

    def on_show(self) -> None:
        servers = self._installed()
        self._populating = True
        self.server_combo.blockSignals(True)
        self.server_combo.clear()
        for server in servers:
            self.server_combo.addItem(f"{server['name']} · {server.get('wpp_version') or '—'}", server["id"])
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
        self.content.setVisible(has)
        self.empty_widget.setVisible(not has)
        self.refresh_button.setEnabled(has)
        self.download_button.setEnabled(has)
        cache = self.core.cached_releases()
        fetched = cache.get("fetched_at")
        self.release_status.setText(("кэш сборки" if cache.get("builtin") or not fetched else "GitHub · " + str(fetched)[:16].replace("T", " ")))
        if not has:
            self.current_server_id = ""
            clear_layout(self.banner_holder)
            self._render_history()
            return
        self._refresh_server_ui()
        self._render_history()
        self._render_backups()

    def _server_changed(self, index: int) -> None:
        if self._populating or index < 0:
            return
        sid = self.server_combo.itemData(index)
        if not sid:
            return
        self.current_server_id = sid
        self._refresh_server_ui()
        self._render_history()
        self._render_backups()

    def _refresh_server_ui(self) -> None:
        server = self.current_server()
        if not server:
            return
        current = server.get("wpp_version") or ""
        self.current_version_label.setText(current or "—")
        self._render_banners(server)
        self._populate_targets(server)

    def _render_banners(self, server: dict) -> None:
        clear_layout(self.banner_holder)
        latest = self.core.latest_stable()
        current = server.get("wpp_version") or ""
        if current and latest and version_key(latest) > version_key(current):
            self.banner_holder.addWidget(Banner(
                f"Доступна версия {latest}. Текущая — {current}. Обновление начнётся только после вашего подтверждения и автоматического бэкапа.",
                "warn", title="Доступно обновление WPP", icon_name="updates",
            ))
        if server.get("tmp_free_mb") is not None and int(server.get("tmp_free_mb") or 0) < 256:
            b = Banner(
                f"В /tmp свободно {server.get('tmp_free_mb')} МБ, в /var/tmp — {server.get('vartmp_free_mb')} МБ. "
                "Обновление может прерваться; при ошибке приложение автоматически предложит обходной путь из README.",
                "warn", title="Заполнен /tmp", icon_name="hard-drive",
            )
            show = button("Обходной путь", icon_name="wrench", variant="secondary")
            show.clicked.connect(lambda: self._show_workaround(current or latest))
            b.actions.addWidget(show)
            self.banner_holder.addWidget(b)
        if server.get("management_mode") == "readonly":
            self.banner_holder.addWidget(Banner("Сервер в режиме «Только мониторинг»: обновление и откат недоступны. Переключите режим на «Управлять как есть».", "info", icon_name="eye"))
        if server.get("drift"):
            self.banner_holder.addWidget(Banner(
                f"Есть несинхронизированный дрейф ({len(server['drift'])}). Перед обновлением рекомендуется открыть карту сервера и синхронизировать данные.",
                "warn", icon_name="alert",
            ))

    def _populate_targets(self, server: dict) -> None:
        current = server.get("wpp_version") or ""
        cache = self.core.cached_releases()
        tags = []
        for rel in cache.get("releases", []):
            tag = rel.get("tag")
            if tag and tag != current and tag not in tags:
                tags.append(tag)
        latest = cache.get("latest") or self.core.latest_stable()
        if latest and latest != current and latest not in tags:
            tags.insert(0, latest)
        # версии из истории этого сервера (для отката)
        for row in self.core.db.update_history(server["id"]):
            for tag in (row.get("from_version"), row.get("to_version")):
                if tag and tag != current and tag not in tags:
                    tags.append(tag)
        def sort_key(tag):
            return (0 if version_key(tag) > version_key(current) else 1, -version_key(tag)[0], -version_key(tag)[1], -version_key(tag)[2])
        tags.sort(key=sort_key)
        self._populating = True
        self.target_combo.blockSignals(True)
        self.target_combo.clear()
        for tag in tags:
            direction = "обновление" if version_key(tag) > version_key(current) else "откат"
            self.target_combo.addItem(f"{tag} · {direction}", tag)
        idx = self.target_combo.findData(latest) if latest != current else 0
        self.target_combo.setCurrentIndex(max(0, idx) if self.target_combo.count() else -1)
        self.target_combo.blockSignals(False)
        self._populating = False
        self._target_changed()

    def _target_changed(self, *args) -> None:
        server = self.current_server()
        if not server:
            return
        current = server.get("wpp_version") or ""
        target = self.target_combo.currentData()
        if not target:
            self.action_button.setEnabled(False)
            self.action_button.setText("Выберите версию")
            self.update_state_label.setText("Нет доступных версий для изменения.")
            return
        is_newer = version_key(target) > version_key(current)
        prefix = "Обновить" if is_newer else "Откатить"
        self.action_button.setText(f"{prefix} до {target}")
        can = server.get("management_mode") != "readonly" and server.get("linked")
        self.action_button.setEnabled(bool(can))
        self.action_button.setProperty("variant", "primary" if is_newer else "dangerOutline")
        from ..widgets import repolish
        repolish(self.action_button)
        if is_newer:
            self.update_state_label.setText(
                f"Текущая {current or '—'} → целевая {target}. Будет создан бэкап, затем выполнена команда "
                f"{update_command(target) if target.startswith('v') else 'web-panel-proxy-update'}."
            )
        else:
            self.update_state_label.setText(
                f"Откат: {current or '—'} → {target}. Штатный updater поддерживает переход на более старую опубликованную версию; "
                "перед откатом также создаётся резервная копия."
            )
        if not can:
            self.action_button.setToolTip("Сервер в режиме «Только мониторинг» или отвязан локально")
        else:
            self.action_button.setToolTip("")

    def _refresh_releases(self) -> None:
        if self._release_worker is not None:
            return
        self.refresh_button.setEnabled(False)
        self.refresh_button.setText("Загружаем…")
        self.release_status.setText("Запрос к GitHub Releases…")
        from ..workers import FunctionWorker
        worker = FunctionWorker(lambda progress: self.core.fetch_releases())
        self._release_worker = worker
        worker.succeeded.connect(self._releases_loaded)
        worker.failed.connect(self._releases_failed)
        worker.finished.connect(self._releases_done)
        worker.start()

    def _releases_loaded(self, result: dict) -> None:
        if result.get("error"):
            self.release_status.setText("GitHub недоступен — используется кэш")
            self.toast("GitHub недоступен. Показан кэш опубликованных версий", "warn")
        else:
            self.release_status.setText("GitHub · " + str(self.core.cached_releases().get("fetched_at", ""))[:16].replace("T", " "))
            self.toast(f"Загружено версий: {len(result.get('releases', []))}", "success")
        self._refresh_server_ui()

    def _releases_failed(self, message: str, code: str, extra: dict) -> None:
        self.release_status.setText("Не удалось проверить релизы")
        self.toast(message, "warn")

    def _releases_done(self) -> None:
        if self._release_worker is not None:
            self._release_worker.deleteLater()
            self._release_worker = None
        self.refresh_button.setEnabled(bool(self.current_server_id))
        self.refresh_button.setText("Проверить релизы")

    # ------------------------------------------------------------------
    # Обновление / откат
    # ------------------------------------------------------------------
    def _show_workaround(self, tag: str) -> None:
        try:
            command = update_workaround_command(tag)
        except Exception:
            command = update_workaround_command(self.core.latest_stable())
        self.message(
            "Обходной путь при заполненном /tmp",
            "Скачайте update.sh в /var/tmp и запустите его от root — обновление сразу начнётся новым скриптом, который размещает рабочие файлы и снимок в /var/tmp. На этом разделе должно быть свободное место.",
            tone="info", icon_name="wrench", details=command, primary_text="Понятно",
        )

    def _run_selected_update(self) -> None:
        server = self.current_server()
        target = self.target_combo.currentData() if hasattr(self, "target_combo") else None
        if server and target:
            self._run_update(server["id"], target)

    def _run_update(self, server_id: str, target: str, *, via_workaround: bool = False,
                    backup_first: bool = True, confirmed: bool = False, specific_kind: str | None = None) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        if not server.get("linked"):
            self.message("Сервер отвязан", "Сначала восстановите привязку.", tone="warn")
            return
        if server.get("management_mode") == "readonly":
            self.message("Только мониторинг", "Обновление и откат запрещены в режиме «Только мониторинг».", tone="warn", icon_name="eye")
            return
        if not self.ensure_ssh_credentials(server_id):
            return
        current = server.get("wpp_version") or ""
        kind = specific_kind or ("rollback" if current and version_key(target) < version_key(current) else "update")
        if not confirmed:
            is_rollback = kind == "rollback"
            ok = self.confirm(
                "Откатить WPP до " + target + "?" if is_rollback else "Обновить WPP до " + target + "?",
                (
                    f"Сервер «{server['name']}»: {current or '—'} → {target}. "
                    + ("Будет выполнен откат через штатный updater. " if is_rollback else "Будет выполнено обновление через штатный updater. ")
                    + "Панель будет кратковременно недоступна, активные подключения могут перезапуститься. "
                    + ("Перед изменением автоматически создаётся резервная копия; без неё операция не начнётся." if backup_first else "Резервная копия уже создана перед предыдущей попыткой.")
                ),
                confirm_text="Откатить" if is_rollback else "Обновить",
                tone="danger" if is_rollback else "warn", icon_name="alert",
                checkbox_text=("Я понимаю, что выполняется откат на более старую версию; настройки совместимых подключений сохранятся, несовместимые могут быть приостановлены.")
                if is_rollback else "Я понимаю, что панель будет кратковременно недоступна. Перед изменением будет создан бэкап.",
                details=(
                    f"Команда: {update_workaround_command(target) if via_workaround else update_command(target)}.\n"
                    "Для действующих VPS изменение без бэкапа и подтверждения запрещено."
                ),
            )
            if not ok:
                return
        def job(progress):
            return self.core.update_panel(
                server_id, target, kind=kind, progress=progress, via_workaround=via_workaround,
                backup_first=backup_first,
            )
        dialog = OperationDialog(
            self, title=("Откат WPP" if kind == "rollback" else "Обновление WPP") + f" · {server['name']}",
            icon_name="undo" if kind == "rollback" else "updates", tone="violet",
            description=f"{current or '—'} → {target}. " + (
                "Обходной путь через /var/tmp: рабочие файлы и снимок размещаются в /var/tmp." if via_workaround else
                "Сначала резервная копия, затем штатная команда обновления и проверка результата."
            ),
            fn=job, success_text=f"WPP на сервере «{server['name']}» теперь {target}",
            on_success=lambda result: self.toast.emit(f"Версия WPP изменена: {result.get('from_version') or '—'} → {result.get('to_version')}", "success"),
            on_fix=lambda: self._run_update(server_id, target, via_workaround=True, backup_first=False, confirmed=True, specific_kind=kind),
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        self.on_show()

    # ------------------------------------------------------------------
    # История
    # ------------------------------------------------------------------
    def _render_history(self) -> None:
        if not hasattr(self, "history_table"):
            return
        rows = self.core.db.update_history()
        current_scope = "все серверы"
        self.history_count.setText(f"{len(rows)} записей")
        self.history_scope.setText(current_scope)
        self.history_table.setRowCount(len(rows))
        for row, item in enumerate(rows):
            self.history_table.setCellWidget(row, 0, self._plain(format_date_short(item.get("created_at", "")), item.get("created_at", "")))
            self.history_table.setCellWidget(row, 1, self._two(item.get("server_name") or "—", item.get("details", "")[:34]))
            versions = f"{item.get('from_version') or '—'} → {item.get('to_version') or '—'}"
            self.history_table.setCellWidget(row, 2, self._plain(versions, bold=True))
            kind_map = {"install": "Установка", "reinstall": "Переустановка", "update": "Обновление", "rollback": "Откат", "uninstall": "Удаление"}
            self.history_table.setCellWidget(row, 3, self._cell_widget(Badge(kind_map.get(item.get("kind"), item.get("kind", "—")), "violet" if item.get("kind") == "rollback" else "neutral")))
            status = item.get("status")
            self.history_table.setCellWidget(row, 4, self._cell_widget(Badge("Готово", "success") if status == "done" else Badge("Ошибка", "danger")))
            actions = QWidget()
            al = QHBoxLayout(actions)
            al.setContentsMargins(2, 2, 2, 2)
            al.setSpacing(4)
            target = item.get("from_version") or ""
            server = self.core.server(item.get("server_id", ""))
            can_rollback = bool(
                status == "done" and target and server and server.get("linked") and server.get("wpp_installed")
                and server.get("management_mode") != "readonly"
                and version_key(target) < version_key(server.get("wpp_version") or "")
            )
            if can_rollback:
                rb = button("Откатить", icon_name="undo", variant="dangerOutline")
                rb.setFixedHeight(30)
                rb.setStyleSheet("QPushButton { min-height: 28px; max-height: 30px; padding: 0 9px; font-size: 11px; }")
                rb.clicked.connect(lambda checked=False, sid=server["id"], t=target, srv=server: self._rollback_to(sid, t, srv))
                al.addWidget(rb)
            else:
                al.addWidget(label("—", "small"))
            self.history_table.setCellWidget(row, 5, actions)

    def _rollback_to(self, server_id: str, target: str, server: dict) -> None:
        self._run_update(server_id, target, confirmed=False, specific_kind="rollback")

    def _render_backups(self) -> None:
        if not hasattr(self, "backups_table"):
            return
        rows = self.core.db.backups()
        self.backup_count.setText(f"{len(rows)} шт.")
        self.backups_table.setRowCount(len(rows))
        kind_map = {"manual": "Вручную", "pre_update": "Перед обновлением", "pre_reinstall": "Перед переустановкой", "pre_uninstall": "Перед удалением"}
        for row, item in enumerate(rows):
            self.backups_table.setCellWidget(row, 0, self._plain(format_date_short(item.get("created_at", "")), format_datetime_full(item.get("created_at", ""))))
            holder = QWidget()
            hl = QVBoxLayout(holder)
            hl.setContentsMargins(6, 2, 4, 2)
            hl.setSpacing(1)
            hl.addWidget(label(item.get("server_name") or "—", "body"))
            sub = label(kind_map.get(item.get("kind"), item.get("kind", "—")) + " · " + format_date_short(item.get("created_at", "")), "small")
            hl.addWidget(sub)
            holder.setToolTip(item.get("path", ""))
            self.backups_table.setCellWidget(row, 1, holder)
            self.backups_table.setCellWidget(row, 2, self._plain(format_bytes_human(item.get("size", 0))))
            actions = QWidget()
            al = QHBoxLayout(actions)
            al.setContentsMargins(2, 2, 2, 2)
            al.setSpacing(0)
            export_btn = icon_button("download", "Экспортировать резервную копию в выбранное место")
            export_btn.clicked.connect(lambda checked=False, b=item: self._export_backup(b))
            folder_btn = icon_button("folder", "Открыть папку с резервными копиями")
            folder_btn.clicked.connect(lambda checked=False, b=item: self._open_backup_folder(b))
            al.addWidget(export_btn)
            al.addWidget(folder_btn)
            self.backups_table.setCellWidget(row, 3, actions)

    @staticmethod
    def _cell_widget(widget: QWidget) -> QWidget:
        holder = QWidget()
        lay = QHBoxLayout(holder)
        lay.setContentsMargins(4, 2, 4, 2)
        lay.addWidget(widget)
        lay.addStretch(1)
        return holder

    @staticmethod
    def _plain(text: str, tooltip: str = "", bold: bool = False) -> QWidget:
        holder = QWidget()
        lay = QVBoxLayout(holder)
        lay.setContentsMargins(6, 2, 4, 2)
        lay.addWidget(label(text, "body"))
        if bold:
            holder.setToolTip(tooltip or text)
        elif tooltip and tooltip != text:
            holder.setToolTip(tooltip)
        return holder

    @staticmethod
    def _two(top: str, bottom: str = "") -> QWidget:
        holder = QWidget()
        lay = QVBoxLayout(holder)
        lay.setContentsMargins(6, 2, 4, 2)
        lay.setSpacing(1)
        top_label = label(top, "body")
        top_label.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        lay.addWidget(top_label)
        if bottom:
            title = bottom if len(bottom) <= 42 else bottom[:39].rstrip() + "…"
            bottom_label = label(title, "small")
            lay.addWidget(bottom_label)
            holder.setToolTip(bottom)
        return holder

    # ------------------------------------------------------------------
    # Бэкапы
    # ------------------------------------------------------------------
    def _download_backup_for_current(self) -> None:
        server = self.current_server()
        if server:
            self._create_and_download(server["id"])

    def _create_and_download(self, server_id: str) -> None:
        server = self.core.server(server_id)
        if not server:
            return
        if not self.ensure_ssh_credentials(server_id):
            return
        state = {"backup": None}
        dialog = OperationDialog(
            self, title=f"Резервная копия · {server['name']}", icon_name="download", tone="blue",
            description="Создание резервной копии настроек WPP на сервере и сохранение её в локальное хранилище приложения. Архив содержит секреты панели — храните его в защищённом месте.",
            fn=lambda progress: self.core.create_backup(server_id, progress, note="Резервная копия, скачанная пользователем"),
            success_text="Резервная копия создана. Можно экспортировать её в выбранное место",
            on_success=lambda result: state.__setitem__("backup", result),
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        if state["backup"]:
            self._export_backup(state["backup"], offer=True)
        self.on_show()

    def _export_backup(self, backup: dict, *, offer: bool = False) -> None:
        default = str(Path.home() / "Downloads" / Path(backup.get("path", "wpp-backup")).name)
        path, _ = QFileDialog.getSaveFileName(self, "Экспортировать резервную копию", default, "Архив (*.zip *.tar.gz);;Все файлы (*)")
        if not path:
            return
        try:
            saved = self.core.export_backup(backup["id"], path)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось экспортировать резервную копию", str(exc))
            return
        self.toast(f"Резервная копия сохранена: {Path(saved).name}", "success")

    def _open_backup_folder(self, backup: dict) -> None:
        folder = Path(backup.get("path", "")).parent
        if not folder.exists():
            self.message("Папка не найдена", "Файл резервной копии или его папка отсутствуют на диске.", tone="warn")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    # ------------------------------------------------------------------
    # Навигация
    # ------------------------------------------------------------------
    def on_payload(self, payload) -> None:
        if isinstance(payload, dict) and payload.get("server_id"):
            self.current_server_id = payload["server_id"]
            QTimer.singleShot(120, self.on_show)
