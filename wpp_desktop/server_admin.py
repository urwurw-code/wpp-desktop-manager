# -*- coding: utf-8 -*-
"""Диалог администрирования VPS по SSH: службы, журналы, файлы, файрвол, консоль."""

from __future__ import annotations

import posixpath
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QComboBox, QDialog, QFileDialog, QHBoxLayout,
    QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPlainTextEdit,
    QSpinBox, QSplitter, QTabWidget, QTableWidget, QTableWidgetItem, QVBoxLayout,
    QWidget,
)

from .dialogs import ConfirmDialog, MessageDialog
from .security import redact
from .ssh_admin import SERVER_FILE_ROOTS, normalize_server_path, AdminArgumentError
from .widgets import Banner, IconTile, button, label, setup_table
from .workers import FunctionWorker


class ServerAdminDialog(QDialog):
    """Локальное окно администрирования одного VPS. Все действия идут по SSH."""

    def __init__(self, parent: QWidget | None, ctx, server: dict, *, initial_tab: int = 0):
        super().__init__(parent)
        self.ctx = ctx
        self.core = ctx.core
        self.server = dict(server)
        self.server_id = str(server["id"])
        self.readonly = str(server.get("management_mode", "manage")) == "readonly"
        self._services: list[dict] = []
        self._services_loaded = False
        self._files_loaded = False
        self._firewall_loaded = False
        self._logs_loaded = False
        self._current_dir = SERVER_FILE_ROOTS[0]
        self._current_file_path = ""
        self._file_editable = False
        self._console_worker: FunctionWorker | None = None
        self.setWindowTitle("Управление сервером")
        self.setModal(True)
        self.resize(1040, 760)
        self.setMinimumSize(880, 640)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 20, 22, 18)
        outer.setSpacing(10)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("server", "blue", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Управление сервером", "h2"))
        col.addWidget(label(
            f"{server.get('name', '')} · SSH {server.get('ssh_user', 'root')}@{server.get('host', '')}:{server.get('ssh_port', 22)}. "
            "Действия выполняются по SSH; вывод команд маскирует пароли и токены.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        if self.readonly:
            outer.addWidget(Banner(
                "Режим «Только мониторинг»: просмотр служб, журналов, файлов и файрвола доступен, "
                "но изменение данных и SSH-консоль отключены.",
                "warn", icon_name="eye",
            ))
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._build_services_tab(), "Службы")
        self.tabs.addTab(self._build_logs_tab(), "Журналы")
        self.tabs.addTab(self._build_files_tab(), "Файлы")
        self.tabs.addTab(self._build_firewall_tab(), "Файрвол")
        self.tabs.addTab(self._build_console_tab(), "SSH-консоль")
        self.tabs.setCurrentIndex(max(0, min(initial_tab, self.tabs.count() - 1)))
        self.tabs.currentChanged.connect(self._tab_changed)
        outer.addWidget(self.tabs, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        close = button("Закрыть", variant="secondary")
        close.clicked.connect(self.accept)
        row.addWidget(close)
        outer.addLayout(row)
        self._load_tab(self.tabs.currentIndex())
        self.tabs.currentChanged.connect(lambda _: self._refresh_console_controls())

    # ------------------------------------------------------------------
    # Общие помощники
    # ------------------------------------------------------------------
    def _busy(self, fn):
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            return fn()
        finally:
            QApplication.restoreOverrideCursor()

    def _error(self, title: str, exc: Exception) -> None:
        MessageDialog(self, title, str(exc), tone="danger", icon_name="alert").exec()

    def _status_color(self, widget: QLabel, text: str, tone: str = "") -> None:
        widget.setText(text)
        widget.setVisible(bool(text))

    def _selected_unit(self) -> str:
        rows = self.services_table.selectionModel().selectedRows() if self.services_table.selectionModel() else []
        if not rows:
            return ""
        item = self.services_table.item(rows[0].row(), 0)
        return str(item.data(Qt.ItemDataRole.UserRole) or "") if item else ""

    # ------------------------------------------------------------------
    # Службы
    # ------------------------------------------------------------------
    def _build_services_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        bar = QHBoxLayout()
        self.service_search = QLineEdit()
        self.service_search.setPlaceholderText("Поиск службы по имени или описанию")
        self.service_search.setClearButtonEnabled(True)
        self.service_search.textChanged.connect(self._filter_services)
        bar.addWidget(self.service_search, 1)
        refresh = button("Обновить", icon_name="refresh")
        refresh.clicked.connect(self._refresh_services)
        bar.addWidget(refresh)
        lay.addLayout(bar)
        self.services_table = QTableWidget()
        setup_table(self.services_table, ["Служба", "Состояние", "Описание"], stretch_col=2, row_height=34)
        self.services_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.services_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.services_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        lay.addWidget(self.services_table, 1)
        self.services_status = label("", "small")
        lay.addWidget(self.services_status)
        actions = QHBoxLayout()
        actions.addStretch(1)
        self.service_start = button("Запустить", variant="secondary")
        self.service_restart = button("Перезапустить", variant="primary")
        self.service_stop = button("Остановить", variant="dangerOutline")
        self.service_start.clicked.connect(lambda: self._service_action("start"))
        self.service_restart.clicked.connect(lambda: self._service_action("restart"))
        self.service_stop.clicked.connect(lambda: self._service_action("stop"))
        for widget in (self.service_start, self.service_restart, self.service_stop):
            widget.setEnabled(not self.readonly)
            actions.addWidget(widget)
        lay.addLayout(actions)
        return tab

    def _refresh_services(self) -> None:
        try:
            services = self._busy(lambda: self.core.server_services(self.server_id))
        except Exception as exc:  # noqa: BLE001
            self._status_color(self.services_status, "Не удалось получить службы: " + str(exc)[:240])
            return
        self._services = services
        self._services_loaded = True
        selected = self._selected_unit()
        self.services_table.setRowCount(len(services))
        for row, item in enumerate(services):
            unit = QTableWidgetItem(str(item.get("unit", "")))
            unit.setData(Qt.ItemDataRole.UserRole, str(item.get("unit", "")))
            self.services_table.setItem(row, 0, unit)
            self.services_table.setItem(row, 1, QTableWidgetItem(
                f"{item.get('active', '')} / {item.get('sub', '')}".strip(" /") or "—"
            ))
            self.services_table.setItem(row, 2, QTableWidgetItem(str(item.get("description", ""))))
        self._populate_log_units()
        self._filter_services(self.service_search.text())
        if selected:
            for row in range(self.services_table.rowCount()):
                if self.services_table.item(row, 0).data(Qt.ItemDataRole.UserRole) == selected:
                    self.services_table.selectRow(row)
                    break
        self._status_color(self.services_status, f"Служб: {len(services)}. Показаны все службы systemd.")
        if not services:
            self._status_color(self.services_status, "Службы не найдены или SSH вернул пустой список.")

    def _filter_services(self, query: str) -> None:
        needle = (query or "").strip().lower()
        for row in range(self.services_table.rowCount()):
            text = " ".join(
                self.services_table.item(row, column).text() if self.services_table.item(row, column) else ""
                for column in range(3)
            ).lower()
            self.services_table.setRowHidden(row, bool(needle) and needle not in text)

    def _service_action(self, action: str) -> None:
        if self.readonly:
            return
        unit = self._selected_unit()
        if not unit:
            MessageDialog(self, "Служба не выбрана", "Выберите службу в таблице.", tone="warn", icon_name="info").exec()
            return
        verb = {"start": "запустить", "stop": "остановить", "restart": "перезапустить"}.get(action, action)
        if not ConfirmDialog(
            self, f"Служба {unit}", f"{verb.capitalize()} службу {unit}?",
            confirm_text=verb.capitalize(), tone="warn", icon_name="server",
            details="Команда выполняется через systemctl на VPS. Запуск/остановка может кратковременно прервать доступ пользователей WPP.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        try:
            result = self._busy(lambda: self.core.server_service_action(self.server_id, unit, action))
        except Exception as exc:  # noqa: BLE001
            self._error("Не удалось выполнить действие со службой", exc)
            return
        self._status_color(self.services_status, f"{unit}: {verb} · состояние: {result.get('state') or '—'}")
        self._refresh_services()

    # ------------------------------------------------------------------
    # Журналы
    # ------------------------------------------------------------------
    def _build_logs_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        bar = QHBoxLayout()
        self.log_unit = QComboBox()
        self.log_unit.setEditable(True)
        self.log_unit.setMinimumWidth(280)
        bar.addWidget(label("Служба", "small"))
        bar.addWidget(self.log_unit)
        bar.addWidget(label("Строк", "small"))
        self.log_lines = QSpinBox()
        self.log_lines.setRange(10, 2000)
        self.log_lines.setValue(200)
        self.log_lines.setSingleStep(50)
        bar.addWidget(self.log_lines)
        refresh = button("Обновить", icon_name="refresh")
        refresh.clicked.connect(self._refresh_logs)
        bar.addWidget(refresh)
        copy = button("Скопировать", icon_name="copy")
        copy.clicked.connect(lambda: QApplication.clipboard().setText(self.logs_view.toPlainText()))
        bar.addWidget(copy)
        bar.addStretch(1)
        lay.addLayout(bar)
        self.logs_view = QPlainTextEdit()
        self.logs_view.setReadOnly(True)
        self.logs_view.setObjectName("code")
        self.logs_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        self.logs_view.setFont(font)
        lay.addWidget(self.logs_view, 1)
        self.logs_status = label("", "small")
        lay.addWidget(self.logs_status)
        self._populate_log_units()
        return tab

    def _populate_log_units(self) -> None:
        if not hasattr(self, "log_unit"):
            return
        current = self.log_unit.currentText()
        self.log_unit.blockSignals(True)
        self.log_unit.clear()
        self.log_unit.addItem("Все журналы", "")
        for item in self._services:
            self.log_unit.addItem(str(item.get("unit", "")), str(item.get("unit", "")))
        if current:
            index = self.log_unit.findText(current)
            if index >= 0:
                self.log_unit.setCurrentIndex(index)
        self.log_unit.blockSignals(False)

    def _refresh_logs(self) -> None:
        unit = self.log_unit.currentText().strip()
        if unit == "Все журналы":
            unit = ""
        if unit and not unit.endswith(".service"):
            self._status_color(self.logs_status, "Имя службы должно заканчиваться на .service")
            return
        try:
            output = self._busy(lambda: self.core.server_service_logs(self.server_id, unit, self.log_lines.value()))
        except Exception as exc:  # noqa: BLE001
            self._status_color(self.logs_status, "Не удалось прочитать журнал: " + str(exc)[:240])
            return
        self.logs_view.setPlainText(output)
        self._status_color(self.logs_status, f"Журнал: {unit or 'все службы'} · строк: {len(output.splitlines())}")

    # ------------------------------------------------------------------
    # Файлы
    # ------------------------------------------------------------------
    def _build_files_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "Файлы конфигурации могут содержать секреты. Содержимое не записывается в журнал. "
            "При сохранении создаётся резервная копия .bak-…, службы автоматически не перезапускаются.",
            "info", icon_name="shield",
        ))
        bar = QHBoxLayout()
        self.file_root = QComboBox()
        for root in SERVER_FILE_ROOTS:
            self.file_root.addItem(root, root)
        self.file_root.currentIndexChanged.connect(self._root_changed)
        bar.addWidget(label("Каталог", "small"))
        bar.addWidget(self.file_root)
        self.file_path = QLineEdit(self._current_dir)
        self.file_path.returnPressed.connect(self._go_file_path)
        bar.addWidget(self.file_path, 1)
        go = button("Перейти", icon_name="folder")
        go.clicked.connect(self._go_file_path)
        bar.addWidget(go)
        up = button("Вверх", icon_name="up")
        up.clicked.connect(self._file_up)
        bar.addWidget(up)
        lay.addLayout(bar)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        left = QWidget()
        left_lay = QVBoxLayout(left)
        left_lay.setContentsMargins(0, 0, 0, 0)
        left_lay.setSpacing(6)
        self.file_list = QListWidget()
        self.file_list.setAlternatingRowColors(True)
        self.file_list.itemDoubleClicked.connect(self._file_item_activated)
        self.file_list.itemSelectionChanged.connect(self._file_selection_changed)
        left_lay.addWidget(self.file_list, 1)
        self.files_hint = label("Двойной клик: войти в каталог или открыть файл.", "small", wrap=True)
        left_lay.addWidget(self.files_hint)
        splitter.addWidget(left)
        right = QWidget()
        right_lay = QVBoxLayout(right)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(6)
        self.file_info = label("Файл не выбран", "small", wrap=True)
        right_lay.addWidget(self.file_info)
        self.file_editor = QPlainTextEdit()
        self.file_editor.setObjectName("code")
        self.file_editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.file_editor.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.file_editor.setEnabled(False)
        right_lay.addWidget(self.file_editor, 1)
        buttons = QHBoxLayout()
        self.file_save = button("Сохранить", icon_name="check", variant="primary")
        self.file_save.clicked.connect(self._save_file)
        self.file_download = button("Скачать…", icon_name="download")
        self.file_download.clicked.connect(self._download_file)
        self.file_upload = button("Загрузить…", icon_name="upload")
        self.file_upload.clicked.connect(self._upload_file)
        for widget in (self.file_save, self.file_download, self.file_upload):
            buttons.addWidget(widget)
        buttons.addStretch(1)
        right_lay.addLayout(buttons)
        splitter.addWidget(right)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([360, 560])
        lay.addWidget(splitter, 1)
        self.files_status = label("", "small")
        lay.addWidget(self.files_status)
        self.file_save.setEnabled(False)
        self.file_download.setEnabled(False)
        self.file_upload.setEnabled(not self.readonly)
        return tab

    def _root_changed(self) -> None:
        root = str(self.file_root.currentData() or SERVER_FILE_ROOTS[0])
        self._current_dir = root
        self.file_path.setText(root)
        self._refresh_files()

    def _go_file_path(self) -> None:
        path = self.file_path.text().strip()
        try:
            path = normalize_server_path(path)
        except AdminArgumentError as exc:
            self._status_color(self.files_status, str(exc))
            return
        self._current_dir = path
        self.file_path.setText(path)
        self._refresh_files()

    def _file_up(self) -> None:
        parent = posixpath.dirname(self._current_dir.rstrip("/"))
        if not parent or parent == "/":
            self._status_color(self.files_status, "Выше корня подняться нельзя")
            return
        try:
            parent = normalize_server_path(parent)
        except AdminArgumentError as exc:
            self._status_color(self.files_status, str(exc))
            return
        self._current_dir = parent
        self.file_path.setText(parent)
        self._refresh_files()

    def _refresh_files(self) -> None:
        try:
            result = self._busy(lambda: self.core.server_list_directory(self.server_id, self._current_dir))
        except Exception as exc:  # noqa: BLE001
            self._status_color(self.files_status, "Не удалось прочитать каталог: " + str(exc)[:240])
            return
        self._files_loaded = True
        self._current_dir = str(result.get("path", self._current_dir))
        self.file_path.setText(self._current_dir)
        self.file_list.clear()
        for item in result.get("entries", []):
            name = str(item.get("name", ""))
            is_dir = bool(item.get("is_dir"))
            suffix = "/" if is_dir else ""
            entry = QListWidgetItem(name + suffix)
            entry.setData(Qt.ItemDataRole.UserRole, {"name": name, "is_dir": is_dir})
            if not is_dir:
                size = int(item.get("size") or 0)
                entry.setToolTip(f"{size} байт")
            self.file_list.addItem(entry)
        self._status_color(self.files_status, f"{self._current_dir} · элементов: {self.file_list.count()}")

    def _file_item_activated(self, item: QListWidgetItem) -> None:
        data = item.data(Qt.ItemDataRole.UserRole) or {}
        name = str(data.get("name", ""))
        path = posixpath.join(self._current_dir, name)
        if data.get("is_dir"):
            self._current_dir = path
            self.file_path.setText(path)
            self._refresh_files()
        else:
            self._open_file(path)

    def _file_selection_changed(self) -> None:
        item = self.file_list.currentItem()
        if not item:
            return
        data = item.data(Qt.ItemDataRole.UserRole) or {}
        name = str(data.get("name", ""))
        path = posixpath.join(self._current_dir, name)
        if data.get("is_dir"):
            self.file_info.setText(f"Каталог: {path}")
            self.file_editor.setPlainText("")
            self.file_editor.setEnabled(False)
            self._current_file_path = ""
            self._file_editable = False
            self.file_save.setEnabled(False)
            self.file_download.setEnabled(False)
        else:
            self.file_info.setText(f"Файл: {path}")
            self.file_download.setEnabled(True)

    def _open_file(self, path: str) -> None:
        try:
            raw = self._busy(lambda: self.core.server_read_file(self.server_id, path))
        except Exception as exc:  # noqa: BLE001
            self._status_color(self.files_status, "Не удалось открыть файл: " + str(exc)[:240])
            return
        self._current_file_path = path
        self.file_info.setText(f"Файл: {path} · {len(raw)} байт")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self._file_editable = False
            self.file_editor.setPlainText(
                "Файл не является текстом в UTF-8. Просмотр и редактирование недоступны; "
                "его можно скачать кнопкой «Скачать…»."
            )
            self.file_editor.setEnabled(False)
            self.file_save.setEnabled(False)
            self.file_download.setEnabled(True)
            self._status_color(self.files_status, "Бинарный файл: доступно только скачивание")
            return
        self._file_editable = True
        self.file_editor.setPlainText(text)
        self.file_editor.setEnabled(not self.readonly)
        self.file_save.setEnabled(not self.readonly)
        self.file_download.setEnabled(True)

    def _save_file(self) -> None:
        if self.readonly or not self._current_file_path or not self._file_editable:
            return
        path = self._current_file_path
        if not ConfirmDialog(
            self, "Сохранить файл на сервере?",
            f"Файл {path} будет перезаписан. Перед записью приложение создаст резервную копию .bak-….",
            confirm_text="Сохранить", tone="warn", icon_name="save",
            checkbox_text="Я понимаю, что изменение конфигурации может повлиять на работу WPP и сервера.",
            details="Службы автоматически не перезапускаются. Примените изменения вручную на вкладке «Службы» или через SSH-консоль.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        content = self.file_editor.toPlainText().encode("utf-8")
        try:
            result = self._busy(lambda: self.core.server_write_file(self.server_id, path, content))
        except Exception as exc:  # noqa: BLE001
            self._error("Не удалось сохранить файл", exc)
            return
        backup = result.get("backup") or ""
        self._status_color(self.files_status, "Файл сохранён" + (f" · резервная копия: {Path(backup).name}" if backup else " · файл создан заново"))
        self._refresh_files()
        self._open_file(path)

    def _download_file(self) -> None:
        item = self.file_list.currentItem()
        data = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not data or data.get("is_dir"):
            self._status_color(self.files_status, "Выберите файл для скачивания")
            return
        path = posixpath.join(self._current_dir, str(data.get("name", "")))
        target, _ = QFileDialog.getSaveFileName(
            self, "Скачать файл с VPS",
            str(self.core.data_dir / str(data.get("name", "file"))),
        )
        if not target:
            return
        try:
            raw = self._busy(lambda: self.core.server_read_file(self.server_id, path))
            Path(target).write_bytes(raw)
        except Exception as exc:  # noqa: BLE001
            self._error("Не удалось скачать файл", exc)
            return
        self._status_color(self.files_status, f"Файл скачан: {target} ({len(raw)} байт)")

    def _upload_file(self) -> None:
        if self.readonly:
            return
        source, _ = QFileDialog.getOpenFileName(self, "Загрузить файл на VPS")
        if not source:
            return
        default = posixpath.join(self._current_dir, Path(source).name)
        target, ok = QInputDialog.getText(self, "Куда загрузить файл?", "Путь на сервере:", text=default)
        if not ok or not target.strip():
            return
        try:
            content = Path(source).read_bytes()
        except OSError as exc:
            self._error("Не удалось прочитать локальный файл", exc)
            return
        if not ConfirmDialog(
            self, "Загрузить файл на VPS?",
            f"Файл {Path(source).name} будет записан в {target.strip()}. Существующий файл будет заменён; перед записью создаётся резервная копия .bak-….",
            confirm_text="Загрузить", tone="warn", icon_name="upload",
            checkbox_text="Я понимаю, что файл может изменить конфигурацию сервера.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        try:
            self._busy(lambda: self.core.server_write_file(self.server_id, target.strip(), content))
        except Exception as exc:  # noqa: BLE001
            self._error("Не удалось загрузить файл", exc)
            return
        parent = posixpath.dirname(normalize_server_path(target.strip()))
        self._current_dir = parent
        self.file_path.setText(parent)
        self._refresh_files()
        self._status_color(self.files_status, f"Файл загружен: {target.strip()}")

    # ------------------------------------------------------------------
    # Файрвол
    # ------------------------------------------------------------------
    def _build_firewall_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "Показывается состояние ufw. WPP сам управляет правилами для выбранных протоколов; "
            "ручные изменения могут быть перезаписаны панелью. Не закрывайте порт SSH.",
            "info", icon_name="firewall",
        ))
        bar = QHBoxLayout()
        refresh = button("Обновить", icon_name="refresh")
        refresh.clicked.connect(self._refresh_firewall)
        bar.addWidget(refresh)
        bar.addStretch(1)
        lay.addLayout(bar)
        self.firewall_view = QPlainTextEdit()
        self.firewall_view.setReadOnly(True)
        self.firewall_view.setObjectName("code")
        self.firewall_view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        lay.addWidget(self.firewall_view, 1)
        actions = QHBoxLayout()
        actions.addWidget(label("Порт", "small"))
        self.firewall_port = QSpinBox()
        self.firewall_port.setRange(1, 65535)
        self.firewall_port.setValue(443)
        actions.addWidget(self.firewall_port)
        self.firewall_proto = QComboBox()
        self.firewall_proto.addItem("TCP", "tcp")
        self.firewall_proto.addItem("UDP", "udp")
        actions.addWidget(self.firewall_proto)
        self.firewall_open = button("Открыть порт", variant="primary")
        self.firewall_open.clicked.connect(lambda: self._firewall_action("allow"))
        self.firewall_close = button("Закрыть порт", variant="dangerOutline")
        self.firewall_close.clicked.connect(lambda: self._firewall_action("delete"))
        self.firewall_open.setEnabled(not self.readonly)
        self.firewall_close.setEnabled(not self.readonly)
        actions.addWidget(self.firewall_open)
        actions.addWidget(self.firewall_close)
        actions.addStretch(1)
        lay.addLayout(actions)
        self.firewall_status = label("", "small")
        lay.addWidget(self.firewall_status)
        return tab

    def _refresh_firewall(self) -> None:
        try:
            output = self._busy(lambda: self.core.server_firewall_status(self.server_id))
        except Exception as exc:  # noqa: BLE001
            self._status_color(self.firewall_status, "Не удалось прочитать файрвол: " + str(exc)[:240])
            return
        self._firewall_loaded = True
        self.firewall_view.setPlainText(output)
        self._status_color(self.firewall_status, "Состояние файрвола обновлено")

    def _firewall_action(self, action: str) -> None:
        if self.readonly:
            return
        port = int(self.firewall_port.value())
        proto = str(self.firewall_proto.currentData() or "tcp")
        verb = "открыть" if action == "allow" else "удалить правило для"
        if not ConfirmDialog(
            self, "Изменить файрвол VPS?",
            f"UFW: {verb} порт {port}/{proto}?",
            confirm_text="Применить", tone="warn" if action == "allow" else "danger", icon_name="firewall",
            checkbox_text="Я понимаю, что изменение файрвола может повлиять на доступ к серверу и VPN.",
            details="Порт SSH закрыть нельзя. Если у VPS есть облачный файрвол, правило нужно добавить и там.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        try:
            result = self._busy(lambda: self.core.server_firewall_action(self.server_id, action, port, proto))
        except Exception as exc:  # noqa: BLE001
            self._error("Не удалось изменить файрвол", exc)
            return
        self._status_color(self.firewall_status, str(result.get("output", "")).strip() or "Готово")
        self._refresh_firewall()

    # ------------------------------------------------------------------
    # SSH-консоль
    # ------------------------------------------------------------------
    def _build_console_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "Команды выполняются с правами SSH-пользователя на VPS и могут изменить или удалить данные. "
            "Вывод маскирует пароли/токены, но сама команда не записывается в журнал. "
            "Интерактивные программы, запрашивающие ввод, здесь не поддерживаются.",
            "warn", icon_name="terminal",
        ))
        self.console_view = QPlainTextEdit()
        self.console_view.setReadOnly(True)
        self.console_view.setObjectName("code")
        self.console_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.console_view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.console_view.setPlaceholderText("Здесь появится вывод SSH-консоли.")
        lay.addWidget(self.console_view, 1)
        bar = QHBoxLayout()
        self.console_input = QLineEdit()
        self.console_input.setPlaceholderText("Введите команду на VPS и нажмите Enter")
        self.console_input.setClearButtonEnabled(True)
        self.console_input.returnPressed.connect(self._run_console)
        bar.addWidget(self.console_input, 1)
        self.console_run = button("Выполнить", icon_name="terminal", variant="primary")
        self.console_run.clicked.connect(self._run_console)
        bar.addWidget(self.console_run)
        clear = button("Очистить", icon_name="trash", variant="secondary")
        clear.clicked.connect(self.console_view.clear)
        bar.addWidget(clear)
        lay.addLayout(bar)
        self.console_status = label("", "small")
        lay.addWidget(self.console_status)
        self._refresh_console_controls()
        return tab

    def _refresh_console_controls(self) -> None:
        if not hasattr(self, "console_input"):
            return
        can = not self.readonly and self._console_worker is None
        self.console_input.setEnabled(can)
        self.console_run.setEnabled(can)
        if self.readonly:
            self.console_status.setText("SSH-консоль отключена в режиме «Только мониторинг».")
        elif self._console_worker is None:
            self.console_status.setText("")

    def _console_progress(self, event) -> None:
        if isinstance(event, dict):
            text = str(event.get("text", ""))
        else:
            text = str(event)
        for line in text.splitlines() or [""]:
            self.console_view.appendPlainText(line)

    def _run_console(self) -> None:
        if self.readonly or self._console_worker is not None:
            return
        command = self.console_input.text().strip()
        if not command:
            return
        self.console_input.clear()
        self.console_view.appendPlainText("$ " + redact(command))
        self.console_input.setEnabled(False)
        self.console_run.setEnabled(False)
        self.console_status.setText("Выполняется…")
        worker = FunctionWorker(
            lambda progress: self.core.ssh_console(self.server_id, command, progress=progress),
        )
        worker.progress.connect(self._console_progress)
        worker.succeeded.connect(self._console_done)
        worker.failed.connect(self._console_failed)
        worker.finished.connect(self._console_thread_finished)
        self._console_worker = worker
        worker.start()

    def _console_done(self, result) -> None:
        if isinstance(result, dict) and not result.get("ok"):
            code = result.get("code")
            error = str(result.get("error") or "")
            self.console_view.appendPlainText(f"[код {code}] {error}".rstrip())
            self.console_status.setText(f"Команда завершилась с кодом {code}")
        else:
            self.console_status.setText("Готово")
        self.console_view.verticalScrollBar().setValue(self.console_view.verticalScrollBar().maximum())

    def _console_failed(self, message: str, code: str, extra: dict) -> None:
        self.console_view.appendPlainText("[ошибка] " + str(message))
        self.console_status.setText("Команда не выполнена")

    def _console_thread_finished(self) -> None:
        worker = self._console_worker
        self._console_worker = None
        if worker is not None:
            worker.deleteLater()
        self._refresh_console_controls()
        self.console_input.setFocus()

    # ------------------------------------------------------------------
    # Вкладки и закрытие
    # ------------------------------------------------------------------
    def _tab_changed(self, index: int) -> None:
        self._load_tab(index)

    def _load_tab(self, index: int) -> None:
        if index == 0:
            if not self._services_loaded:
                self._refresh_services()
        elif index == 1:
            if not self._services_loaded:
                self._refresh_services()
            if not self._logs_loaded:
                self._logs_loaded = True
                self._refresh_logs()
        elif index == 2:
            if not self._files_loaded:
                self._refresh_files()
        elif index == 3:
            if not self._firewall_loaded:
                self._firewall_loaded = True
                self._refresh_firewall()

    def reject(self) -> None:
        if self._console_worker is not None and self._console_worker.isRunning():
            self.console_status.setText("Дождитесь завершения команды в SSH-консоли")
            self._refresh_console_controls()
            return
        super().reject()

    def accept(self) -> None:
        if self._console_worker is not None and self._console_worker.isRunning():
            self.console_status.setText("Дождитесь завершения команды в SSH-консоли")
            self._refresh_console_controls()
            return
        super().accept()

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._console_worker is not None and self._console_worker.isRunning():
            event.ignore()
            MessageDialog(
                self, "Команда ещё выполняется",
                "Дождитесь завершения команды в SSH-консоли или закройте её после завершения.",
                tone="warn", icon_name="terminal",
            ).exec()
            return
        super().closeEvent(event)
