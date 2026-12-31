"""Экран «Логи»: журнал действий, фильтры, поиск и экспорт."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from PySide6.QtCore import QDate, Qt, QTimer
from PySide6.QtWidgets import (
    QComboBox, QDateEdit, QFileDialog, QHBoxLayout, QHeaderView, QTableWidget, QVBoxLayout, QWidget,
)

from ..security import redact
from ..theme import palette
from ..widgets import (
    Badge, Card, EmptyState, PageHeader, SearchField, button, clear_layout, format_datetime_full,
    label, setup_table,
)
from .base import BasePage


TYPE_OPTIONS = [
    ("all", "Все типы"),
    ("scan", "Сканирование и диагностика"),
    ("backup", "Резервные копии"),
    ("lifecycle", "Установка / обновление / удаление"),
    ("users", "Пользователи и подписки"),
    ("protocols", "Протоколы"),
    ("connect", "Подключение и дрейф"),
    ("settings", "Настройки и доступы"),
    ("other", "Прочее"),
]

_TYPE_KEYWORDS = {
    "scan": ("сканир", "диагност", "проверк", "маршрут"),
    "backup": ("резервн", "бэкап"),
    "lifecycle": ("обновлен", "откат", "установк", "переустанов", "удален", "удалён", "удаление"),
    "users": ("пользовател", "подписк", "нод", "каскад"),
    "protocols": ("протокол",),
    "connect": ("подключ", "vps добавлен", "отвязан", "привязк", "дрейф", "синхронизир", "домен"),
    "settings": ("доступ", "настройк", "мастер-парол", "экспорт", "импорт", "релиз"),
}


def _log_type(action: str) -> str:
    low = action.lower()
    for code, words in _TYPE_KEYWORDS.items():
        if any(w in low for w in words):
            return code
    return "other"


class LogsPage(BasePage):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self._filtered: list[dict] = []
        self._build()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 20)
        root.setSpacing(12)
        header = PageHeader(
            "Журнал действий",
            "Аудит операций с VPS и панелями. Пароли, ключи и токены маскируются при записи и не попадают в экспорт.",
            eyebrow="АУДИТ",
        )
        csv_btn = button("Экспорт CSV", icon_name="download", variant="secondary")
        csv_btn.clicked.connect(lambda: self._export("csv"))
        header.actions.addWidget(csv_btn)
        json_btn = button("Экспорт JSON", icon_name="download", variant="primary")
        json_btn.clicked.connect(lambda: self._export("json"))
        header.actions.addWidget(json_btn)
        root.addWidget(header)

        # Фильтры
        filters = Card(margins=(14, 10, 14, 10), spacing=8)
        row1 = QHBoxLayout()
        row1.setSpacing(8)
        self.search = SearchField("Поиск по действию, VPS или деталям…", width=320)
        self.search.edit.textChanged.connect(self._apply_filters)
        row1.addWidget(self.search)
        self.server_combo = QComboBox()
        self.server_combo.setMinimumWidth(190)
        self.server_combo.currentIndexChanged.connect(self._apply_filters)
        row1.addWidget(self.server_combo)
        self.type_combo = QComboBox()
        self.type_combo.setMinimumWidth(210)
        for code, title in TYPE_OPTIONS:
            self.type_combo.addItem(title, code)
        self.type_combo.currentIndexChanged.connect(self._apply_filters)
        row1.addWidget(self.type_combo)
        self.result_combo = QComboBox()
        self.result_combo.addItem("Все результаты", "all")
        self.result_combo.addItem("Успешно", "ok")
        self.result_combo.addItem("Предупреждения", "warn")
        self.result_combo.addItem("Ошибки", "error")
        self.result_combo.currentIndexChanged.connect(self._apply_filters)
        row1.addWidget(self.result_combo)
        row1.addStretch(1)
        root.addWidget(filters)
        filters.body.addLayout(row1)
        row2 = QHBoxLayout()
        row2.setSpacing(8)
        row2.addWidget(label("Период:", "small"))
        self.date_from = QDateEdit()
        self.date_from.setCalendarPopup(True)
        self.date_from.setDisplayFormat("dd.MM.yyyy")
        self.date_from.setDate(QDate.currentDate().addDays(-30))
        self.date_from.dateChanged.connect(self._apply_filters)
        row2.addWidget(self.date_from)
        row2.addWidget(label("—", "small"))
        self.date_to = QDateEdit()
        self.date_to.setCalendarPopup(True)
        self.date_to.setDisplayFormat("dd.MM.yyyy")
        self.date_to.setDate(QDate.currentDate())
        self.date_to.dateChanged.connect(self._apply_filters)
        row2.addWidget(self.date_to)
        reset = button("Сбросить фильтры", icon_name="refresh", variant="ghost")
        reset.clicked.connect(self._reset_filters)
        row2.addWidget(reset)
        row2.addStretch(1)
        self.count_label = label("", "small")
        row2.addWidget(self.count_label)
        filters.body.addLayout(row2)

        # Таблица
        card = Card(margins=(6, 4, 6, 6), spacing=0)
        self.table = QTableWidget()
        setup_table(self.table, ["Время", "VPS", "Действие", "Результат", "Детали"], stretch_col=4, row_height=54)
        for col, w in ((0, 154), (1, 184), (2, 262), (3, 128)):
            self.table.setColumnWidth(col, w)
        card.body.addWidget(self.table)
        self.empty_holder = QVBoxLayout()
        card.body.addLayout(self.empty_holder)
        root.addWidget(card, 1)
        self.footer = label(
            "Автоочистка: журнал хранится 30 дней (настраивается в «Настройках»). Записи старше срока и сверх лимита удаляются при запуске. "
            "Детали маскируются по шаблонам password/token/secret/api_key/Authorization и ссылкам с токенами подписок.",
            "small", wrap=True,
        )
        root.addWidget(self.footer)

    # ------------------------------------------------------------------
    def on_show(self) -> None:
        # Обновить список серверов в фильтре, сохранив выбор
        current = self.server_combo.currentText() if self.server_combo.count() else "Все серверы"
        self.server_combo.blockSignals(True)
        self.server_combo.clear()
        self.server_combo.addItem("Все серверы", "")
        names = sorted({row.get("server_name", "") for row in self.core.db.logs(5000) if row.get("server_name")} |
                       {s["name"] for s in self.core.servers()})
        for name in names:
            self.server_combo.addItem(name, name)
        idx = self.server_combo.findText(current)
        self.server_combo.setCurrentIndex(max(0, idx))
        self.server_combo.blockSignals(False)
        self._apply_filters()

    def _reset_filters(self) -> None:
        for widget in (self.server_combo, self.type_combo, self.result_combo, self.date_from, self.date_to):
            widget.blockSignals(True)
        self.server_combo.setCurrentIndex(0)
        self.type_combo.setCurrentIndex(0)
        self.result_combo.setCurrentIndex(0)
        self.date_from.setDate(QDate.currentDate().addDays(-30))
        self.date_to.setDate(QDate.currentDate())
        for widget in (self.server_combo, self.type_combo, self.result_combo, self.date_from, self.date_to):
            widget.blockSignals(False)
        self.search.edit.blockSignals(True)
        self.search.edit.clear()
        self.search.edit.blockSignals(False)
        self._apply_filters()

    def _apply_filters(self, *args) -> None:
        if not hasattr(self, "table"):
            return
        logs = self.core.db.logs(5000)
        query = self.search.edit.text().strip().lower()
        server_name = self.server_combo.currentData() or ""
        type_code = self.type_combo.currentData() or "all"
        result_code = self.result_combo.currentData() or "all"
        qfrom = self.date_from.date()
        qto = self.date_to.date()
        filtered = []
        for row in logs:
            if server_name and row.get("server_name") != server_name:
                continue
            if type_code != "all" and _log_type(row.get("action", "")) != type_code:
                continue
            if result_code != "all" and row.get("result", "") != result_code:
                continue
            try:
                local = datetime.fromisoformat(row["ts"].replace("Z", "+00:00")).astimezone()
                if not (qfrom <= local.date() <= qto):
                    continue
            except Exception:
                pass
            if query:
                hay = " ".join(str(row.get(k, "")) for k in ("action", "details", "server_name", "result")).lower()
                if query not in hay:
                    continue
            filtered.append(row)
        self._filtered = filtered
        self.count_label.setText(f"Найдено: {len(filtered)} из {len(logs)}")
        clear_layout(self.empty_holder)
        self.table.setRowCount(len(filtered))
        if not filtered:
            self.table.setVisible(False)
            self.empty_holder.addWidget(EmptyState("logs", "Записей не найдено", "Измените период, сервер или тип действия. Сбросьте фильтры, чтобы увидеть весь журнал за 30 дней."))
            return
        self.table.setVisible(True)
        for row, item in enumerate(filtered):
            # Время
            time_widget = QWidget()
            tl = QVBoxLayout(time_widget)
            tl.setContentsMargins(6, 2, 2, 2); tl.setSpacing(0)
            full = format_datetime_full(item.get("ts", ""))
            parts = full.split(" · ")
            tl.addWidget(label(parts[0], "body"))
            if len(parts) > 1:
                tl.addWidget(label(parts[1], "small"))
            self.table.setCellWidget(row, 0, time_widget)
            # VPS
            vps = QWidget()
            vl = QVBoxLayout(vps)
            vl.setContentsMargins(6, 2, 4, 2); vl.setSpacing(0)
            name = item.get("server_name") or "Приложение"
            vl.addWidget(label(name, "body"))
            if item.get("server_name"):
                vl.addWidget(label(item.get("server_id", ""), "tiny"))
            self.table.setCellWidget(row, 1, vps)
            # Действие
            action = QWidget()
            al = QVBoxLayout(action)
            al.setContentsMargins(6, 2, 4, 2)
            al.addWidget(label(item.get("action", ""), "body"))
            self.table.setCellWidget(row, 2, action)
            # Результат
            res = QWidget()
            rl = QHBoxLayout(res)
            rl.setContentsMargins(4, 2, 4, 2)
            result = item.get("result", "ok")
            if result == "ok":
                rl.addWidget(Badge("Успешно", "success"))
            elif result == "warn":
                rl.addWidget(Badge("! Внимание", "warn"))
            else:
                rl.addWidget(Badge("Ошибка", "danger"))
            rl.addStretch(1)
            self.table.setCellWidget(row, 3, res)
            # Детали
            detail_widget = QWidget()
            dl = QVBoxLayout(detail_widget)
            dl.setContentsMargins(6, 2, 4, 2)
            details = item.get("details", "") or "—"
            detail_label = label(details if len(details) <= 150 else details[:147].rstrip() + "…", "small", wrap=True)
            detail_label.setToolTip(details)
            dl.addWidget(detail_label)
            self.table.setCellWidget(row, 4, detail_widget)

    # ------------------------------------------------------------------
    def _export(self, fmt: str) -> None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        default = str(Path.home() / f"wpp-desktop-logs-{stamp}.{fmt}")
        filter_text = "CSV (*.csv)" if fmt == "csv" else "JSON (*.json)"
        path, _ = QFileDialog.getSaveFileName(self, "Экспортировать журнал", default, filter_text)
        if not path:
            return
        try:
            rows = self._filtered
            if fmt == "csv":
                with open(path, "w", encoding="utf-8-sig", newline="") as handle:
                    writer = csv.writer(handle, delimiter=";")
                    writer.writerow(["Время (UTC)", "VPS", "Действие", "Результат", "Детали"])
                    for row in rows:
                        writer.writerow([row.get("ts", ""), row.get("server_name", "Приложение"), redact(row.get("action", "")), row.get("result", "ok"), redact(row.get("details", ""))])
            else:
                payload = {
                    "format": "wpp-desktop-logs", "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "count": len(rows),
                    "logs": [{k: redact(v) if isinstance(v, str) else v for k, v in row.items() if k != "id"} for row in rows],
                }
                Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            self.error("Не удалось экспортировать журнал", str(exc))
            return
        self.core.log("Журнал экспортирован", details=f"{Path(path).name} · формат {fmt.upper()} · записей: {len(rows)} · чувствительные данные замаскированы")
        self.toast(f"Журнал экспортирован: {Path(path).name}", "success")
        self.on_show()
