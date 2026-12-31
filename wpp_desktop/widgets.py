"""Переиспользуемые виджеты интерфейса WPP Desktop Manager."""

from __future__ import annotations

import math
from typing import Iterable, Sequence

from PySide6.QtCore import QPoint, QRect, QSize, Qt, Signal, QTimer
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (
    QAbstractButton, QFrame, QGraphicsOpacityEffect, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QPlainTextEdit, QPushButton, QSizePolicy, QTableWidget, QVBoxLayout,
    QWidget, QLayout, QSpacerItem,
)

from .icons import icon, icon_label_pixmap
from .theme import palette, set_theme


def repolish(widget: QWidget) -> None:
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


def label(text: str = "", role: str = "", *, wrap: bool = False, align: Qt.AlignmentFlag | None = None) -> QLabel:
    widget = QLabel(text)
    if role:
        widget.setObjectName(role)
    widget.setWordWrap(wrap)
    if align is not None:
        widget.setAlignment(align)
    return widget


def button(text: str, *, icon_name: str | None = None, variant: str = "secondary", tooltip: str = "",
           height: int | None = None) -> QPushButton:
    widget = QPushButton(text)
    widget.setProperty("variant", variant)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_name:
        color = palette()["accent_ink"] if variant in ("primary",) else (
            "#FFFFFF" if variant == "danger" else (palette()["danger"] if variant == "dangerOutline" else (
                palette()["accent"] if variant in ("soft", "link") else palette()["muted"] if variant == "ghost" else palette()["text"]))
        )
        widget.setIcon(icon(icon_name, color, 16))
        widget.setIconSize(QSize(16, 16))
    if tooltip:
        widget.setToolTip(tooltip)
    if height:
        widget.setFixedHeight(height)
    return widget


def icon_button(icon_name: str, tooltip: str = "", *, variant: str = "icon") -> QPushButton:
    widget = QPushButton()
    widget.setProperty("variant", variant)
    widget.setIcon(icon(icon_name, palette()["muted"], 17))
    widget.setIconSize(QSize(17, 17))
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    widget.setFixedSize(32, 32)
    if tooltip:
        widget.setToolTip(tooltip)
    return widget


class Card(QFrame):
    def __init__(self, parent: QWidget | None = None, *, margins: tuple[int, int, int, int] = (18, 16, 18, 16),
                 spacing: int = 10, object_name: str = "card"):
        super().__init__(parent)
        self.setObjectName(object_name)
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(*margins)
        self.body.setSpacing(spacing)


class Badge(QLabel):
    def __init__(self, text: str, tone: str = "neutral", parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setObjectName("badge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.set_tone(tone)

    def set_tone(self, tone: str) -> None:
        self.setProperty("tone", tone)
        repolish(self)


class IconTile(QFrame):
    def __init__(self, icon_name: str, tone: str = "accent", size: int = 38, icon_size: int = 19, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("iconTile")
        self.setProperty("tone", tone)
        self.setFixedSize(size, size)
        colors = {
            "accent": palette()["accent"], "success": palette()["accent"], "violet": palette()["violet"],
            "blue": palette()["blue"], "warn": palette()["warn"], "danger": palette()["danger"],
            "neutral": palette()["muted"],
        }
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        ico = QLabel()
        ico.setPixmap(icon_label_pixmap(icon_name, colors.get(tone, palette()["accent"]), icon_size))
        ico.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(ico, 0, Qt.AlignmentFlag.AlignCenter)


class Banner(QFrame):
    def __init__(self, text: str = "", tone: str = "info", icon_name: str = "info", *, title: str = "",
                 wrap: bool = True, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("banner")
        self._tone = tone
        self.setProperty("tone", tone)
        outer = QHBoxLayout(self)
        outer.setContentsMargins(13, 10, 13, 10)
        outer.setSpacing(10)
        self.icon = QLabel()
        self.icon.setFixedSize(20, 20)
        self.icon.setAlignment(Qt.AlignmentFlag.AlignTop)
        outer.addWidget(self.icon, 0, Qt.AlignmentFlag.AlignTop)
        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        self.title_label = label(title, "h3")
        self.title_label.setVisible(bool(title))
        self.text_label = label(text, "muted", wrap=wrap)
        text_col.addWidget(self.title_label)
        text_col.addWidget(self.text_label)
        outer.addLayout(text_col, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(6)
        outer.addLayout(self.actions)
        self.set_tone(tone)

    def set_tone(self, tone: str) -> None:
        self._tone = tone
        self.setProperty("tone", tone)
        color = {
            "info": palette()["blue"], "warn": palette()["warn"], "danger": palette()["danger"],
            "success": palette()["accent"], "violet": palette()["violet"],
        }.get(tone, palette()["muted"])
        self.icon.setPixmap(icon_label_pixmap({
            "info": "info", "warn": "alert", "danger": "alert", "success": "check-circle", "violet": "sparkles",
        }.get(tone, "info"), color, 18))
        repolish(self)

    def set_text(self, text: str) -> None:
        self.text_label.setText(text)

    def set_title(self, title: str) -> None:
        self.title_label.setText(title)
        self.title_label.setVisible(bool(title))


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str = "", *, eyebrow: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(16)
        texts = QVBoxLayout()
        texts.setSpacing(3)
        if eyebrow:
            eyebrow_label = label(eyebrow.upper(), "kpiTitle")
            texts.addWidget(eyebrow_label)
        self.title_label = label(title, "h1")
        self.subtitle_label = label(subtitle, "muted", wrap=True)
        texts.addWidget(self.title_label)
        if subtitle:
            texts.addWidget(self.subtitle_label)
        outer.addLayout(texts, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        self.actions.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        outer.addLayout(self.actions)


class Sparkline(QWidget):
    def __init__(self, values: Sequence[float], color: str | None = None, parent: QWidget | None = None):
        super().__init__(parent)
        self.values = list(values) or [0, 1, 0.5, 1]
        self.color = color or palette()["accent"]
        self.setFixedSize(92, 34)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        values = self.values
        lo, hi = min(values), max(values)
        span = hi - lo or 1.0
        points = []
        for i, value in enumerate(values):
            x = 3 + i * (w - 6) / max(1, len(values) - 1)
            y = h - 5 - (value - lo) / span * (h - 10)
            points.append((x, y))
        path = QPainterPath()
        path.moveTo(points[0][0], points[0][1])
        for i in range(1, len(points)):
            px, py = points[i - 1]
            x, y = points[i]
            cx = (px + x) / 2
            path.cubicTo(cx, py, cx, y, x, y)
        fill = QPainterPath(path)
        fill.lineTo(w - 3, h - 2)
        fill.lineTo(3, h - 2)
        fill.closeSubpath()
        color = QColor(self.color)
        color.setAlpha(28)
        painter.fillPath(fill, color)
        painter.setPen(QPen(QColor(self.color), 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawPath(path)
        painter.end()


class StatCard(QFrame):
    def __init__(self, title: str, value: str, *, icon_name: str, tone: str = "accent", hint: str = "",
                 delta: str = "", delta_tone: str = "success", spark: Sequence[float] | None = None, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("statCard")
        self.setMinimumHeight(126)
        outer = QHBoxLayout(self)
        outer.setContentsMargins(17, 15, 16, 15)
        outer.setSpacing(12)
        outer.addWidget(IconTile(icon_name, tone, 40, 19), 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(title.upper(), "kpiTitle"))
        self.value_label = label(value, "kpiValue")
        col.addWidget(self.value_label)
        bottom = QHBoxLayout()
        bottom.setSpacing(7)
        self.delta_label = QLabel(delta)
        self.delta_label.setObjectName("badge")
        self.delta_label.setProperty("tone", delta_tone)
        self.delta_label.setVisible(bool(delta))
        bottom.addWidget(self.delta_label)
        self.hint_label = label(hint, "small")
        bottom.addWidget(self.hint_label)
        bottom.addStretch(1)
        col.addLayout(bottom)
        outer.addLayout(col, 1)
        if spark:
            outer.addWidget(Sparkline(spark, palette()[{"accent": "accent", "violet": "violet", "blue": "blue", "warn": "warn"}.get(tone, "accent")]), 0, Qt.AlignmentFlag.AlignBottom)


class ToggleSwitch(QAbstractButton):
    def __init__(self, parent: QWidget | None = None, *, checked: bool = False):
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(checked)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(42, 24)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        p = palette()
        track = QColor(p["accent"] if self.isChecked() else p["input_border"])
        if not self.isEnabled():
            track.setAlpha(100)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(track)
        painter.drawRoundedRect(0, 0, self.width(), self.height(), self.height() / 2, self.height() / 2)
        painter.setBrush(QColor("#FFFFFF" if self.isChecked() else p["muted"]))
        knob = self.height() - 6
        x = self.width() - knob - 3 if self.isChecked() else 3
        painter.drawEllipse(x, 3, knob, knob)
        painter.end()

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(42, 24)


class LiveLog(QPlainTextEdit):
    def __init__(self, parent: QWidget | None = None, *, min_height: int = 160, max_blocks: int = 2000):
        super().__init__(parent)
        self.setObjectName("log")
        self.setReadOnly(True)
        self.setMaximumBlockCount(max_blocks)
        self.setMinimumHeight(min_height)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setPlaceholderText("Живой журнал операции появится здесь…")

    def append_line(self, text: str) -> None:
        self.appendPlainText(text)
        bar = self.verticalScrollBar()
        bar.setValue(bar.maximum())

    def append_lines(self, lines: Iterable[str]) -> None:
        for line in lines:
            self.appendPlainText(line)

    def clear_log(self) -> None:
        self.clear()


class CollapsibleLog(QWidget):
    def __init__(self, title: str = "Живой журнал", *, min_height: int = 150, parent: QWidget | None = None):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(8)
        head = QHBoxLayout()
        head.setSpacing(8)
        self.dot = QLabel("●")
        self.dot.setStyleSheet(f"color: {palette()['accent']}; font-size: 10px;")
        head.addWidget(self.dot)
        self.title_label = label(title, "h3")
        head.addWidget(self.title_label)
        head.addStretch(1)
        self.toggle_button = button("Свернуть", icon_name="chevron-down", variant="ghost")
        self.toggle_button.clicked.connect(self.toggle)
        head.addWidget(self.toggle_button)
        outer.addLayout(head)
        self.log = LiveLog(min_height=min_height)
        outer.addWidget(self.log)
        self._collapsed = False

    def toggle(self) -> None:
        self._collapsed = not self._collapsed
        self.log.setVisible(not self._collapsed)
        self.toggle_button.setText("Развернуть" if self._collapsed else "Свернуть")

    def append_line(self, text: str) -> None:
        self.log.append_line(text)

    def clear_log(self) -> None:
        self.log.clear_log()


class StepIndicator(QWidget):
    def __init__(self, steps: Sequence[str], current: int = 0, parent: QWidget | None = None):
        super().__init__(parent)
        self.steps = list(steps)
        self.current = current
        self.setMinimumHeight(62)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_current(self, index: int) -> None:
        # current == len(steps) означает, что все шаги завершены.
        self.current = max(0, min(index, len(self.steps)))
        self.update()

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(600, 62)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        p = palette()
        count = len(self.steps)
        if not count:
            return
        margin = 28
        width = self.width() - margin * 2
        gap = width / max(1, count - 1) if count > 1 else 0
        cy = 17
        positions = [margin + i * gap for i in range(count)]
        # линии между шагами
        for i in range(count - 1):
            done = i < self.current
            painter.setPen(QPen(QColor(p["accent"] if done else p["border"]), 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawLine(int(positions[i] + 14), cy, int(positions[i + 1] - 14), cy)
        for i, x in enumerate(positions):
            done = i < self.current
            active = i == self.current
            if done or active:
                fill = QColor(p["accent"])
                pen = QPen(fill, 1)
                text_color = QColor(p["accent_ink"] if done or active else p["muted"])
            else:
                fill = QColor(p["card"])
                pen = QPen(QColor(p["border"]), 1.4)
                text_color = QColor(p["muted"])
            painter.setPen(pen)
            painter.setBrush(fill)
            painter.drawEllipse(int(x - 12), cy - 12, 24, 24)
            if active and not done:
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(p["accent_soft"]))
                painter.drawEllipse(int(x - 17), cy - 17, 34, 34)
                painter.setPen(pen)
                painter.setBrush(fill)
                painter.drawEllipse(int(x - 12), cy - 12, 24, 24)
            painter.setPen(text_color)
            font = QFont(self.font())
            font.setBold(True)
            font.setPointSize(9)
            painter.setFont(font)
            glyph = "OK" if done else str(i + 1)
            painter.drawText(QRect(int(x - 12), cy - 12, 24, 24), Qt.AlignmentFlag.AlignCenter, glyph)
            # подпись
            painter.setPen(QColor(p["text"] if active else p["muted"] if done else p["dim"]))
            font2 = QFont(self.font())
            font2.setPointSize(9)
            font2.setBold(active)
            painter.setFont(font2)
            if count > 1 and i == 0:
                label_rect = QRect(int(x - 12), cy + 19, int(gap + 14), 34)
                label_align = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop
            elif count > 1 and i == count - 1:
                label_rect = QRect(int(x - gap - 8), cy + 19, int(gap + 20), 34)
                label_align = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop
            else:
                label_rect = QRect(int(x - gap / 2 - 6), cy + 19, int(gap + 12 if count > 1 else 160), 34)
                label_align = Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop
            painter.drawText(label_rect, label_align | Qt.TextFlag.TextWordWrap, self.steps[i])
        painter.end()


class SearchField(QFrame):
    def __init__(self, placeholder: str = "Поиск…", parent: QWidget | None = None, *, width: int = 260):
        super().__init__(parent)
        self.setObjectName("cardAlt")
        self.setFixedHeight(38)
        self.setMinimumWidth(width)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(11, 0, 8, 0)
        layout.setSpacing(6)
        ico = QLabel()
        ico.setPixmap(icon_label_pixmap("search", palette()["muted"], 16))
        layout.addWidget(ico)
        self.edit = QLineEdit()
        self.edit.setPlaceholderText(placeholder)
        self.edit.setFrame(False)
        self.edit.setStyleSheet("QLineEdit { background: transparent; border: none; padding: 0; min-height: 20px; }")
        layout.addWidget(self.edit, 1)


class FlowLayout(QLayout):
    """Потоковый layout для чипсов и тегов (адаптация примера Qt)."""

    def __init__(self, parent: QWidget | None = None, margin: int = 0, h_spacing: int = 8, v_spacing: int = 8):
        super().__init__(parent)
        self._items: list = []
        self._h = h_spacing
        self._v = v_spacing
        self.setContentsMargins(margin, margin, margin, margin)

    def addItem(self, item) -> None:  # noqa: N802
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int):  # noqa: N802
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index: int):  # noqa: N802
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    def expandingDirections(self):  # noqa: N802
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:  # noqa: N802
        return True

    def heightForWidth(self, width: int) -> int:  # noqa: N802
        return self._do_layout(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect: QRect) -> None:  # noqa: N802
        super().setGeometry(rect)
        self._do_layout(rect, False)

    def sizeHint(self) -> QSize:  # noqa: N802
        return self.minimumSize()

    def minimumSize(self) -> QSize:  # noqa: N802
        size = QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        margins = self.contentsMargins()
        size += QSize(margins.left() + margins.right(), margins.top() + margins.bottom())
        return size

    def _do_layout(self, rect: QRect, test_only: bool) -> int:
        margins = self.contentsMargins()
        effective = rect.adjusted(margins.left(), margins.top(), -margins.right(), -margins.bottom())
        x, y = effective.x(), effective.y()
        line_height = 0
        for item in self._items:
            hint = item.sizeHint()
            next_x = x + hint.width() + self._h
            if next_x - self._h > effective.right() + 1 and line_height > 0:
                x = effective.x()
                y += line_height + self._v
                next_x = x + hint.width() + self._h
                line_height = 0
            if not test_only:
                item.setGeometry(QRect(QPoint(x, y), hint))
            x = next_x
            line_height = max(line_height, hint.height())
        return y + line_height - rect.y() + margins.bottom()


class EmptyState(QWidget):
    def __init__(self, icon_name: str, title: str, text: str = "", *, action_text: str = "", action_icon: str = "plus",
                 parent: QWidget | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(8)
        tile = IconTile(icon_name, "neutral", 54, 25)
        layout.addWidget(tile, 0, Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(label(title, "h3", align=Qt.AlignmentFlag.AlignCenter))
        if text:
            layout.addWidget(label(text, "muted", wrap=True, align=Qt.AlignmentFlag.AlignCenter))
        self.action = button(action_text, icon_name=action_icon, variant="secondary") if action_text else None
        if self.action:
            layout.addSpacing(4)
            layout.addWidget(self.action, 0, Qt.AlignmentFlag.AlignCenter)


class Divider(QFrame):
    def __init__(self, vertical: bool = False, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("vdivider" if vertical else "divider")


def setup_table(table: QTableWidget, headers: Sequence[str], *, stretch_col: int = 0, row_height: int = 46) -> None:
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(list(headers))
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(row_height)
    table.setShowGrid(False)
    table.setAlternatingRowColors(False)
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
    table.setHorizontalScrollMode(QTableWidget.ScrollMode.ScrollPerPixel)
    table.setVerticalScrollMode(QTableWidget.ScrollMode.ScrollPerPixel)
    table.horizontalHeader().setHighlightSections(False)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    table.horizontalHeader().setStretchLastSection(False)
    if 0 <= stretch_col < len(headers):
        table.horizontalHeader().setSectionResizeMode(stretch_col, QHeaderView.ResizeMode.Stretch)
    table.setCursor(Qt.CursorShape.PointingHandCursor)


def table_item(text: str = "", *, align: Qt.AlignmentFlag | None = None, color: str | None = None, bold: bool = False):
    from PySide6.QtWidgets import QTableWidgetItem
    item = QTableWidgetItem(text)
    if align is not None:
        item.setTextAlignment(int(align | Qt.AlignmentFlag.AlignVCenter))
    if color:
        item.setForeground(QColor(color))
    if bold:
        font = item.font()
        font.setBold(True)
        item.setFont(font)
    return item


def clear_layout(layout) -> None:
    while layout is not None and layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            # Сначала убираем со сцены, иначе до обработки DeferredDelete старый
            # виджет успевает отрисоваться поверх новых (ghost widgets).
            widget.hide()
            widget.setParent(None)
            widget.deleteLater()
        elif item.layout() is not None:
            clear_layout(item.layout())


def format_bytes_human(size: int | float) -> str:
    value = float(size or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if value < 1024 or unit == "ГБ":
            return f"{value:.0f} {unit}" if unit in ("Б", "КБ") else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} ГБ"


def format_traffic(gb: float | int | None) -> str:
    value = float(gb or 0)
    if value >= 1024:
        return f"{value / 1024:.2f} ТБ"
    if value >= 10:
        return f"{value:.1f} ГБ"
    return f"{value:.2f} ГБ"


def format_date_short(iso: str) -> str:
    from datetime import datetime
    if not iso:
        return "—"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        local = dt.astimezone()
        now = datetime.now(local.tzinfo)
        delta = now - local
        if 0 <= delta.total_seconds() < 60:
            return "только что"
        if 0 <= delta.total_seconds() < 3600:
            return f"{int(delta.total_seconds() // 60)} мин назад"
        if 0 <= delta.total_seconds() < 86400:
            return f"{int(delta.total_seconds() // 3600)} ч назад"
        if local.date() == now.date():
            return local.strftime("%H:%M")
        if local.year == now.year:
            return local.strftime("%d.%m, %H:%M")
        return local.strftime("%d.%m.%Y %H:%M")
    except Exception:
        return iso[:16].replace("T", " ")


def format_datetime_full(iso: str) -> str:
    if not iso:
        return "—"
    try:
        from datetime import datetime
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone()
        return dt.strftime("%d.%m.%Y · %H:%M:%S")
    except Exception:
        return iso
