"""Экран «AI-ассистент»: чат, история, план действий и безопасное выполнение инструментов."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPlainTextEdit, QScrollArea,
    QSizePolicy, QTextEdit, QVBoxLayout, QWidget,
)

from ..dialogs import ConfirmDialog, MessageDialog, OperationDialog
from ..icons import icon
from ..servermap import _open_panel
from ..theme import palette
from ..widgets import (
    Badge, Banner, Card, FlowLayout, IconTile, PageHeader, button, clear_layout,
    format_date_short, icon_button, label,
)
from ..workers import FunctionWorker
from .base import BasePage


QUICK_COMMANDS = [
    "Установить панель",
    "Настроить VLESS REALITY",
    "Создать пользователя",
    "Проверить диагностику",
    "Обновить панель",
    "Сделать бэкап",
]


class ChatInput(QTextEdit):
    submit = Signal()

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self.submit.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class AssistantPage(BasePage):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.current_plan: dict | None = None
        self._plan_running = False
        self._plan_error: tuple[int, str] | None = None
        self._llm_pending = False
        self._step_worker: FunctionWorker | None = None
        self._llm_worker: FunctionWorker | None = None
        self._step_index = -1
        self._typing_row: QWidget | None = None
        self._chat_loaded = False
        self._build()
        self.on_show()

    # ------------------------------------------------------------------
    # Построение
    # ------------------------------------------------------------------
    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 20)
        root.setSpacing(12)
        header = PageHeader(
            "AI-ассистент",
            "Опишите задачу обычными словами: ассистент покажет план, выполнит безопасные шаги и запросит подтверждение перед опасными.",
            eyebrow="ИИ-ПОМОЩНИК",
        )
        self.provider_badge = Badge("Локальный планировщик", "success")
        header.actions.addWidget(self.provider_badge)
        clear_btn = icon_button("trash", "Очистить историю чата")
        clear_btn.clicked.connect(self._clear_chat)
        header.actions.addWidget(clear_btn)
        root.addWidget(header)

        body = QHBoxLayout()
        body.setSpacing(12)

        # Левая колонка: история запросов
        left_card = Card(margins=(14, 12, 14, 12), spacing=8)
        left_card.setFixedWidth(214)
        lh = QHBoxLayout(); lh.setSpacing(8)
        lh.addWidget(IconTile("clock", "neutral", 28, 14))
        lh.addWidget(label("История запросов", "h3"))
        left_card.body.addLayout(lh)
        left_card.body.addWidget(label("Нажмите на запрос, чтобы вставить его в поле ввода.", "small", wrap=True))
        self.history_list = QListWidget()
        self.history_list.setWordWrap(True)
        self.history_list.setSpacing(2)
        self.history_list.itemClicked.connect(self._history_clicked)
        left_card.body.addWidget(self.history_list, 1)
        how = QFrame()
        how.setObjectName("cardAlt")
        hl = QVBoxLayout(how); hl.setContentsMargins(11, 10, 11, 10); hl.setSpacing(5)
        hl.addWidget(label("Как это работает", "body"))
        for i, text in enumerate(("Опишите задачу", "Проверьте план справа", "Подтвердите выполнение"), start=1):
            row = QHBoxLayout(); row.setSpacing(6)
            num = QLabel(str(i)); num.setFixedSize(18, 18); num.setAlignment(Qt.AlignmentFlag.AlignCenter)
            num.setStyleSheet(f"background: {palette()['accent_soft']}; color: {palette()['accent']}; border-radius: 9px; font-size: 10px; font-weight: 700;")
            row.addWidget(num, 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(label(text, "small", wrap=True), 1)
            hl.addLayout(row)
        left_card.body.addWidget(how)
        body.addWidget(left_card)

        # Центр: чат
        chat_card = QFrame()
        chat_card.setObjectName("card")
        cl = QVBoxLayout(chat_card)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(0)
        chat_head = QHBoxLayout()
        chat_head.setContentsMargins(16, 12, 16, 8)
        chat_head.setSpacing(8)
        chat_head.addWidget(IconTile("sparkles", "violet", 30, 15))
        chat_head.addWidget(label("Диалог", "h3"))
        self.chat_state = label("", "small")
        chat_head.addWidget(self.chat_state)
        chat_head.addStretch(1)
        cl.addLayout(chat_head)
        self.chat_scroll = QScrollArea()
        self.chat_scroll.setWidgetResizable(True)
        self.chat_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.chat_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.chat_container = QWidget()
        self.chat_layout = QVBoxLayout(self.chat_container)
        self.chat_layout.setContentsMargins(14, 4, 14, 8)
        self.chat_layout.setSpacing(10)
        self.chat_layout.addStretch(1)
        self.chat_scroll.setWidget(self.chat_container)
        cl.addWidget(self.chat_scroll, 1)
        # Поле ввода и чипсы
        input_area = QFrame()
        input_area.setObjectName("cardAlt")
        input_area.setStyleSheet(f"QFrame#cardAlt {{ border-radius: 0px; border-left: none; border-right: none; border-bottom: none; border-top: 1px solid {palette()['border_soft']}; background: {palette()['card_alt']}; }}")
        ia = QVBoxLayout(input_area)
        ia.setContentsMargins(14, 9, 14, 11)
        ia.setSpacing(8)
        chips = FlowLayout(margin=0, h_spacing=6, v_spacing=6)
        for text in QUICK_COMMANDS:
            chip = button(text, variant="chip")
            chip.setMinimumHeight(30)
            chip.clicked.connect(lambda checked=False, t=text: self._send_text(t))
            chips.addWidget(chip)
        chip_holder = QWidget()
        chip_holder.setLayout(chips)
        ia.addWidget(chip_holder)
        input_row = QHBoxLayout()
        input_row.setSpacing(8)
        self.input = ChatInput()
        self.input.setPlaceholderText("Например: «Проверь, не сломалось ли что-то на сервере» или «Почему не работает AmneziaWG?»")
        self.input.setFixedHeight(66)
        self.input.submit.connect(self._send)
        input_row.addWidget(self.input, 1)
        self.send_button = button("Отправить", icon_name="send", variant="primary")
        self.send_button.setFixedHeight(44)
        self.send_button.clicked.connect(self._send)
        input_row.addWidget(self.send_button, 0, Qt.AlignmentFlag.AlignBottom)
        ia.addLayout(input_row)
        ia.addWidget(label("Ctrl+Enter — отправить. Ассистент не выполняет деструктивные действия без вашего подтверждения.", "small"))
        cl.addWidget(input_area)
        body.addWidget(chat_card, 1)

        # Правая колонка: план
        self.plan_card = Card(margins=(15, 12, 15, 12), spacing=8)
        self.plan_card.setFixedWidth(334)
        ph = QHBoxLayout(); ph.setSpacing(8)
        ph.addWidget(IconTile("layers", "blue", 30, 15))
        ph.addWidget(label("План действий", "h3"))
        ph.addStretch(1)
        self.plan_state_badge = Badge("Нет плана", "neutral")
        ph.addWidget(self.plan_state_badge)
        self.plan_card.body.addLayout(ph)
        self.plan_title = label("", "h3", wrap=True)
        self.plan_title.setVisible(False)
        self.plan_card.body.addWidget(self.plan_title)
        self.plan_reply = label("", "muted", wrap=True)
        self.plan_reply.setVisible(False)
        self.plan_card.body.addWidget(self.plan_reply)
        self.plan_warning = Banner("", "warn")
        self.plan_warning.setVisible(False)
        self.plan_card.body.addWidget(self.plan_warning)
        self.plan_scroll = QScrollArea()
        self.plan_scroll.setWidgetResizable(True)
        self.plan_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.plan_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.plan_steps_container = QWidget()
        self.plan_steps_layout = QVBoxLayout(self.plan_steps_container)
        self.plan_steps_layout.setContentsMargins(0, 0, 4, 0)
        self.plan_steps_layout.setSpacing(7)
        self.plan_scroll.setWidget(self.plan_steps_container)
        self.plan_card.body.addWidget(self.plan_scroll, 1)
        self.plan_status = label("", "small", wrap=True)
        self.plan_card.body.addWidget(self.plan_status)
        self.plan_buttons = QHBoxLayout()
        self.plan_buttons.setSpacing(6)
        self.plan_reset_button = button("Сбросить", variant="ghost")
        self.plan_reset_button.clicked.connect(self._reset_plan)
        self.plan_buttons.addWidget(self.plan_reset_button)
        self.plan_confirm_button = button("Выполнить план", icon_name="play", variant="primary")
        self.plan_confirm_button.clicked.connect(lambda: self._execute_plan())
        self.plan_buttons.addWidget(self.plan_confirm_button, 1)
        self.plan_card.body.addLayout(self.plan_buttons)
        self.plan_fix_button = button("Применить исправление", icon_name="wrench", variant="primary")
        self.plan_fix_button.clicked.connect(self._apply_plan_fix)
        self.plan_fix_button.setVisible(False)
        self.plan_card.body.addWidget(self.plan_fix_button)
        body.addWidget(self.plan_card)
        root.addLayout(body, 1)
        self._render_plan()

    # ------------------------------------------------------------------
    # Загрузка и отображение чата
    # ------------------------------------------------------------------
    def on_show(self) -> None:
        self._update_provider_badge()
        if not self._chat_loaded:
            self._load_chat()

    def _on_data_changed(self, topic: str) -> None:
        # Не перерисовываем чат из-за каждой записи в журнал.
        if topic in ("settings", "servers"):
            self._update_provider_badge()
            if topic == "servers":
                self._refresh_history_list()

    def _update_provider_badge(self) -> None:
        provider = self.core.setting("ai_provider", "off")
        if provider == "openai":
            self.provider_badge.setText("OpenAI-совместимый API")
            self.provider_badge.set_tone("violet")
        elif provider == "ollama":
            self.provider_badge.setText("Ollama · локальная модель")
            self.provider_badge.set_tone("info")
        else:
            self.provider_badge.setText("Локальный планировщик")
            self.provider_badge.set_tone("success")

    def _load_chat(self) -> None:
        self._chat_loaded = True
        messages = self.core.db.assistant_messages(120)
        if not messages:
            welcome = (
                "Здравствуйте! Я AI-ассистент WPP Desktop Manager.\n\n"
                "Опишите задачу обычными словами — я составлю план и выполню его после вашего подтверждения. "
                "Перед удалением, обновлением или откатом сначала создаётся резервная копия.\n\n"
                "Попробуйте: «Проверь, не сломалось ли что-то на сервере» или «Почему не работает AmneziaWG?»."
            )
            self.core.db.add_assistant_message("assistant", welcome)
            messages = self.core.db.assistant_messages(5)
        last_plan = None
        for message in messages:
            plan = None
            if message.get("plan_json"):
                try:
                    plan = json.loads(message["plan_json"])
                except Exception:
                    plan = None
            self._add_message_widget(message["role"], message["content"], created_at=message.get("created_at", ""))
            if plan and message["role"] == "assistant":
                last_plan = plan
        self._refresh_history_list()
        if last_plan:
            self._set_plan(last_plan)
        self._scroll_chat_bottom()

    def _add_message_widget(self, role: str, content: str, created_at: str = "") -> QWidget:
        p = palette()
        row = QWidget()
        h = QHBoxLayout(row)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(8)
        bubble = QFrame()
        bl = QVBoxLayout(bubble)
        bl.setContentsMargins(12, 9, 12, 8)
        bl.setSpacing(3)
        text_label = QLabel(content)
        text_label.setWordWrap(True)
        text_label.setTextFormat(Qt.TextFormat.PlainText)
        text_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        text_label.setMaximumWidth(640)
        if role == "user":
            bubble.setStyleSheet(f"QFrame {{ background: {p['accent']}; border: none; border-radius: 14px; }}")
            text_label.setStyleSheet(f"color: {p['accent_ink']}; font-size: 13px; background: transparent;")
        else:
            bubble.setStyleSheet(f"QFrame {{ background: {p['card_alt']}; border: 1px solid {p['border_soft']}; border-radius: 14px; }}")
            text_label.setStyleSheet(f"color: {p['text']}; font-size: 13px; background: transparent;")
        bl.addWidget(text_label)
        time_text = format_date_short(created_at) if created_at else datetime.now().strftime("%H:%M")
        stamp = QLabel(time_text)
        stamp.setStyleSheet(
            f"color: {p['accent_ink'] if role == 'user' else p['dim']}; font-size: 10px; background: transparent;"
        )
        bl.addWidget(stamp, 0, Qt.AlignmentFlag.AlignRight)
        bubble.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)
        if role == "user":
            h.addStretch(1)
            h.addWidget(bubble, 0, Qt.AlignmentFlag.AlignRight)
        else:
            h.addWidget(IconTile("sparkles", "violet", 30, 14), 0, Qt.AlignmentFlag.AlignTop)
            h.addWidget(bubble, 0, Qt.AlignmentFlag.AlignLeft)
            h.addStretch(1)
        self.chat_layout.insertWidget(self.chat_layout.count() - 1, row)
        self._scroll_chat_bottom()
        return row

    def _append_message(self, role: str, content: str, *, plan: dict | None = None, persist: bool = True) -> None:
        created = ""
        if persist:
            server_id = ""
            if plan:
                server_id = plan.get("server_id", "")
            self.core.db.add_assistant_message(role, content, plan if role == "assistant" else None, server_id)
            try:
                latest = self.core.db.assistant_messages(1)
                created = latest[0].get("created_at", "") if latest else ""
            except Exception:
                created = ""
        self._add_message_widget(role, content, created)
        if role == "user":
            self._refresh_history_list()

    def _scroll_chat_bottom(self) -> None:
        def scroll():
            bar = self.chat_scroll.verticalScrollBar()
            bar.setValue(bar.maximum())
        QTimer.singleShot(40, scroll)

    def _refresh_history_list(self) -> None:
        if not hasattr(self, "history_list"):
            return
        self.history_list.clear()
        user_messages = [m for m in self.core.db.assistant_messages(200) if m["role"] == "user"]
        for message in reversed(user_messages[-14:]):
            text = message["content"].strip().replace("\n", " ")
            item = QListWidgetItem(icon("message", palette()["muted"], 15), text if len(text) <= 36 else text[:34].rstrip() + "…")
            item.setToolTip(text)
            item.setData(Qt.ItemDataRole.UserRole, message["content"])
            self.history_list.addItem(item)
        if self.history_list.count() == 0:
            item = QListWidgetItem("Запросов пока нет")
            item.setFlags(Qt.ItemFlag.NoItemFlags)
            self.history_list.addItem(item)

    def _history_clicked(self, item: QListWidgetItem) -> None:
        text = item.data(Qt.ItemDataRole.UserRole)
        if text:
            self.input.setPlainText(text)
            self.input.setFocus()

    def _clear_chat(self) -> None:
        if self._plan_running or self._llm_pending:
            self.toast("Дождитесь завершения текущей операции", "warn")
            return
        ok = self.confirm(
            "Очистить историю чата?", "Все сообщения и планы будут удалены из локальной истории. Серверы, журнал действий и резервные копии останутся без изменений.",
            confirm_text="Очистить историю", tone="warn", icon_name="trash",
        )
        if not ok:
            return
        self.core.db.clear_assistant()
        clear_layout(self.chat_layout)
        self.chat_layout.addStretch(1)
        self.current_plan = None
        self._plan_error = None
        self.current_plan = self.core.ai_plan_local("")  # help plan не сохраняем
        # Начинаем с приветствия и пустого плана
        welcome = (
            "История очищена. Опишите задачу с WPP или VPS — я покажу план действий.\n\n"
            "Например: «Подключи существующий VPS 203.0.113.42, там уже стоит панель»."
        )
        self._append_message("assistant", welcome, persist=True)
        self._set_plan(None)
        self._refresh_history_list()
        self.send_button.setEnabled(True)
        self.input.setFocus()

    # ------------------------------------------------------------------
    # Отправка и планирование
    # ------------------------------------------------------------------
    def _send(self) -> None:
        if self._plan_running or self._llm_pending:
            return
        text = self.input.toPlainText().strip()
        if not text:
            return
        self._send_text(text)

    def _send_text(self, text: str) -> None:
        if self._plan_running or self._llm_pending:
            self.toast("Дождитесь завершения текущего плана", "warn")
            return
        text = (text or "").strip()
        if not text:
            return
        self.input.clear()
        self._append_message("user", text, persist=True)
        self.send_button.setEnabled(False)
        self.plan_fix_button.setVisible(False)
        self._plan_error = None
        self.chat_state.setText("Ассистент готовит план…")
        self._show_typing()
        provider = self.core.setting("ai_provider", "off")
        if provider == "off":
            QTimer.singleShot(90, lambda: self._plan_ready(self.core.ai_plan_local(text)))
            return
        self._llm_pending = True
        self._llm_text = text
        worker = FunctionWorker(lambda progress: self.core.ai_plan(text))
        self._llm_worker = worker
        worker.succeeded.connect(self._plan_ready)
        worker.failed.connect(self._llm_failed)
        worker.finished.connect(self._llm_worker_done)
        worker.start()

    def _show_typing(self) -> None:
        if self._typing_row is not None:
            return
        p = palette()
        row = QWidget()
        h = QHBoxLayout(row); h.setContentsMargins(0, 0, 0, 0); h.setSpacing(8)
        h.addWidget(IconTile("sparkles", "violet", 30, 14), 0, Qt.AlignmentFlag.AlignTop)
        bubble = QFrame()
        bubble.setStyleSheet(f"QFrame {{ background: {p['card_alt']}; border: 1px solid {p['border_soft']}; border-radius: 14px; }}")
        bl = QHBoxLayout(bubble); bl.setContentsMargins(12, 9, 12, 9); bl.setSpacing(6)
        for _ in range(3):
            dot = QLabel("●")
            dot.setStyleSheet(f"color: {p['muted']}; font-size: 9px;")
            bl.addWidget(dot)
        bl.addWidget(label("готовит план…", "small"))
        h.addWidget(bubble)
        h.addStretch(1)
        self.chat_layout.insertWidget(self.chat_layout.count() - 1, row)
        self._typing_row = row
        self._scroll_chat_bottom()

    def _hide_typing(self) -> None:
        if self._typing_row is not None:
            self._typing_row.setParent(None)
            self._typing_row.deleteLater()
            self._typing_row = None

    def _llm_failed(self, message: str, code: str, extra: dict) -> None:
        self._llm_pending = False
        self._hide_typing()
        self.send_button.setEnabled(True)
        self.chat_state.setText("Ошибка планировщика")
        self._append_message("assistant", f"Не удалось получить план: {message}", persist=True)

    def _llm_worker_done(self) -> None:
        if self._llm_worker is not None:
            self._llm_worker.deleteLater()
            self._llm_worker = None

    def _plan_ready(self, plan: dict) -> None:
        self._hide_typing()
        self._llm_pending = False
        self.send_button.setEnabled(True)
        self.chat_state.setText("План готов" if plan.get("steps") else "Ответ готов")
        if not isinstance(plan, dict):
            plan = {"reply": "Не удалось построить план. Попробуйте переформулировать запрос.", "title": "Ошибка", "steps": [], "requires_confirmation": False, "confirm_label": "Выполнить", "server_id": "", "intent": "error"}
        self._append_message("assistant", plan.get("reply") or "План готов.", plan=plan if plan.get("steps") else None, persist=True)
        self._set_plan(plan)
        self._refresh_history_list()

    def _set_plan(self, plan: dict | None) -> None:
        self.current_plan = plan
        self._plan_running = False
        self._plan_error = None
        if plan:
            for step in plan.get("steps", []):
                step["status"] = "pending"
                step.pop("result", None)
            self.chat_state.setText("План готов" if plan.get("steps") else "Ответ готов")
        else:
            self.chat_state.setText("")
        self._render_plan()

    def _reset_plan(self) -> None:
        if self._plan_running:
            return
        self._set_plan(None)

    # ------------------------------------------------------------------
    # Отрисовка плана
    # ------------------------------------------------------------------
    def _render_plan(self) -> None:
        clear_layout(self.plan_steps_layout)
        plan = self.current_plan
        if not plan or not plan.get("steps"):
            self.plan_title.setVisible(False)
            self.plan_reply.setVisible(False)
            self.plan_warning.setVisible(False)
            self.plan_confirm_button.setVisible(False)
            self.plan_reset_button.setVisible(False)
            self.plan_fix_button.setVisible(False)
            self.plan_state_badge.setText("Нет плана")
            self.plan_state_badge.set_tone("neutral")
            self.plan_status.setText("")
            holder = QFrame()
            holder.setObjectName("cardAlt")
            hl = QVBoxLayout(holder); hl.setContentsMargins(14, 18, 14, 18); hl.setSpacing(8)
            hl.addWidget(IconTile("layers", "neutral", 42, 21), 0, Qt.AlignmentFlag.AlignCenter)
            hl.addWidget(label("Здесь появится пошаговый план", "h3", align=Qt.AlignmentFlag.AlignCenter))
            hl.addWidget(label("Опишите задачу в чате. Перед выполнением вы увидите каждый шаг и сможете подтвердить или отменить его.", "muted", wrap=True, align=Qt.AlignmentFlag.AlignCenter))
            self.plan_steps_layout.addWidget(holder)
            self.plan_steps_layout.addStretch(1)
            self.plan_scroll.setVisible(True)
            return
        steps = plan.get("steps", [])
        self.plan_title.setText(plan.get("title") or "План действий")
        self.plan_title.setVisible(True)
        reply = plan.get("reply", "")
        if len(reply) > 240:
            reply = reply[:237].rstrip() + "…"
        self.plan_reply.setText(reply)
        self.plan_reply.setVisible(bool(reply))
        any_error = any(s.get("status") == "error" for s in steps)
        all_done = all(s.get("status") == "done" for s in steps)
        self.plan_state_badge.setText("Выполняется" if self._plan_running else "Ошибка" if any_error else "Готово" if all_done else "Ожидает")
        self.plan_state_badge.set_tone("info" if self._plan_running else "danger" if any_error else "success" if all_done else "warn")
        if self._plan_error and any_error:
            idx, message = self._plan_error
            self.plan_warning.set_tone("danger")
            self.plan_warning.set_title("Шаг не выполнен")
            self.plan_warning.set_text(message[:400] + ("…" if len(message) > 400 else ""))
            self.plan_warning.setVisible(True)
        elif plan.get("requires_confirmation") and not self._plan_running and not all_done:
            self.plan_warning.set_tone("warn")
            self.plan_warning.set_title("Нужно подтверждение")
            self.plan_warning.set_text("Перед изменением панели автоматически создаётся резервная копия. Нажмите кнопку подтверждения и проверьте последствия.")
            self.plan_warning.setVisible(True)
        else:
            self.plan_warning.setVisible(False)
        p = palette()
        for index, step in enumerate(steps):
            status = step.get("status", "pending")
            frame = QFrame()
            frame.setObjectName("cardAlt")
            sl = QHBoxLayout(frame)
            sl.setContentsMargins(10, 9, 10, 9)
            sl.setSpacing(9)
            color = {"pending": p["muted"], "running": p["blue"], "done": p["accent"], "error": p["danger"]}.get(status, p["muted"])
            glyph = {"pending": "○", "running": "•", "done": "OK", "error": "×"}.get(status, "○")
            icon = QLabel(glyph)
            icon.setFixedSize(22, 22)
            icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
            icon.setStyleSheet(
                f"background: {p['card']}; color: {color}; border: 1px solid {color}; border-radius: 11px; font-weight: 700; font-size: 12px;"
            )
            sl.addWidget(icon, 0, Qt.AlignmentFlag.AlignTop)
            col = QVBoxLayout()
            col.setSpacing(2)
            title_row = QHBoxLayout(); title_row.setSpacing(5)
            title = label(step.get("title", "Шаг"), "body")
            font = title.font(); font.setBold(True); title.setFont(font)
            title.setWordWrap(True)
            title_row.addWidget(title, 1)
            if step.get("tool") in ("uninstall_panel", "unlink_server"):
                title_row.addWidget(Badge("опасно", "danger"))
            elif step.get("tool") in ("update_panel", "rollback_panel", "backup"):
                title_row.addWidget(Badge("бэкап" if step.get("tool") == "backup" else "подтверждение", "warn"))
            col.addLayout(title_row)
            detail_text = step.get("detail", "")
            if detail_text:
                detail = label(detail_text, "small", wrap=True)
                col.addWidget(detail)
            if step.get("result"):
                result_text = str(step["result"]).strip().splitlines()[0] if str(step["result"]).strip() else ""
                if len(result_text) > 130:
                    result_text = result_text[:127].rstrip() + "…"
                res_label = label(result_text, "small", wrap=True)
                res_label.setToolTip(str(step["result"])[:2500])
                res_label.setStyleSheet(f"color: {p['accent'] if status == 'done' else p['danger']};")
                col.addWidget(res_label)
            sl.addLayout(col, 1)
            self.plan_steps_layout.addWidget(frame)
        self.plan_steps_layout.addStretch(1)
        # Кнопки
        self.plan_scroll.setVisible(True)
        self.plan_confirm_button.setVisible(True)
        self.plan_reset_button.setVisible(True)
        if self._plan_running:
            self.plan_confirm_button.setText("Выполняется…")
            self.plan_confirm_button.setEnabled(False)
            self.plan_reset_button.setEnabled(False)
            self.plan_fix_button.setVisible(False)
            self.plan_status.setText(self.plan_status.text() or "Выполняется шаг…")
        elif all_done:
            self.plan_confirm_button.setText("План выполнен")
            self.plan_confirm_button.setEnabled(False)
            self.plan_reset_button.setEnabled(True)
            self.plan_reset_button.setText("Скрыть план")
            self.plan_fix_button.setVisible(False)
        elif any_error:
            self.plan_confirm_button.setText("План остановлен")
            self.plan_confirm_button.setEnabled(False)
            self.plan_reset_button.setEnabled(True)
            self.plan_reset_button.setText("Сбросить план")
            can_fix = bool(self._plan_error and self._plan_error[1] and steps[self._plan_error[0]].get("tool") in ("update_panel", "rollback_panel"))
            self.plan_fix_button.setVisible(can_fix)
        else:
            self.plan_confirm_button.setText(plan.get("confirm_label") or "Выполнить план")
            self.plan_confirm_button.setEnabled(True)
            self.plan_reset_button.setEnabled(True)
            self.plan_reset_button.setText("Сбросить")
            self.plan_fix_button.setVisible(False)

    # ------------------------------------------------------------------
    # Выполнение плана
    # ------------------------------------------------------------------
    def _execute_plan(self, skip_confirm: bool = False) -> None:
        plan = self.current_plan
        if not plan or self._plan_running or not plan.get("steps"):
            return
        if all(s.get("status") == "done" for s in plan["steps"]):
            return
        if plan.get("requires_confirmation") and not skip_confirm:
            steps_text = "\n".join(f"• {s.get('title')} — {s.get('detail')}" for s in plan["steps"])
            dangerous = any(s.get("tool") in ("uninstall_panel", "unlink_server") for s in plan["steps"])
            dialog = ConfirmDialog(
                self, plan.get("title") or "Подтвердите выполнение плана",
                plan.get("reply", "") + "\n\nБудут выполнены шаги:\n" + steps_text,
                confirm_text=plan.get("confirm_label") or "Подтвердить",
                tone="danger" if dangerous else "warn", icon_name="alert",
                checkbox_text="Я подтверждаю выполнение операций из плана. Перед изменением панели будет создан резервный бэкап.",
                details="Действие будет записано в журнал аудита. Отмена на этом шаге ничего не изменяет на серверах.",
            )
            self._dialogs.append(dialog)
            try:
                accepted = dialog.exec() == ConfirmDialog.DialogCode.Accepted and dialog.confirmed
            finally:
                if dialog in self._dialogs:
                    self._dialogs.remove(dialog)
            if not accepted:
                return
        self._plan_running = True
        self._plan_error = None
        self.plan_status.setText("Выполняется шаг…")
        self.send_button.setEnabled(False)
        for step in plan["steps"]:
            if step.get("status") != "done":
                step["status"] = "pending"
                step.pop("result", None)
        self._render_plan()
        QTimer.singleShot(40, self._run_next_step)

    def _run_next_step(self) -> None:
        plan = self.current_plan
        if not plan or not self._plan_running:
            return
        index = next((i for i, s in enumerate(plan["steps"]) if s.get("status") != "done"), None)
        if index is None:
            self._finish_plan()
            return
        step = plan["steps"][index]
        self._step_index = index
        step["status"] = "running"
        self._render_plan()
        tool = step.get("tool")
        args = dict(step.get("args") or {})
        if tool in ("open_connect_wizard", "open_install_wizard", "open_panel"):
            try:
                result = self._handle_ui_tool(tool, args)
            except Exception as exc:  # noqa: BLE001
                self._step_failed(str(exc), "ui_tool", {})
                return
            step["status"] = "done"
            step["result"] = result
            self._render_plan()
            QTimer.singleShot(40, self._run_next_step)
            return
        # Если бэкап уже выполнен предыдущим шагом, не создаём его повторно в update_panel.
        if tool in ("update_panel", "rollback_panel") and not args.get("via_workaround"):
            earlier_backup = any(
                s.get("tool") == "backup" and s.get("status") == "done"
                and (s.get("args") or {}).get("server_id") == args.get("server_id")
                for s in plan["steps"][:index]
            )
            if earlier_backup:
                args["backup_first"] = False
        self.plan_status.setText(f"Выполняется: {step.get('title', '')}…")
        worker = FunctionWorker(lambda progress: self._execute_tool(tool, args, progress))
        self._step_worker = worker
        worker.progress.connect(self._on_step_progress)
        worker.succeeded.connect(self._on_step_succeeded)
        worker.failed.connect(self._on_step_failed)
        worker.finished.connect(self._on_step_worker_done)
        worker.start()

    def _on_step_progress(self, event) -> None:
        text = str(event).strip()
        if text:
            first = text.splitlines()[0]
            if len(first) > 120:
                first = first[:117].rstrip() + "…"
            self.plan_status.setText(first)

    def _on_step_succeeded(self, result) -> None:
        plan = self.current_plan
        if not plan or self._step_index < 0:
            return
        step = plan["steps"][self._step_index]
        step["status"] = "done"
        step["result"] = str(result or "Готово")
        self._render_plan()
        QTimer.singleShot(50, self._run_next_step)

    def _on_step_failed(self, message: str, code: str, extra: dict) -> None:
        self._step_failed(message, code, extra or {})

    def _step_failed(self, message: str, code: str, extra: dict) -> None:
        plan = self.current_plan
        if not plan or self._step_index < 0:
            self._plan_running = False
            return
        step = plan["steps"][self._step_index]
        step["status"] = "error"
        step["result"] = message
        self._plan_error = (self._step_index, message if code != "tmp_full" else f"{message} Доступен обходной путь через /var/tmp — нажмите «Применить исправление».")
        self._plan_running = False
        self.send_button.setEnabled(True)
        self.plan_status.setText("План остановлен на ошибке")
        self._render_plan()
        title = step.get("title", "Шаг")
        self._append_message(
            "assistant",
            f"Не удалось выполнить шаг «{title}»: {message}\n\n"
            + ("Можно нажать «Применить исправление» справа: обновление повторится с обходным путём через /var/tmp, используя уже созданный бэкап." if code == "tmp_full" else
               "План остановлен, чтобы не продолжать операции в неожиданном состоянии. Проверьте ошибку и при необходимости откройте соответствующий экран."),
            persist=True,
        )

    def _on_step_worker_done(self) -> None:
        if self._step_worker is not None:
            self._step_worker.deleteLater()
            self._step_worker = None

    def _finish_plan(self) -> None:
        plan = self.current_plan
        if not plan:
            return
        self._plan_running = False
        self.send_button.setEnabled(True)
        self.plan_status.setText("Все шаги выполнены")
        self._render_plan()
        lines = []
        for step in plan["steps"]:
            result = str(step.get("result") or "Готово")
            lines.append(f"Готово: {step.get('title', 'Шаг')}\n{result}")
        summary = "План выполнен:\n\n" + "\n\n".join(lines)
        self._append_message("assistant", summary, persist=True)
        self._refresh_history_list()
        self.toast("План выполнен", "success")

    def _apply_plan_fix(self) -> None:
        plan = self.current_plan
        if not plan or not self._plan_error or self._plan_running:
            return
        index, _ = self._plan_error
        if index < 0 or index >= len(plan["steps"]):
            return
        step = plan["steps"][index]
        if step.get("tool") not in ("update_panel", "rollback_panel"):
            return
        args = dict(step.get("args") or {})
        args["via_workaround"] = True
        args["backup_first"] = False
        step["args"] = args
        for i in range(index, len(plan["steps"])):
            plan["steps"][i]["status"] = "pending"
            plan["steps"][i].pop("result", None)
        self._plan_error = None
        self._plan_running = True
        self.send_button.setEnabled(False)
        self._render_plan()
        self.plan_status.setText("Применяем обходной путь через /var/tmp…")
        QTimer.singleShot(40, self._run_next_step)

    # ------------------------------------------------------------------
    # UI-инструменты
    # ------------------------------------------------------------------
    def _handle_ui_tool(self, tool: str, args: dict) -> str:
        if tool == "open_connect_wizard":
            from ..wizard_connect import ConnectWizard
            prefill = {"mode": args.get("mode", "A"), "host": args.get("host", ""), "panel_url": args.get("panel_url", "")}
            dialog = ConnectWizard(self, self.ctx, prefill)
            self._dialogs.append(dialog)
            try:
                dialog.exec()
            finally:
                if dialog in self._dialogs:
                    self._dialogs.remove(dialog)
            return "Открыт мастер подключения. Проверьте карту сервера и подтвердите режим управления."
        if tool == "open_install_wizard":
            sid = args.get("server_id", "")
            server = self.core.server(sid) if sid else None
            if server:
                self.ctx.navigate.emit("install", {"server_id": sid, "reinstall": bool(server.get("wpp_installed")),
                                                   "domain": args.get("domain", ""), "tag": args.get("tag", "")})
                return f"Открыт мастер установки для «{server['name']}». Проверьте параметры и команду перед запуском."
            host = args.get("host", "")
            if host:
                from ..wizard_connect import ConnectWizard
                dialog = ConnectWizard(self, self.ctx, {"new_server": True, "host": host})
                self._dialogs.append(dialog)
                try:
                    dialog.exec()
                finally:
                    if dialog in self._dialogs:
                        self._dialogs.remove(dialog)
                return f"Открыт мастер добавления нового VPS {host}. После проверки доступов он перейдёт к мастеру установки WPP."
            self.ctx.navigate.emit("install", {})
            return "Открыт мастер установки. Выберите сервер, версию и параметры."
        if tool == "open_panel":
            server = self.core.server(args.get("server_id", ""))
            if not server:
                raise ValueError("Сервер не найден")
            _open_panel(self, self.ctx, server)
            return "Открыта веб-панель WPP в браузере."
        raise ValueError(f"Неизвестный инструмент: {tool}")

    # ------------------------------------------------------------------
    # Серверные инструменты (выполняются в фоновом потоке)
    # ------------------------------------------------------------------
    def _execute_tool(self, tool: str, args: dict, progress) -> str:
        from ..ai import analyze_protocol

        sid = args.get("server_id", "")
        if tool == "scan_server":
            scan = self.core.scan_server(sid, progress=lambda stage, line: progress(line))
            drift = self.core.apply_scan(sid, scan, import_data=False)
            server = self.core.server(sid) or {}
            parts = [f"Сканирование «{server.get('name', sid)}» завершено. WPP: {scan.get('wpp_version') or 'не найдена'}; протоколов: {len(scan.get('protocols', []))}; пользователей: {len(scan.get('users', []))}."]
            if drift:
                parts.append(f"Обнаружено расхождений с локальной базой: {len(drift)}.")
            else:
                parts.append("Расхождений с локальной базой нет.")
            if scan.get("warnings"):
                parts.append("Предупреждения: " + "; ".join(scan["warnings"][:2]))
            return " ".join(parts)
        if tool == "drift_report":
            server = self.core.server(sid)
            if not server:
                raise ValueError("Сервер не найден")
            drift = server.get("drift") or []
            if not drift:
                return (
                    f"Проверка «{server['name']}»: расхождений между локальной базой и последним снимком сервера нет. "
                    f"Версия WPP: {server.get('wpp_version') or '—'}; пользователей в локальной базе: {len(self.core.db.users(sid))}."
                )
            lines = [f"На «{server['name']}» обнаружен дрейф конфигурации — расхождений: {len(drift)}."]
            for item in drift[:10]:
                lines.append(f"• {item.get('title')}: {item.get('detail')}")
            lines.append("Локальные таблицы не изменены автоматически. Откройте «Серверы → Карта сервера» или «Панель» и нажмите «Синхронизировать», чтобы применить изменения.")
            return "\n".join(lines)
        if tool == "analyze_protocol":
            return analyze_protocol(self.core, sid, args.get("code", ""))
        if tool == "configure_protocol":
            from ..config import PROTOCOLS_BY_CODE
            proto = self.core.configure_protocol(
                sid, args.get("code", ""), enabled=bool(args.get("enabled", True)),
                port=args.get("port"), transport=args.get("transport"),
            )
            spec = PROTOCOLS_BY_CODE.get(args.get("code", ""), {})
            return f"{spec.get('name', args.get('code'))} {'включён' if proto.get('enabled') else 'выключен'} на порту {proto.get('port')}/{proto.get('transport')}."
        if tool == "create_user":
            user = self.core.create_user(sid, args.get("name", "new-user"), args.get("protocol_code", "vless_xhttp"), float(args.get("limit_gb", 0) or 0))
            return f"Пользователь «{user['name']}» создан. Ссылка, QR-код и файл .conf доступны на вкладке «Панель → Пользователи»."
        if tool == "create_subscription":
            sub = self.core.create_subscription(sid, args.get("name", "Новая подписка"), int(args.get("max_devices", 2)), args.get("protocols") or ["vless_xhttp", "hysteria2"])
            return f"Подписка «{sub['name']}» создана. Ссылка и QR доступны на вкладке «Панель → Подписки»."
        if tool == "backup":
            backup = self.core.create_backup(sid, progress, kind=args.get("kind", "manual"), note="Резервная копия по плану AI-ассистента")
            name = Path(backup.get("path", "")).name
            return f"Резервная копия создана: {name} ({backup.get('size', 0)} байт)."
        if tool == "update_panel":
            result = self.core.update_panel(
                sid, args.get("tag", ""), kind=args.get("kind", "update"), progress=progress,
                via_workaround=bool(args.get("via_workaround")), backup_first=bool(args.get("backup_first", True)),
            )
            return f"Версия WPP изменена: {result.get('from_version') or '—'} → {result.get('to_version')}. Бэкап: {result.get('backup_id') or '—'}."
        if tool == "rollback_panel":
            result = self.core.update_panel(
                sid, args.get("tag", ""), kind="rollback", progress=progress,
                via_workaround=bool(args.get("via_workaround")), backup_first=bool(args.get("backup_first", True)),
            )
            return f"Откат выполнен: {result.get('from_version') or '—'} → {result.get('to_version')}. Бэкап: {result.get('backup_id') or '—'}."
        if tool == "uninstall_panel":
            result = self.core.remove_panel(sid, progress)
            return f"Панель WPP удалена (была версия {result.get('old_version') or '—'}). Резервная копия: {result.get('backup_id')}."
        if tool == "unlink_server":
            self.core.unlink_server_local(sid)
            return "Сервер отвязан только на этом компьютере. На VPS ничего не изменялось; ранее выданные ключи могут оставаться активными."
        if tool == "set_domain":
            self.core.set_server_domain(sid, args.get("domain", ""))
            return f"Домен {args.get('domain')} привязан к панели (демо-стенд). Напоминание: A-запись на VPS и режим «Только DNS»."
        raise ValueError(f"Инструмент {tool} не поддерживается ассистентом")
