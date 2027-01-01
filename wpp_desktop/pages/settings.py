"""Экран «Настройки»: профиль, мастер-пароль, AI, тема, язык, уведомления, экспорт/импорт."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QScrollArea, QSpinBox, QStackedWidget, QVBoxLayout, QWidget,
)

from .. import __version__
from ..config import APP_NAME, REPO_URL
from ..dialogs import MessageDialog, OperationDialog, _field_label, _form
from ..i18n import set_language
from ..icons import icon
from ..profile_backup import BACKUP_EXTENSION, BACKUP_PROTECTED_DIRS
from ..security import SecretStoreError, ValidationError
from ..theme import palette
from ..widgets import Badge, Banner, Card, IconTile, PageHeader, button, format_bytes_human, label
from ..workers import FunctionWorker
from .base import BasePage


class MasterPasswordDialog(QDialog):
    def __init__(self, parent, ctx, *, remove: bool = False):
        super().__init__(parent)
        self.ctx = ctx
        self.remove = remove
        self.has_current = ctx.core.secrets.has_master_password
        self.setWindowTitle("Снять мастер-пароль" if remove else ("Сменить мастер-пароль" if self.has_current else "Задать мастер-пароль"))
        self.setModal(True)
        self.setMinimumWidth(520)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout(); head.setSpacing(12)
        head.addWidget(IconTile("lock", "accent", 44, 21), 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout(); col.setSpacing(2)
        col.addWidget(label("Снять мастер-пароль" if remove else ("Сменить мастер-пароль" if self.has_current else "Задать мастер-пароль"), "h2"))
        col.addWidget(label(
            "Секреты будут перешифрованы и снова защищены средствами ОС." if remove else
            "Все сохранённые пароли, токены и ключи будут перешифрованы новым ключом. На следующем запуске приложение попросит мастер-пароль.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        form = _form()
        self.current_edit = QLineEdit()
        self.current_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.current_edit.setPlaceholderText("Текущий мастер-пароль")
        if self.has_current:
            form.addRow(_field_label("Текущий мастер-пароль"), self.current_edit)
        self.new_edit = QLineEdit()
        self.new_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_edit.setPlaceholderText("Не короче 8 символов")
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_edit.setPlaceholderText("Повторите новый мастер-пароль")
        if not remove:
            form.addRow(_field_label("Новый мастер-пароль"), self.new_edit)
            form.addRow(_field_label("Повторите пароль"), self.confirm_edit)
        outer.addLayout(form)
        self.error_label = QLabel("")
        self.error_label.setStyleSheet(f"color: {palette()['danger']};")
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)
        outer.addWidget(self.error_label)
        if self.has_current:
            outer.addWidget(Banner("Забытый мастер-пароль восстановить нельзя. Если вы его не помните, придётся удалить профиль приложения и заново добавить серверы.", "warn"))
        row = QHBoxLayout(); row.addStretch(1)
        cancel = button("Отмена", variant="secondary"); cancel.clicked.connect(self.reject); row.addWidget(cancel)
        self.save_button = button("Снять пароль" if remove else "Сохранить", icon_name="lock", variant="danger" if remove else "primary")
        self.save_button.clicked.connect(self._save)
        row.addWidget(self.save_button)
        outer.addLayout(row)
        from PySide6.QtCore import QTimer
        QTimer.singleShot(60, (self.current_edit if self.has_current else self.new_edit).setFocus)

    def _save(self) -> None:
        current = self.current_edit.text() if self.has_current else None
        if self.has_current and not current:
            self._error("Введите текущий мастер-пароль")
            return
        new = None
        if not self.remove:
            new = self.new_edit.text()
            if len(new) < 8:
                self._error("Новый мастер-пароль должен содержать минимум 8 символов")
                return
            if new != self.confirm_edit.text():
                self._error("Пароли не совпадают")
                return
        try:
            self.ctx.core.secrets.set_master_password(new, current)
        except (SecretStoreError, ValidationError) as exc:
            self._error(str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            self._error("Не удалось изменить мастер-пароль: " + str(exc))
            return
        self.ctx.core.log("Мастер-пароль изменён" if not self.remove else "Мастер-пароль снят",
                          details="Секреты перешифрованы" if not self.remove else "Секреты снова защищены средствами ОС")
        self.ctx.data_changed.emit("settings")
        self.accept()

    def _error(self, text: str) -> None:
        self.error_label.setText(text)
        self.error_label.setVisible(True)


class BackupPasswordDialog(QDialog):
    """Пароль для создания или открытия полной резервной копии профиля."""

    def __init__(self, parent, *, restore: bool = False):
        super().__init__(parent)
        self.restore = restore
        self.password_value = ""
        self.setWindowTitle(
            "Пароль полной резервной копии" if restore else "Защитите полную резервную копию"
        )
        self.setModal(True)
        self.setMinimumWidth(560)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("key", "accent", 44, 21), 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(
            "Пароль полной резервной копии" if restore else "Защитите полную резервную копию",
            "h2",
        ))
        col.addWidget(label(
            "Введите пароль, который был задан при создании файла. Он не связан с мастер-паролем приложения."
            if restore else
            "Придумайте пароль для этого файла. Он не сохраняется в приложении; без него восстановить копию невозможно.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        form = _form()
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setMaxLength(1024)
        self.password_edit.setPlaceholderText(
            "Пароль резервной копии" if restore else "Не короче 8 символов"
        )
        form.addRow(_field_label("Пароль" if restore else "Пароль файла"), self.password_edit)
        self.confirm_edit: QLineEdit | None = None
        if not restore:
            self.confirm_edit = QLineEdit()
            self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
            self.confirm_edit.setMaxLength(1024)
            self.confirm_edit.setPlaceholderText("Повторите пароль")
            form.addRow(_field_label("Повторите пароль"), self.confirm_edit)
        outer.addLayout(form)
        outer.addWidget(Banner(
            "Пароль мастер-хранилища не нужен. Этот пароль защищает только файл резервной копии; "
            "забытый пароль восстановить нельзя."
            if restore else
            "Файл содержит доступы и SSH-ключи. Передавайте его только по защищённому каналу и не "
            "забывайте пароль: восстановить его невозможно. Мастер-пароль приложения не требуется.",
            "info" if restore else "warn",
            icon_name="shield",
        ))
        self.error_label = QLabel("")
        self.error_label.setStyleSheet(f"color: {palette()['danger']};")
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)
        outer.addWidget(self.error_label)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        row.addWidget(cancel)
        self.save_button = button(
            "Открыть копию" if restore else "Создать копию",
            icon_name="key", variant="primary",
        )
        self.save_button.setDefault(True)
        self.save_button.clicked.connect(self._save)
        row.addWidget(self.save_button)
        outer.addLayout(row)
        from PySide6.QtCore import QTimer
        QTimer.singleShot(60, self.password_edit.setFocus)

    def _save(self) -> None:
        password = self.password_edit.text()
        if not password:
            self._error("Введите пароль резервной копии")
            return
        if len(password) < 8:
            self._error("Пароль резервной копии должен содержать не менее 8 символов")
            return
        if self.confirm_edit is not None and password != self.confirm_edit.text():
            self._error("Пароли не совпадают")
            return
        self.password_value = password
        self.accept()

    def password(self) -> str:
        return self.password_value or self.password_edit.text()

    def _error(self, text: str) -> None:
        self.error_label.setText(text)
        self.error_label.setVisible(True)


class SettingsPage(BasePage):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self._loading = False
        self._worker = None
        self._build()
        self.on_show()

    # ------------------------------------------------------------------
    def _on_data_changed(self, topic: str) -> None:
        # Не перезаписываем незавершённые формы из-за записи в журнал.
        if topic == "settings" and self.isVisible() and not self._dialogs:
            self.on_show()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 20)
        root.setSpacing(12)
        header = PageHeader("Настройки", "Профиль, безопасность хранилища, AI-провайдер, оформление, уведомления и перенос конфигурации.", eyebrow="ПАРАМЕТРЫ")
        root.addWidget(header)
        content = QHBoxLayout()
        content.setSpacing(14)
        side_card = Card(margins=(10, 12, 10, 12), spacing=6)
        side_card.setFixedWidth(234)
        self.nav = QListWidget()
        self.nav.setIconSize(self.nav.iconSize().expandedTo(self.nav.iconSize()))
        for text, icon_name in (
            ("Профиль и безопасность", "shield"), ("AI-ассистент", "sparkles"), ("Оформление и язык", "eye"),
            ("Уведомления", "bell"), ("Конфигурация и данные", "folder"), ("О программе", "info"),
        ):
            item = QListWidgetItem(icon(icon_name, palette()["muted"], 16), text)
            item.setSizeHint(item.sizeHint().expandedTo(item.sizeHint()))
            self.nav.addItem(item)
        self.nav.currentRowChanged.connect(self._nav_changed)
        side_card.body.addWidget(self.nav, 1)
        note = label(
            "Изменения сохраняются по кнопке в каждом разделе. Секреты попадают только "
            "в полную резервную копию, защищённую паролем.",
            "small", wrap=True,
        )
        side_card.body.addWidget(note)
        content.addWidget(side_card)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._security_section())
        self.stack.addWidget(self._ai_section())
        self.stack.addWidget(self._appearance_section())
        self.stack.addWidget(self._notifications_section())
        self.stack.addWidget(self._config_section())
        self.stack.addWidget(self._about_section())
        content.addWidget(self.stack, 1)
        root.addLayout(content, 1)
        self.nav.setCurrentRow(0)

    @staticmethod
    def _scroll_page(title: str, subtitle: str, content_builder) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        lay = QVBoxLayout(content)
        lay.setContentsMargins(0, 4, 10, 8)
        lay.setSpacing(12)
        lay.addWidget(label(title, "h2"))
        lay.addWidget(label(subtitle, "muted", wrap=True))
        content_builder(lay)
        lay.addStretch(1)
        scroll.setWidget(content)
        outer.addWidget(scroll)
        return page

    def _nav_changed(self, row: int) -> None:
        if row >= 0:
            self.stack.setCurrentIndex(row)

    # ------------------------------------------------------------------
    # 1. Профиль и безопасность
    # ------------------------------------------------------------------
    def _security_section(self) -> QWidget:
        def build(lay: QVBoxLayout) -> None:
            profile = Card(margins=(18, 14, 18, 14), spacing=8)
            profile.body.addWidget(label("Профиль", "h3"))
            row = QHBoxLayout(); row.setSpacing(8)
            self.profile_edit = QLineEdit()
            self.profile_edit.setPlaceholderText("Имя или ник для приветствия")
            self.profile_edit.setMaximumWidth(320)
            row.addWidget(self.profile_edit)
            save_profile = button("Сохранить профиль", icon_name="check", variant="primary")
            save_profile.clicked.connect(self._save_profile)
            row.addWidget(save_profile)
            row.addStretch(1)
            profile.body.addLayout(row)
            profile.body.addWidget(label("Имя используется только в интерфейсе и не отправляется на серверы или AI-провайдеру.", "small", wrap=True))
            lay.addWidget(profile)

            master = Card(margins=(18, 14, 18, 14), spacing=8)
            mh = QHBoxLayout(); mh.setSpacing(9)
            mh.addWidget(IconTile("lock", "violet", 34, 17))
            mh.addWidget(label("Мастер-пароль", "h3"))
            self.master_badge = Badge("", "neutral")
            mh.addWidget(self.master_badge)
            mh.addStretch(1)
            master.body.addLayout(mh)
            master.body.addWidget(label(
                "Дополнительный локальный фактор: без мастер-пароля секреты расшифровываются средствами ОС только под вашей учётной записью. "
                "С мастер-паролем они шифруются ChaCha20-Poly1305 с ключом из PBKDF2-SHA256 (390 000 итераций) и требуются при каждом запуске приложения.",
                "muted", wrap=True,
            ))
            self.master_info = label("", "small", wrap=True)
            master.body.addWidget(self.master_info)
            mrow = QHBoxLayout(); mrow.setSpacing(8)
            self.master_button = button("Задать мастер-пароль", icon_name="lock", variant="primary")
            self.master_button.clicked.connect(lambda: self._master_dialog(remove=False))
            mrow.addWidget(self.master_button)
            self.remove_master_button = button("Снять мастер-пароль", icon_name="x", variant="dangerOutline")
            self.remove_master_button.clicked.connect(lambda: self._master_dialog(remove=True))
            mrow.addWidget(self.remove_master_button)
            self.lock_button = button("Заблокировать сейчас", icon_name="shield", variant="secondary")
            self.lock_button.clicked.connect(lambda: self.ctx.lock_requested.emit())
            mrow.addWidget(self.lock_button)
            mrow.addStretch(1)
            master.body.addLayout(mrow)
            lay.addWidget(master)

            storage = Card(margins=(18, 14, 18, 14), spacing=8)
            sh = QHBoxLayout(); sh.setSpacing(9)
            sh.addWidget(IconTile("database", "blue", 34, 17))
            sh.addWidget(label("Хранилище секретов", "h3"))
            sh.addStretch(1)
            self.storage_badge = Badge("", "info")
            sh.addWidget(self.storage_badge)
            storage.body.addLayout(sh)
            self.storage_info = label("", "muted", wrap=True)
            storage.body.addWidget(self.storage_info)
            storage.body.addWidget(Banner(
                "Пароли SSH, пароль администратора панели, passphrase ключей, API-ключи и токен Telegram шифруются отдельно. "
                "В журнал и экспорт конфигурации они не попадают; секретные поля показываются как •••.",
                "success", icon_name="shield",
            ))
            lay.addWidget(storage)

            twofa = Card(margins=(18, 14, 18, 14), spacing=6)
            th = QHBoxLayout(); th.setSpacing(9)
            th.addWidget(IconTile("key", "neutral", 34, 17))
            th.addWidget(label("Двухфакторная защита (2FA)", "h3"))
            th.addWidget(Badge("Опционально", "outline"))
            th.addStretch(1)
            twofa.body.addLayout(th)
            twofa.body.addWidget(label(
                "В этой версии локальная 2FA не подключена: мастер-пароль защищает хранилище, а вход в веб-панель WPP защищается средствами самой панели. "
                "Встроенный TOTP-аутентификатор запланирован как отдельный модуль — он не хранит ваш пароль от панели.",
                "muted", wrap=True,
            ))
            lay.addWidget(twofa)
        return self._scroll_page("Профиль и безопасность", "Кто вы, как защищены секреты и как приложение блокирует доступ к ним.", build)

    def _save_profile(self) -> None:
        name = self.profile_edit.text().strip()[:60]
        self.core.db.set_setting("profile_name", name or "Алексей")
        self.core.log("Профиль обновлён", details="Изменено имя в приветствии")
        self.toast("Профиль сохранён", "success")
        self.ctx.data_changed.emit("settings")

    def _master_dialog(self, *, remove: bool) -> None:
        if remove and not self.core.secrets.has_master_password:
            return
        dialog = MasterPasswordDialog(self, self.ctx, remove=remove)
        self._dialogs.append(dialog)
        try:
            result = dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        if result == QDialog.DialogCode.Accepted:
            self.toast("Мастер-пароль снят" if remove else "Мастер-пароль сохранён", "success")
            self.on_show()

    # ------------------------------------------------------------------
    # 2. AI-ассистент
    # ------------------------------------------------------------------
    def _ai_section(self) -> QWidget:
        def build(lay: QVBoxLayout) -> None:
            lay.addWidget(Banner(
                "По умолчанию используется локальный планировщик: он работает без сети и понимает типовые команды. "
                "OpenAI-совместимый провайдер или локальный Ollama включаются только вами. Им отправляются текст запроса и метаданные серверов (имя, адрес, версия, статус) — без паролей, ключей и токенов.",
                "info", icon_name="shield", title="Приватность AI",
            ))
            card = Card(margins=(18, 14, 18, 14), spacing=10)
            card.body.addWidget(label("Провайдер планирования", "h3"))
            form = _form()
            self.ai_provider = QComboBox()
            self.ai_provider.addItem("Выключен · локальный планировщик", "off")
            self.ai_provider.addItem("OpenAI-совместимый API", "openai")
            self.ai_provider.addItem("Ollama · локальная модель", "ollama")
            self.ai_provider.currentIndexChanged.connect(self._ai_provider_changed)
            self.ai_base = QLineEdit()
            self.ai_base.setPlaceholderText("https://api.openai.com/v1")
            self.ai_model = QLineEdit()
            self.ai_model.setPlaceholderText("gpt-4o-mini")
            self.ai_key = QLineEdit()
            self.ai_key.setEchoMode(QLineEdit.EchoMode.Password)
            self.ai_key.setPlaceholderText("API-ключ (хранится в защищённом хранилище)")
            form.addRow(_field_label("Провайдер"), self.ai_provider)
            form.addRow(_field_label("Base URL", "Для OpenAI-совместимого API — без /chat/completions; для Ollama — например http://127.0.0.1:11434"), self.ai_base)
            form.addRow(_field_label("Модель"), self.ai_model)
            form.addRow(_field_label("API-ключ", "Для Ollama не нужен; пустое поле при сохранении не меняет уже сохранённый ключ"), self.ai_key)
            card.body.addLayout(form)
            hint = label("", "small", wrap=True)
            card.body.addWidget(hint)
            row = QHBoxLayout(); row.addStretch(1)
            save = button("Сохранить настройки AI", icon_name="check", variant="primary")
            save.clicked.connect(self._save_ai)
            row.addWidget(save)
            card.body.addLayout(row)
            lay.addWidget(card)
            help_card = Card(margins=(18, 14, 18, 14), spacing=6)
            help_card.body.addWidget(label("Что умеет локальный планировщик", "h3"))
            for text in (
                "• подключать существующие VPS и открывать мастер установки;",
                "• пересканировать сервер и показывать дрейф конфигурации;",
                "• обновлять, делать бэкап, откатывать и удалять панель — только после подтверждения и с автоматическим бэкапом;",
                "• открывать веб-панель WPP для изменения протоколов, пользователей, подписок и домена;",
                "• объяснять, почему протокол может не работать, по последнему снимку сервера.",
            ):
                help_card.body.addWidget(label(text, "muted", wrap=True))
            lay.addWidget(help_card)
        return self._scroll_page("AI-ассистент", "Локальный планировщик или выбранный вами LLM-провайдер. Планы всегда проверяются приложением.", build)

    def _ai_provider_changed(self, *args) -> None:
        if self._loading:
            return
        provider = self.ai_provider.currentData()
        if provider == "openai":
            if self.ai_base.text().strip() in ("", "http://127.0.0.1:11434"):
                self.ai_base.setText("https://api.openai.com/v1")
            if self.ai_model.text().strip() in ("", "llama3.1:8b"):
                self.ai_model.setText("gpt-4o-mini")
        elif provider == "ollama":
            if self.ai_base.text().strip() in ("", "https://api.openai.com/v1"):
                self.ai_base.setText("http://127.0.0.1:11434")
            if self.ai_model.text().strip() in ("", "gpt-4o-mini"):
                self.ai_model.setText("llama3.1:8b")
        disabled = provider == "off"
        for widget in (self.ai_base, self.ai_model, self.ai_key):
            widget.setEnabled(not disabled)

    def _save_ai(self) -> None:
        provider = self.ai_provider.currentData()
        base = self.ai_base.text().strip()
        model = self.ai_model.text().strip()
        if provider != "off":
            if not base.startswith(("http://", "https://")):
                self.error("Некорректный Base URL", "Укажите адрес API, начинающийся с http:// или https://.")
                return
            if not model:
                self.error("Не указана модель", "Введите имя модели, например gpt-4o-mini или llama3.1:8b.")
                return
            if provider == "openai" and not self.ai_key.text().strip() and not self.core.secrets.get("ai_api_key", "app"):
                self.error("Не указан API-ключ", "Для OpenAI-совместимого провайдера нужен API-ключ. Он будет сохранён в защищённом хранилище.")
                return
        try:
            self.core.save_ai_settings(provider, base, model, self.ai_key.text().strip() or None)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось сохранить настройки AI", str(exc))
            return
        self.ai_key.clear()
        self.toast("Настройки AI сохранены. Ключ хранится в защищённом хранилище", "success")

    # ------------------------------------------------------------------
    # 3. Оформление и язык
    # ------------------------------------------------------------------
    def _appearance_section(self) -> QWidget:
        def build(lay: QVBoxLayout) -> None:
            card = Card(margins=(18, 14, 18, 14), spacing=10)
            card.body.addWidget(label("Тема и язык интерфейса", "h3"))
            form = _form()
            self.theme_combo = QComboBox()
            self.theme_combo.addItem("Тёмная (по умолчанию)", "dark")
            self.theme_combo.addItem("Светлая", "light")
            self.lang_combo = QComboBox()
            self.lang_combo.addItem("Русский (основной)", "ru")
            self.lang_combo.addItem("English (partial)", "en")
            form.addRow(_field_label("Тема"), self.theme_combo)
            form.addRow(_field_label("Язык", "Английский переводит навигацию и ключевые заголовки; часть подписей и подсказок пока остаётся на русском."), self.lang_combo)
            card.body.addLayout(form)
            swatches = QHBoxLayout(); swatches.setSpacing(8)
            for color, name in ((palette()["bg"], "Фон"), (palette()["card"], "Карточки"), (palette()["accent"], "Акцент"), (palette()["violet"], "Вторичный"), (palette()["warn"], "Внимание"), (palette()["danger"], "Опасно")):
                col = QVBoxLayout(); col.setSpacing(3)
                chip = QFrame(); chip.setFixedSize(42, 26); chip.setStyleSheet(f"background: {color}; border: 1px solid {palette()['border']}; border-radius: 7px;")
                col.addWidget(chip)
                col.addWidget(label(name, "tiny"))
                swatches.addLayout(col)
            swatches.addStretch(1)
            card.body.addLayout(swatches)
            row = QHBoxLayout(); row.addStretch(1)
            apply = button("Применить оформление", icon_name="check", variant="primary")
            apply.clicked.connect(self._save_appearance)
            row.addWidget(apply)
            card.body.addLayout(row)
            lay.addWidget(card)
            lay.addWidget(Banner("Тема применяется сразу ко всему приложению и сохраняется в профиле. Язык влияет на боковую навигацию, заголовки и основные действия; английский перевод помечен как частичный.", "info"))
        return self._scroll_page("Оформление и язык", "Тёмная тема по умолчанию, светлая — для работы при ярком освещении. Интерфейс на русском, английский — частично.", build)

    def _save_appearance(self) -> None:
        theme = self.theme_combo.currentData()
        language = self.lang_combo.currentData()
        self.core.db.set_setting("theme", theme)
        self.core.db.set_setting("language", language)
        set_language(language)
        self.core.log("Оформление изменено", details=f"Тема: {'тёмная' if theme == 'dark' else 'светлая'}; язык: {language}")
        self.ctx.data_changed.emit("settings")
        self.toast("Оформление применено", "success")

    # ------------------------------------------------------------------
    # 4. Уведомления
    # ------------------------------------------------------------------
    def _notifications_section(self) -> QWidget:
        def build(lay: QVBoxLayout) -> None:
            card = Card(margins=(18, 14, 18, 14), spacing=10)
            card.body.addWidget(label("Уведомления", "h3"))
            self.telegram_enabled = QCheckBox("Отправлять уведомления в Telegram (опционально)")
            card.body.addWidget(self.telegram_enabled)
            card.body.addWidget(label(
                "Уведомления отправляются только при включённой опции. Внутренние события (ошибки, обновления, бэкапы, удаление) также показываются всплывающими сообщениями в приложении.",
                "muted", wrap=True,
            ))
            form = _form()
            self.telegram_token = QLineEdit()
            self.telegram_token.setEchoMode(QLineEdit.EchoMode.Password)
            self.telegram_token.setPlaceholderText("Токен бота от @BotFather (хранится зашифрованным)")
            self.telegram_chat = QLineEdit()
            self.telegram_chat.setPlaceholderText("chat_id получателя, например 123456789")
            form.addRow(_field_label("Токен Telegram-бота"), self.telegram_token)
            form.addRow(_field_label("chat_id"), self.telegram_chat)
            card.body.addLayout(form)
            row = QHBoxLayout(); row.addStretch(1)
            test = button("Проверить отправку", icon_name="message", variant="secondary")
            test.clicked.connect(self._test_telegram)
            row.addWidget(test)
            save = button("Сохранить уведомления", icon_name="check", variant="primary")
            save.clicked.connect(self._save_notifications)
            row.addWidget(save)
            card.body.addLayout(row)
            self.telegram_status = label("", "small", wrap=True)
            card.body.addWidget(self.telegram_status)
            lay.addWidget(card)
            lay.addWidget(Banner(
                "Токен бота — секрет. Он шифруется в хранилище ОС и не отображается после сохранения. Чтобы включить уведомления, нужен доступ к api.telegram.org; при недоступности сети приложение продолжит работать без уведомлений.",
                "info", icon_name="shield",
            ))
        return self._scroll_page("Уведомления", "Всплывающие сообщения внутри приложения включены всегда. Telegram-бот подключается по желанию.", build)

    def _save_notifications(self) -> None:
        enabled = self.telegram_enabled.isChecked()
        chat = self.telegram_chat.text().strip()
        token = self.telegram_token.text().strip()
        if enabled and (not chat or (not token and not self.core.secrets.get("telegram_token", "app"))):
            self.error("Недостаточно данных", "Для включения уведомлений укажите токен бота и chat_id.")
            return
        self.core.db.set_setting("notifications_telegram", enabled)
        self.core.db.set_setting("telegram_chat", chat)
        if token:
            self.core.secrets.set("telegram_token", "app", token)
        self.core.log("Настройки уведомлений сохранены", details="Telegram: " + ("включён" if enabled else "выключен"))
        self.telegram_token.clear()
        self.telegram_status.setText("Сохранено. " + ("Telegram-уведомления включены." if enabled else "Telegram-уведомления выключены."))
        self.toast("Настройки уведомлений сохранены", "success")

    def _test_telegram(self) -> None:
        if self._worker is not None:
            return
        chat = self.telegram_chat.text().strip() or str(self.core.setting("telegram_chat", "") or "")
        token = self.telegram_token.text().strip()
        if not chat or (not token and not self.core.secrets.get("telegram_token", "app")):
            self.telegram_status.setText("Укажите токен бота и chat_id, затем сохраните настройки.")
            return
        if token:
            self.core.secrets.set("telegram_token", "app", token)
        else:
            self.core.db.set_setting("telegram_chat", chat)
        self.telegram_status.setText("Отправляем тестовое сообщение…")
        self._worker = FunctionWorker(lambda progress: self.core.test_telegram())
        self._worker.succeeded.connect(self._telegram_tested)
        self._worker.failed.connect(lambda m, c, e: self.telegram_status.setText("Ошибка: " + m))
        self._worker.finished.connect(self._worker_done)
        self._worker.start()

    def _telegram_tested(self, result) -> None:
        ok, message = result
        self.telegram_status.setText(("Успешно: " if ok else "Ошибка: ") + message)

    def _worker_done(self) -> None:
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None

    # ------------------------------------------------------------------
    # 5. Конфигурация и данные
    # ------------------------------------------------------------------
    def _config_section(self) -> QWidget:
        def build(lay: QVBoxLayout) -> None:
            full = Card(margins=(18, 14, 18, 14), spacing=8)
            full.body.addWidget(label("Полная резервная копия профиля", "h3"))
            full.body.addWidget(label(
                "Один файл .wppbackup со всем профилем: серверы, пароли и токены, SSH-ключи, "
                "настройки, импортированная инвентаризация, журнал и локальные резервные копии. "
                "Файл зашифрован отдельным паролем (PBKDF2 + ChaCha20-Poly1305) и по умолчанию "
                "предлагается сохранить рядом с exe.",
                "muted", wrap=True,
            ))
            frow = QHBoxLayout()
            frow.setSpacing(8)
            self.create_full_backup_button = button(
                "Создать полную резервную копию", icon_name="save", variant="primary"
            )
            self.create_full_backup_button.clicked.connect(self._create_full_backup)
            frow.addWidget(self.create_full_backup_button)
            self.restore_full_backup_button = button(
                "Восстановить из полной копии", icon_name="download", variant="secondary"
            )
            self.restore_full_backup_button.clicked.connect(self._restore_full_backup)
            frow.addWidget(self.restore_full_backup_button)
            frow.addStretch(1)
            full.body.addLayout(frow)
            full.body.addWidget(label(
                "Для переноса на другой ПК установите чистую версию приложения и выберите "
                "«Восстановить из полной копии». Восстановление возможно только в профиль без "
                "серверов и без мастер-пароля. Доступы будут заново зашифрованы средствами "
                "нового ПК; мастер-пароль исходного профиля не переносится.",
                "small", wrap=True,
            ))
            lay.addWidget(full)

            transfer = Card(margins=(18, 14, 18, 14), spacing=8)
            transfer.body.addWidget(label("Экспорт и импорт конфигурации", "h3"))
            transfer.body.addWidget(label(
                "Лёгкий JSON без секретов: серверы, импортированная инвентаризация, история "
                "обновлений, настройки интерфейса и AI (без ключей). Пароли, приватные ключи, "
                "токены и резервные копии в него не входят. Для полного переноса используйте "
                "резервную копию выше.",
                "muted", wrap=True,
            ))
            row = QHBoxLayout(); row.setSpacing(8)
            export = button("Экспортировать конфигурацию", icon_name="upload", variant="secondary")
            export.clicked.connect(self._export_config)
            row.addWidget(export)
            imp = button("Импортировать конфигурацию", icon_name="download", variant="secondary")
            imp.clicked.connect(self._import_config)
            row.addWidget(imp)
            row.addStretch(1)
            transfer.body.addLayout(row)
            lay.addWidget(transfer)

            logs = Card(margins=(18, 14, 18, 14), spacing=8)
            logs.body.addWidget(label("Журнал и хранение", "h3"))
            form = _form()
            self.retention_spin = QSpinBox()
            self.retention_spin.setRange(1, 365)
            self.retention_spin.setSuffix(" дней")
            self.rotate_button = button("Очистить старые записи", variant="secondary")
            self.rotate_button.clicked.connect(self._rotate_logs)
            lrow = QHBoxLayout(); lrow.setContentsMargins(0, 0, 0, 0); lrow.addWidget(self.retention_spin); lrow.addWidget(self.rotate_button); lrow.addStretch(1)
            lwrap = QWidget(); lwrap.setLayout(lrow)
            form.addRow(_field_label("Хранить журнал", "Автоочистка выполняется при запуске приложения; чувствительные данные маскируются при записи"), lwrap)
            logs.body.addLayout(form)
            self.retention_info = label("", "small")
            logs.body.addWidget(self.retention_info)
            lay.addWidget(logs)

            backups = Card(margins=(18, 14, 18, 14), spacing=8)
            backups.body.addWidget(label("Резервные копии приложения", "h3"))
            self.backups_info = label("", "muted", wrap=True)
            backups.body.addWidget(self.backups_info)
            brow = QHBoxLayout(); brow.addStretch(1)
            open_folder = button("Открыть папку резервных копий", icon_name="folder", variant="secondary")
            open_folder.clicked.connect(self._open_backups_folder)
            brow.addWidget(open_folder)
            backups.body.addLayout(brow)
            lay.addWidget(backups)
        return self._scroll_page("Конфигурация и данные", "Перенос профиля между компьютерами, срок хранения журнала и локальные резервные копии.", build)

    def _full_backup_default_path(self) -> str:
        from datetime import datetime
        return str(
            self.core.data_dir
            / f"wpp-desktop-full-backup-{datetime.now().strftime('%Y%m%d-%H%M')}{BACKUP_EXTENSION}"
        )

    def _is_inside_protected_dir(self, path: Path) -> bool:
        for name in BACKUP_PROTECTED_DIRS:
            try:
                path.expanduser().resolve().relative_to(
                    (self.core.data_dir / name).expanduser().resolve()
                )
                return True
            except (ValueError, OSError):
                continue
        return False

    def _ask_backup_password(self, *, restore: bool) -> str:
        dialog = BackupPasswordDialog(self, restore=restore)
        self._dialogs.append(dialog)
        try:
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return ""
            return dialog.password()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)

    def _create_full_backup(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Создать полную резервную копию", self._full_backup_default_path(),
            f"Полная резервная копия WPP (*{BACKUP_EXTENSION})",
        )
        if not path:
            return
        destination = Path(path).expanduser()
        if destination.suffix.lower() != BACKUP_EXTENSION:
            with_extension = destination.with_name(destination.name + BACKUP_EXTENSION)
            if with_extension.exists():
                if not self.confirm(
                    "Файл уже существует",
                    f"Файл «{with_extension.name}» уже есть. Заменить его новой полной резервной копией?",
                    confirm_text="Перезаписать", tone="warn", icon_name="alert",
                ):
                    return
            destination = with_extension
        if self._is_inside_protected_dir(destination):
            self.error(
                "Выберите другое место",
                "Файл полной копии нельзя сохранять в служебные папки backups, ssh_keys или .tmp: "
                "он попадёт в саму копию. Выберите корневую папку профиля (рядом с exe) или другое место.",
            )
            return
        password = self._ask_backup_password(restore=False)
        if not password:
            return
        dialog = OperationDialog(
            self, title="Полная резервная копия", icon_name="save", tone="blue",
            description=(
                f"Файл: {destination.name}. Серверы, доступы, SSH-ключи, настройки, инвентаризация, "
                "журнал и локальные резервные копии будут упакованы и зашифрованы. "
                "Храните файл и пароль в защищённом месте."
            ),
            fn=lambda progress: self.core.create_full_backup(destination, password, progress=progress),
            success_text="Полная резервная копия создана",
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        password = ""
        result = dialog.result
        if not result:
            return
        self.ctx.data_changed.emit("logs")
        self.toast(f"Полная копия создана: {destination.name}", "success")
        self.message(
            "Полная резервная копия создана",
            (
                f"Файл: {destination}\n"
                f"Размер: {format_bytes_human(result.get('size', 0))}\n"
                f"Серверов: {result.get('servers', 0)} · доступов: {result.get('secrets', 0)} · "
                f"SSH-ключей: {result.get('ssh_keys', 0)} · локальных бэкапов: {result.get('backup_files', 0)}\n"
                f"SHA-256: {result.get('sha256', '—')}\n\n"
                "Пароль в приложении не сохраняется. Для восстановления на другом ПК скопируйте файл, "
                "запустите чистую версию приложения и выберите «Восстановить из полной копии»."
            ),
            tone="success", icon_name="check-circle",
        )

    def _restore_full_backup(self) -> None:
        servers = int(self.core.db.scalar("SELECT COUNT(*) FROM servers", default=0) or 0)
        if servers:
            self.error(
                "Восстановление недоступно",
                f"В текущем профиле сохранено серверов: {servers}. Полная копия восстанавливается "
                "только в профиль без серверов. Для переноса на другой ПК используйте чистый профиль; "
                "если текущий ПК больше не нужен, удалите серверы из списка — отвязка не подходит — "
                "и повторите восстановление.",
            )
            return
        if self.core.secrets.has_master_password:
            self.error(
                "Сначала снимите мастер-пароль",
                "В текущем профиле включён мастер-пароль. Снимите его в разделе «Профиль и безопасность», "
                "после чего повторите восстановление. Мастер-пароль из старого профиля не переносится.",
            )
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Восстановить профиль из полной копии", str(self.core.data_dir),
            f"Полная резервная копия WPP (*{BACKUP_EXTENSION});;Все файлы (*)",
        )
        if not path:
            return
        source = Path(path)
        if not self.confirm(
            "Восстановить профиль из полной копии?",
            f"Файл «{source.name}» заменит настройки, журнал и данные текущего профиля. "
            "Будут восстановлены серверы, доступы и SSH-ключи из копии. Текущие настройки, "
            "журнал и локальные сведения профиля будут потеряны.",
            confirm_text="Восстановить", tone="danger", icon_name="alert",
            require_text="ВОССТАНОВИТЬ",
            details=(
                "Доступы будут заново зашифрованы средствами этого ПК. Если в исходном профиле "
                "был мастер-пароль, он не переносится — после восстановления его нужно задать заново. "
                "Файл должен быть создан в WPP Desktop Manager; пароль от него потребуется на следующем шаге."
            ),
        ):
            return
        password = self._ask_backup_password(restore=True)
        if not password:
            return
        dialog = OperationDialog(
            self, title="Восстановление профиля", icon_name="download", tone="blue",
            description=(
                f"Файл: {source.name}. Профиль будет заменён данными из полной копии. "
                "После завершения рекомендуется перезапустить приложение. Мастер-пароль исходного "
                "профиля не переносится; доступы заново шифруются средствами этого ПК."
            ),
            fn=lambda progress: self.core.restore_full_backup(source, password, progress=progress),
            success_text="Профиль восстановлен",
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        password = ""
        result = dialog.result
        if not result:
            return
        for topic in ("servers", "logs", "backups", "updates", "dashboard"):
            self.ctx.data_changed.emit(topic)
        note = (
            f"Профиль восстановлен из «{source.name}».\n\n"
            f"Серверов: {result.get('servers', 0)} · доступов: {result.get('secrets', 0)} · "
            f"SSH-ключей: {result.get('ssh_keys', 0)} · локальных бэкапов: {result.get('backup_files', 0)}\n\n"
            "Перезапустите приложение, чтобы применить все настройки профиля. Доступы заново "
            "зашифрованы средствами этого ПК. Мастер-пароль старого профиля не переносился — "
            "при необходимости задайте новый в разделе «Профиль и безопасность»."
        )
        warnings = result.get("warnings") or []
        if warnings:
            note += "\n\nПредупреждения: " + "; ".join(str(item) for item in warnings)
        self.message(
            "Профиль восстановлен", note, tone="success", icon_name="check-circle",
        )
        # «settings» отправляем последним: MainWindow может перестроить интерфейс
        # под тему/язык из восстановленного профиля уже после закрытия диалогов.
        self.ctx.data_changed.emit("settings")
        self.toast("Профиль восстановлен. Перезапустите приложение", "success")

    def _export_config(self) -> None:
        from datetime import datetime
        default = str(
            self.core.data_dir / f"wpp-desktop-config-{datetime.now().strftime('%Y%m%d')}.json"
        )
        path, _ = QFileDialog.getSaveFileName(self, "Экспортировать конфигурацию", default, "JSON (*.json)")
        if not path:
            return
        try:
            payload = self.core.db.export_config()
            Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            self.error("Не удалось экспортировать", str(exc))
            return
        self.core.log("Конфигурация экспортирована", details=f"{Path(path).name} · серверов: {len(payload.get('servers', []))} · секреты не включены")
        self.message(
            "Конфигурация экспортирована", f"Файл: {Path(path).name}\nСекреты в файл не включены. Для реальных VPS после импорта потребуется заново ввести пароли или выбрать SSH-ключи.",
            tone="success", icon_name="check-circle",
        )

    def _import_config(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Импортировать конфигурацию", str(self.core.data_dir), "JSON (*.json)"
        )
        if not path:
            return
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось прочитать файл", f"Файл не является корректным JSON конфигурации.\n{exc}")
            return
        if not isinstance(payload, dict) or payload.get("format") != "wpp-desktop-config":
            self.error("Неподдерживаемый файл", "Файл не является конфигурацией WPP Desktop Manager (ожидается format = wpp-desktop-config).")
            return
        if payload.get("secrets_included"):
            self.error("Импорт остановлен", "Файл помечен как содержащий секреты. Импорт таких файлов в этой версии не поддерживается из соображений безопасности.")
            return
        existing = {s["id"] for s in self.core.db.servers()} & {s.get("id") for s in payload.get("servers", []) if isinstance(s, dict)}
        mode = "merge"
        if existing:
            dialog = MessageDialog(
                self, "Серверы уже существуют",
                f"В файле есть {len(existing)} сервер(ов) с теми же идентификаторами, что и в текущем профиле. "
                "Выберите способ импорта. Перезапись заменит локальные записи и инвентаризацию этих серверов; доступы к реальным VPS будут сброшены и их потребуется ввести заново.",
                tone="warn", icon_name="alert", primary_text="Добавить только новые", secondary_text="Перезаписать существующие",
            )
            self._dialogs.append(dialog)
            try:
                dialog.exec()
                if dialog.choice == 1:
                    mode = "replace"
            finally:
                if dialog in self._dialogs:
                    self._dialogs.remove(dialog)
        try:
            result = self.core.db.import_config(payload, mode=mode)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось импортировать конфигурацию", str(exc))
            return
        self.core.log("Конфигурация импортирована", details=f"Добавлено серверов: {result.get('servers_imported', 0)}; режим: {'перезапись' if mode == 'replace' else 'дополнение'}; секреты не импортировались")
        self.ctx.data_changed.emit("servers")
        self.ctx.data_changed.emit("settings")
        self.message(
            "Конфигурация импортирована",
            f"Добавлено серверов: {result.get('servers_imported', 0)}. Секреты не импортировались: для каждого VPS введите пароль SSH или выберите ключ при первом пересканировании.",
            tone="success", icon_name="check-circle",
        )
        self.on_show()

    def _rotate_logs(self) -> None:
        days = self.retention_spin.value()
        self.core.db.set_setting("log_retention_days", days)
        try:
            deleted = self.core.db.rotate_logs(days)
        except Exception as exc:  # noqa: BLE001
            self.error("Не удалось очистить журнал", str(exc))
            return
        self.core.log("Журнал очищен", details=f"Срок хранения: {days} дней; удалено записей: {deleted}")
        self.retention_info.setText(f"Удалено записей: {deleted}. Журнал ограничен {days} днями и 10 000 последними записями.")
        self.toast("Старые записи журнала удалены", "success")

    def _open_backups_folder(self) -> None:
        folder = self.core.data_dir / "backups"
        folder.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    # ------------------------------------------------------------------
    # 6. О программе
    # ------------------------------------------------------------------
    def _about_section(self) -> QWidget:
        def build(lay: QVBoxLayout) -> None:
            card = Card(margins=(20, 18, 20, 18), spacing=8)
            head = QHBoxLayout(); head.setSpacing(13)
            head.addWidget(IconTile("box", "accent", 52, 25), 0, Qt.AlignmentFlag.AlignTop)
            col = QVBoxLayout(); col.setSpacing(2)
            col.addWidget(label(APP_NAME, "h2"))
            col.addWidget(label(f"Версия {__version__} · локальное управление WEB PANEL PROXY", "muted"))
            head.addLayout(col, 1)
            card.body.addLayout(head)
            card.body.addWidget(label(
                "Нативное кроссплатформенное приложение для Windows, macOS и Linux. Работает поверх системного OpenSSH, хранит данные в локальном SQLite, "
                "секреты шифрует средствами ОС или мастер-паролем. Не является официальным продуктом авторов WEB PANEL PROXY и не предоставляет VPN-услуги.",
                "muted", wrap=True,
            ))
            card.body.addWidget(Banner(
                "Стек: Python 3.11+, PySide6 (Qt 6), SQLite, OpenSSH, ChaCha20-Poly1305. Упаковка — PyInstaller (Windows .exe, macOS .app, Linux ELF/AppImage-сборка). "
                "Выбор PySide6 вместо Tauri/Electron обусловлен требованием работать и собираться полностью офлайн, без загрузки Node/Rust-зависимостей.",
                "info", icon_name="info",
            ))
            lay.addWidget(card)

            links = Card(margins=(18, 14, 18, 14), spacing=8)
            links.body.addWidget(label("Полезные ссылки", "h3"))
            lrow = QHBoxLayout(); lrow.setSpacing(8)
            repo = button("Открыть репозиторий WPP", icon_name="external", variant="secondary")
            repo.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(REPO_URL)))
            lrow.addWidget(repo)
            docs = button("Правовая информация", icon_name="shield", variant="secondary")
            docs.clicked.connect(self._show_legal)
            lrow.addWidget(docs)
            lrow.addStretch(1)
            links.body.addLayout(lrow)
            lay.addWidget(links)

            env = Card(margins=(18, 14, 18, 14), spacing=6)
            env.body.addWidget(label("Среда выполнения", "h3"))
            self.env_label = label("", "muted", wrap=True)
            env.body.addWidget(self.env_label)
            lay.addWidget(env)
        return self._scroll_page("О программе", "Версия, стек, ссылки и сведения о среде выполнения.", build)

    def _show_legal(self) -> None:
        self.message(
            "Правовая информация и безопасность",
            "WPP Desktop Manager — независимый инструмент администрирования. Он не предоставляет доступ к серверам, VPN или прокси и не связан с авторами WEB PANEL PROXY.\n\n"
            "Используйте приложение только для управления собственными серверами и в рамках применимого законодательства. Вы отвечаете за доступы, резервные копии и последствия изменения конфигурации.\n\n"
            "Деструктивные операции требуют подтверждения и предварительного бэкапа. ИИ-провайдер получает только текст запроса и метаданные серверов; пароли, ключи и токены не отправляются.",
            tone="info", icon_name="shield", primary_text="Понятно",
        )

    # ------------------------------------------------------------------
    def on_show(self) -> None:
        if not hasattr(self, "profile_edit"):
            return
        self._loading = True
        self.profile_edit.setText(str(self.core.setting("profile_name", "Алексей") or ""))
        has_master = self.core.secrets.has_master_password
        self.master_badge.setText("Включён" if has_master else "Не задан")
        self.master_badge.set_tone("success" if has_master else "neutral")
        self.master_info.setText(
            "Мастер-пароль запрашивается при каждом запуске приложения. Снять или сменить его можно здесь — потребуется текущий пароль."
            if has_master else "Сейчас секреты защищены средствами ОС и доступны только под вашей учётной записью. Мастер-пароль добавит отдельную защиту."
        )
        self.master_button.setText("Сменить мастер-пароль" if has_master else "Задать мастер-пароль")
        self.remove_master_button.setVisible(has_master)
        self.lock_button.setVisible(has_master)
        backend = self.core.secrets.backend
        self.storage_badge.setText(backend)
        try:
            count = int(self.core.db.scalar("SELECT COUNT(*) FROM secrets", default=0) or 0)
        except Exception:
            count = 0
        self.storage_info.setText(
            f"Активный режим: {backend}. Сохранено секретов: {count}. "
            + ("Для расшифровки используется мастер-пароль и PBKDF2-SHA256; без него секреты недоступны." if has_master else
               "Windows: DPAPI шифрует данные для вашей учётной записи; macOS/Linux: keychain ОС, при его отсутствии — локальный ключ устройства с правами 0600.")
        )
        # AI
        provider = str(self.core.setting("ai_provider", "off") or "off")
        idx = self.ai_provider.findData(provider)
        self.ai_provider.setCurrentIndex(max(0, idx))
        self.ai_base.setText(str(self.core.setting("ai_base_url", "https://api.openai.com/v1") or ""))
        self.ai_model.setText(str(self.core.setting("ai_model", "gpt-4o-mini") or ""))
        self.ai_key.clear()
        has_key = self.core.secrets.has("ai_api_key", "app")
        self.ai_key.setPlaceholderText("Ключ сохранён в хранилище. Введите новый, чтобы заменить" if has_key else "API-ключ (хранится в защищённом хранилище)")
        for widget in (self.ai_base, self.ai_model, self.ai_key):
            widget.setEnabled(provider != "off")
        self._loading = False
        # Оформление
        theme = str(self.core.setting("theme", "dark") or "dark")
        self.theme_combo.setCurrentIndex(max(0, self.theme_combo.findData(theme)))
        language = str(self.core.setting("language", "ru") or "ru")
        self.lang_combo.setCurrentIndex(max(0, self.lang_combo.findData(language)))
        # Уведомления
        enabled = bool(self.core.setting("notifications_telegram", False))
        self.telegram_enabled.setChecked(enabled)
        self.telegram_chat.setText(str(self.core.setting("telegram_chat", "") or ""))
        self.telegram_token.clear()
        self.telegram_token.setPlaceholderText("Токен сохранён в хранилище. Введите новый, чтобы заменить" if self.core.secrets.has("telegram_token", "app") else "Токен бота от @BotFather (хранится зашифрованным)")
        self.telegram_status.setText("")
        # Данные
        self.retention_spin.setValue(int(self.core.setting("log_retention_days", 30) or 30))
        try:
            logs_count = len(self.core.db.logs(100000))
            backups_count = len(self.core.db.backups())
        except Exception:
            logs_count, backups_count = 0, 0
        self.retention_info.setText(f"В журнале сейчас {logs_count} записей; резервных копий: {backups_count}. Папка данных: {self.core.data_dir}")
        self.backups_info.setText(
            f"Архивы хранятся в {self.core.data_dir / 'backups'}. Содержат настройки WPP и могут содержать секреты — переносите их только в защищённое место. "
            f"Всего резервных копий: {backups_count}."
        )
        import platform
        from PySide6 import __version__ as pyside_version
        self.env_label.setText(
            f"ОС: {platform.system()} {platform.release()} · Python {platform.python_version()} · PySide6 {pyside_version} · "
            f"OpenSSH: {'найден' if self._which_ssh() else 'не найден'} · каталог данных: {self.core.data_dir}"
        )

    @staticmethod
    def _which_ssh() -> bool:
        import shutil
        return bool(shutil.which("ssh"))
