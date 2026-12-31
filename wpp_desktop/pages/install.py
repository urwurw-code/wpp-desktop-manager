"""Экран «Установка»: пошаговый мастер установки WPP с прозрачной командой и живым журналом."""

from __future__ import annotations

import ipaddress
import re
import shlex
from datetime import datetime

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtWidgets import (
    QButtonGroup, QCheckBox, QComboBox, QFrame, QHBoxLayout, QLineEdit, QPlainTextEdit,
    QProgressBar, QRadioButton, QScrollArea, QSizePolicy, QStackedWidget, QTextEdit,
    QVBoxLayout, QWidget,
)

from ..config import EMAIL_RE, PROTOCOLS_BY_NAME, REPO_NAME, REPO_OWNER, install_command, is_newer, is_stable_tag, version_key
from ..dialogs import ConfirmDialog, MessageDialog
from ..security import (
    ValidationError, generate_password, validate_domain, validate_email, validate_host,
    validate_panel_login, validate_panel_password, validate_tag,
)
from ..servermap import _open_panel
from ..theme import palette
from ..widgets import (
    Badge, Banner, Card, CollapsibleLog, IconTile, LiveLog, PageHeader, StepIndicator, button,
    clear_layout, label, repolish,
)
from ..workers import FunctionWorker
from .base import BasePage


STEPS = ["Сервер", "Версия", "Параметры", "Команда", "Установка"]


def _card_radio_row(parent, radio: QRadioButton, icon_tile: IconTile, title_widgets: list, detail: str) -> QFrame:
    frame = QFrame()
    frame.setObjectName("cardAlt")
    lay = QHBoxLayout(frame)
    lay.setContentsMargins(14, 11, 14, 11)
    lay.setSpacing(11)
    lay.addWidget(icon_tile, 0, Qt.AlignmentFlag.AlignTop)
    col = QVBoxLayout()
    col.setSpacing(4)
    top = QHBoxLayout()
    top.setSpacing(8)
    top.addWidget(radio)
    for widget in title_widgets:
        top.addWidget(widget)
    top.addStretch(1)
    col.addLayout(top)
    if detail:
        col.addWidget(label(detail, "muted", wrap=True))
    lay.addLayout(col, 1)
    return frame


class InstallPage(BasePage):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.step = 0
        self.selected_server_id = ""
        self._payload: dict = {}
        self._install_worker: FunctionWorker | None = None
        self._release_worker: FunctionWorker | None = None
        self._running = False
        self._cancelled = False
        self._tmp_workaround = False
        self._install_params: dict = {}
        self.result: dict | None = None
        self._build()

    # ------------------------------------------------------------------
    # Каркас
    # ------------------------------------------------------------------
    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(26, 22, 26, 20)
        root.setSpacing(10)
        header = PageHeader(
            "Установка WPP",
            "Мастер для чистого VPS: выбор сервера, версии и параметров, предпросмотр команды и живой журнал.",
            eyebrow="МАСТЕР УСТАНОВКИ",
        )
        self.header_badge = Badge("install.sh · прозрачная команда", "success")
        header.actions.addWidget(self.header_badge)
        root.addWidget(header)
        self.stepper = StepIndicator(STEPS, 0)
        root.addWidget(self.stepper)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_server_step())
        self.stack.addWidget(self._build_version_step())
        self.stack.addWidget(self._build_params_step())
        self.stack.addWidget(self._build_command_step())
        self.stack.addWidget(self._build_installing_step())
        self.done_page = self._build_done_step()
        self.stack.addWidget(self.done_page)
        root.addWidget(self.stack, 1)
        # Футер
        self.footer = QWidget()
        fl = QHBoxLayout(self.footer)
        fl.setContentsMargins(0, 4, 0, 0)
        fl.setSpacing(8)
        self.step_label = label("", "small")
        fl.addWidget(self.step_label)
        fl.addStretch(1)
        self.back_button = button("Назад", variant="secondary")
        self.back_button.clicked.connect(self._back)
        fl.addWidget(self.back_button)
        self.next_button = button("Далее", icon_name="arrow-right", variant="primary")
        self.next_button.clicked.connect(self._next)
        fl.addWidget(self.next_button)
        root.addWidget(self.footer)
        self._go_step(0)

    # ------------------------------------------------------------------
    # Шаг 1: сервер
    # ------------------------------------------------------------------
    def _build_server_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(label("На какой VPS устанавливаем WPP?", "h2"))
        lay.addWidget(label("Для чистой установки подходят новые серверы без WPP. Действующие панели защищены от случайной переустановки.", "muted", wrap=True))
        self.server_banner = Banner("", "warn")
        self.server_banner.setVisible(False)
        lay.addWidget(self.server_banner)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.server_list_widget = QWidget()
        self.server_list = QVBoxLayout(self.server_list_widget)
        self.server_list.setContentsMargins(0, 0, 6, 0)
        self.server_list.setSpacing(8)
        self.server_list.addStretch(1)
        scroll.setWidget(self.server_list_widget)
        lay.addWidget(scroll, 1)
        self.server_radio_group = QButtonGroup(self)
        self.server_radio_group.setExclusive(True)
        self.server_radios: dict[str, QRadioButton] = {}
        self.server_cards: dict[str, QFrame] = {}
        self.reinstall_ack = QCheckBox(
            "Я подтверждаю переустановку WPP с нуля на этом сервере. Данные панели будут заменены; перед запуском будет автоматически создан бэкап."
        )
        self.reinstall_ack.stateChanged.connect(self._update_footer)
        self.reinstall_ack.setVisible(False)
        lay.addWidget(self.reinstall_ack)
        bottom = QHBoxLayout()
        self.add_server_button = button("+ Добавить новый VPS", icon_name="plus", variant="secondary")
        self.add_server_button.clicked.connect(lambda: self.ctx.open_connect_wizard.emit({"new_server": True}))
        bottom.addWidget(self.add_server_button)
        self.server_helper = label("", "small")
        bottom.addWidget(self.server_helper, 1)
        lay.addLayout(bottom)
        return page

    def _populate_servers(self, preferred_id: str = "") -> None:
        clear_layout(self.server_list)
        self.server_list.addStretch(1)
        for radio in self.server_radio_group.buttons():
            self.server_radio_group.removeButton(radio)
        self.server_radios = {}
        self.server_cards = {}
        servers = [s for s in self.core.servers() if s.get("linked")]
        payload_id = str(self._payload.get("server_id", "") or "")
        preferred_id = preferred_id or payload_id or self.selected_server_id
        self._allow_installed = bool(self._payload.get("reinstall"))
        candidates = [s for s in servers if not s.get("wpp_installed") or self._allow_installed]
        target_id = ""
        if preferred_id and any(s["id"] == preferred_id for s in candidates):
            target_id = preferred_id
        elif any(s["id"] == self.selected_server_id for s in candidates):
            target_id = self.selected_server_id
        elif candidates:
            target_id = candidates[0]["id"]
        # Приоритет: сервер из payload, даже если он не первый.
        if preferred_id and any(s["id"] == preferred_id for s in candidates):
            target_id = preferred_id
        for server in servers:
            installed = bool(server.get("wpp_installed"))
            allowed = (not installed) or self._allow_installed
            radio = QRadioButton(server["name"])
            font = radio.font(); font.setBold(True); font.setPointSize(10); radio.setFont(font)
            radio.setCursor(Qt.CursorShape.PointingHandCursor)
            self.server_radio_group.addButton(radio)
            self.server_radios[server["id"]] = radio
            badges = []
            badges.append(Badge("Существующий", "violet") if server.get("kind") == "existing" else Badge("Новый", "info"))
            if server.get("demo"):
                badges.append(Badge("ДЕМО", "neutral"))
            if server.get("wpp_version"):
                badges.append(Badge("WPP " + server["wpp_version"], "info"))
            else:
                badges.append(Badge("WPP не установлена", "neutral"))
            if server.get("status") == "offline":
                badges.append(Badge("○ Не в сети", "neutral"))
            elif server.get("status") == "online":
                badges.append(Badge("● Онлайн", "success"))
            detail = f"{server['host']} · {server.get('os_name') or 'ОС не определена'} · {server.get('arch') or '—'}"
            if installed and not self._allow_installed:
                detail += ". Панель уже установлена: выберите «Переустановить…» в меню сервера на экране «Серверы»."
            elif installed:
                detail += ". Внимание: будет выполнена переустановка с заменой данных панели (с предварительным бэкапом)."
            else:
                detail += ". install.sh будет выполнен после подтверждения на шаге «Команда»."
            icon_tile = IconTile("server" if installed else "box", "warn" if installed else "blue", 36, 18)
            card = _card_radio_row(self, radio, icon_tile, badges, detail)
            if not allowed:
                radio.setEnabled(False)
                card.setToolTip("WPP уже установлена. Переустановка запускается только явно из меню сервера.")
            card.setVisible(True)
            self.server_cards[server["id"]] = card
            radio.toggled.connect(lambda checked, sid=server["id"]: self._server_selected(sid, checked))
            # вставляем перед stretch
            self.server_list.insertWidget(self.server_list.count() - 1, card)
        if not servers:
            self.server_helper.setText("Серверов пока нет. Добавьте новый VPS, чтобы продолжить.")
        elif not candidates:
            self.server_helper.setText("Все подключённые VPS уже с панелью. Для переустановки откройте «Серверы → ⋯ → Переустановить…».")
        else:
            self.server_helper.setText(f"Доступно для чистой установки: {len(candidates)} из {len(servers)}")
        self.selected_server_id = target_id if target_id else ""
        if target_id:
            self.server_radios[target_id].setChecked(True)
            self._server_selected(target_id, True)
        else:
            self.selected_server_id = ""
            self.reinstall_ack.setVisible(False)
            self.reinstall_ack.setChecked(False)
            self.server_banner.setVisible(False)
        self._update_footer()

    def _server_selected(self, server_id: str, checked: bool) -> None:
        if not checked:
            return
        server = self.core.server(server_id)
        if not server:
            return
        self.selected_server_id = server_id
        installed = bool(server.get("wpp_installed"))
        self.reinstall_ack.setVisible(installed)
        self.reinstall_ack.setChecked(False)
        if installed:
            self.server_banner.set_tone("danger")
            self.server_banner.set_title("Переустановка существующего VPS")
            self.server_banner.set_text(
                f"На «{server['name']}» уже установлена WPP {server.get('wpp_version') or ''}. Будет заменена конфигурация панели. "
                "Перед запуском приложение автоматически создаст резервную копию; дополнительно потребуется ввод слова ПЕРЕУСТАНОВИТЬ. install.sh без подтверждения не запускается."
            )
            self.server_banner.setVisible(True)
            # целиком очищаем данные для нового сервера
            self._prefill_for_server(server)
        else:
            self.server_banner.set_tone("info")
            self.server_banner.set_title("Чистая установка")
            self.server_banner.set_text(
                f"«{server['name']}» будет подготовлен командой install.sh. Если WPP на самом деле уже установлена, установщик может обнаружить это; для действующих панелей используйте мастер «Подключить существующий»."
            )
            self.server_banner.setVisible(True)
            self._prefill_for_server(server)
        self._update_footer()

    def _prefill_for_server(self, server: dict) -> None:
        payload = self._payload
        # Целевой адрес
        domain = str(payload.get("domain") or server.get("domain") or "")
        host = server.get("host", "")
        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            pass
        if domain:
            self.target_mode_combo.setCurrentIndex(self.target_mode_combo.findData("domain"))
            self.domain_edit.setText(domain)
        elif is_ip:
            self.target_mode_combo.setCurrentIndex(self.target_mode_combo.findData("ip"))
            self.ip_edit.setText(host)
            self.domain_edit.setText("")
        else:
            self.target_mode_combo.setCurrentIndex(self.target_mode_combo.findData("domain"))
            self.domain_edit.setText("")
        self._target_mode_changed()
        if not self.login_edit.text().strip():
            self.login_edit.setText("admin")
        if not self.password_edit.text():
            self.password_edit.setText(generate_password())
        if payload.get("tag") and is_stable_tag(str(payload.get("tag"))):
            self.version_tag_radio.setChecked(True)
            self.tag_edit.setText(str(payload["tag"]))
        else:
            self.version_latest_radio.setChecked(True)
            self.tag_edit.setText(self.core.latest_stable())
        self._version_mode_changed()

    # ------------------------------------------------------------------
    # Шаг 2: версия
    # ------------------------------------------------------------------
    def _build_version_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(label("Какая версия WPP нужна?", "h2"))
        lay.addWidget(label("Последняя стабильная версия выбирается установщиком автоматически. Конкретный тег фиксирует версию.", "muted", wrap=True))
        self.version_mode_combo = QComboBox()
        self.version_mode_combo.addItem("Последняя стабильная версия", "latest")
        self.version_mode_combo.addItem("Конкретный тег vX.Y.Z", "tag")
        self.version_mode_combo.setVisible(False)  # используется программно; выбор — карточками ниже
        self.version_radio_group = QButtonGroup(self)
        self.version_radio_group.setExclusive(True)
        self.version_latest_radio = QRadioButton("Последняя стабильная")
        self.version_tag_radio = QRadioButton("Конкретный тег")
        self.version_tag_radio.setChecked(True)
        self.version_latest_radio.toggled.connect(self._version_mode_changed)
        self.version_tag_radio.toggled.connect(self._version_mode_changed)
        self.version_radio_group.addButton(self.version_latest_radio)
        self.version_radio_group.addButton(self.version_tag_radio)
        self.latest_version_label = label("", "h3")
        latest_card = QFrame()
        latest_card.setObjectName("cardAlt")
        ll = QHBoxLayout(latest_card)
        ll.setContentsMargins(14, 11, 14, 11)
        ll.setSpacing(11)
        ll.addWidget(IconTile("sparkles", "accent", 36, 18), 0, Qt.AlignmentFlag.AlignTop)
        lcol = QVBoxLayout()
        lcol.setSpacing(2)
        top = QHBoxLayout(); top.setSpacing(8); top.addWidget(self.version_latest_radio); top.addWidget(Badge("рекомендуется", "success")); top.addStretch(1)
        lcol.addLayout(top)
        self.latest_version_label.setText("—")
        lcol.addWidget(self.latest_version_label)
        lcol.addWidget(label("Установщик сам получит последний опубликованный стабильный тег с GitHub. Если GitHub недоступен, выбор лучше зафиксировать вручную.", "small", wrap=True))
        ll.addLayout(lcol, 1)
        lay.addWidget(latest_card)
        tag_card = QFrame()
        tag_card.setObjectName("cardAlt")
        tl = QHBoxLayout(tag_card)
        tl.setContentsMargins(14, 11, 14, 11)
        tl.setSpacing(11)
        tl.addWidget(IconTile("flag", "violet", 36, 18), 0, Qt.AlignmentFlag.AlignTop)
        tcol = QVBoxLayout()
        tcol.setSpacing(4)
        top = QHBoxLayout(); top.setSpacing(8); top.addWidget(self.version_tag_radio); top.addStretch(1)
        tcol.addLayout(top)
        self.tag_edit = QLineEdit()
        self.tag_edit.setPlaceholderText("v3.0.3")
        self.tag_edit.setMaximumWidth(220)
        self.tag_edit.textChanged.connect(self._tag_changed)
        tcol.addWidget(self.tag_edit, 0, Qt.AlignmentFlag.AlignLeft)
        tcol.addWidget(label("Например, v3.0.3. Установка по публичному IPv4 поддерживается в WPP v3.0.0 и новее.", "small", wrap=True))
        tl.addLayout(tcol, 1)
        lay.addWidget(tag_card)
        rel_head = QHBoxLayout()
        rel_head.addWidget(label("Доступные релизы", "h3"))
        self.release_status = label("", "small")
        rel_head.addWidget(self.release_status, 1)
        self.refresh_releases_button = button("Проверить релизы", icon_name="refresh", variant="ghost")
        self.refresh_releases_button.clicked.connect(self._refresh_releases)
        rel_head.addWidget(self.refresh_releases_button)
        lay.addSpacing(2)
        lay.addLayout(rel_head)
        self.release_chips_widget = QWidget()
        self.release_chips_layout = QVBoxLayout(self.release_chips_widget)
        self.release_chips_layout.setContentsMargins(0, 0, 0, 0)
        self.release_chips_layout.setSpacing(6)
        lay.addWidget(self.release_chips_widget)
        self.release_notes = label("", "muted", wrap=True)
        self.release_notes.setStyleSheet(
            f"background: {palette()['card_alt']}; border: 1px solid {palette()['border_soft']}; border-radius: 10px; padding: 10px 12px;"
        )
        lay.addWidget(self.release_notes)
        lay.addStretch(1)
        self.version_error = Banner("", "danger")
        self.version_error.setVisible(False)
        lay.addWidget(self.version_error)
        self._populate_releases()
        return page

    def _version_mode_changed(self, *args) -> None:
        specific = self.version_tag_radio.isChecked()
        self.version_mode_combo.setCurrentIndex(1 if specific else 0)
        self.tag_edit.setEnabled(specific)
        if specific and not self.tag_edit.text().strip():
            self.tag_edit.setText(self.core.latest_stable())
        self.version_error.setVisible(False)
        self._update_footer()
        self._selected_release = self._selected_tag()
        self._show_release_notes(self._selected_release)

    def _tag_changed(self, *args) -> None:
        self.version_error.setVisible(False)
        if self.version_tag_radio.isChecked():
            # при ручном вводе тега переводим выбор на конкретный тег
            if not self.version_tag_radio.isChecked():
                self.version_tag_radio.setChecked(True)
            self._show_release_notes(self.tag_edit.text().strip())
        self._update_footer()

    def _release_map(self) -> dict:
        return {r["tag"]: r for r in self.core.cached_releases().get("releases", []) if isinstance(r, dict) and r.get("tag")}

    def _selected_tag(self) -> str:
        if self.version_latest_radio.isChecked():
            return self.core.latest_stable()
        raw = self.tag_edit.text().strip()
        return raw if raw.startswith("v") else "v" + raw if raw else ""

    def _populate_releases(self) -> None:
        clear_layout(self.release_chips_layout)
        cache = self.core.cached_releases()
        latest = cache.get("latest") or self.core.latest_stable()
        self.latest_version_label.setText(f"{latest} — последняя стабильная")
        if not self.version_tag_radio.isChecked():
            self.tag_edit.setText(latest)
        tags = [r["tag"] for r in cache.get("releases", []) if r.get("tag")]
        if latest not in tags:
            tags.insert(0, latest)
        row1 = QHBoxLayout()
        row1.setSpacing(6)
        row1.addWidget(label("Быстрый выбор:", "small"))
        for tag in tags[:6]:
            chip = button(tag + (" · latest" if tag == latest else ""), variant="chip")
            chip.clicked.connect(lambda checked=False, t=tag: self._choose_release(t))
            row1.addWidget(chip)
        row1.addStretch(1)
        self.release_chips_layout.addLayout(row1)
        fetched = cache.get("fetched_at")
        if cache.get("builtin") or not fetched:
            self.release_status.setText("кэш сборки · GitHub ещё не проверялся")
        else:
            self.release_status.setText("загружено с GitHub Releases · " + str(fetched)[:16].replace("T", " "))
        self._show_release_notes(self._selected_tag())

    def _choose_release(self, tag: str) -> None:
        self.version_tag_radio.setChecked(True)
        self.tag_edit.setText(tag)
        self._show_release_notes(tag)
        self._update_footer()

    def _show_release_notes(self, tag: str) -> None:
        if not hasattr(self, "release_notes"):
            return
        release = self._release_map().get(tag)
        if not release:
            self.release_notes.setText(f"Тег {tag or '—'} не найден в кэше релизов. Его можно ввести вручную, если такая версия опубликована в WPP.")
            return
        notes = (release.get("notes") or "").strip()
        if len(notes) > 520:
            notes = notes[:517].rstrip() + "…"
        self.release_notes.setText(f"{release.get('name') or tag}\n{notes or 'Описание релиза не загружено.'}")

    def _refresh_releases(self) -> None:
        if self._release_worker is not None:
            return
        self.refresh_releases_button.setEnabled(False)
        self.refresh_releases_button.setText("Загружаем…")
        self.release_status.setText("Запрос к GitHub Releases…")
        worker = FunctionWorker(lambda progress: self.core.fetch_releases())
        self._release_worker = worker
        worker.succeeded.connect(self._releases_loaded)
        worker.failed.connect(self._releases_failed)
        worker.finished.connect(self._releases_worker_done)
        worker.start()

    def _releases_loaded(self, result: dict) -> None:
        cache = self.core.cached_releases()
        self._populate_releases()
        if result.get("error"):
            self.release_status.setText("GitHub недоступен — показан кэш релизов")
        else:
            self.release_status.setText(f"Загружено с GitHub Releases · {len(result.get('releases', []))} версий")
        self._tag_changed()

    def _releases_failed(self, message: str, code: str, extra: dict) -> None:
        self.release_status.setText("Не удалось обновить список: " + message)

    def _releases_worker_done(self) -> None:
        if self._release_worker is not None:
            self._release_worker.deleteLater()
            self._release_worker = None
        self.refresh_releases_button.setEnabled(True)
        self.refresh_releases_button.setText("Проверить релизы")

    # ------------------------------------------------------------------
    # Шаг 3: параметры
    # ------------------------------------------------------------------
    def _build_params_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        lay.addWidget(label("Параметры установки", "h2"))
        lay.addWidget(label("Данные нужны установщику WPP для HTTPS-сертификата и входа в панель. Пароль сохраняется в защищённом хранилище и не показывается в журнале.", "muted", wrap=True))
        card = Card(margins=(18, 14, 18, 14), spacing=10)
        # Адрес
        self.target_mode_combo = QComboBox()
        self.target_mode_combo.addItem("Домен с A-записью на VPS", "domain")
        self.target_mode_combo.addItem("Публичный IPv4", "ip")
        self.target_mode_combo.currentIndexChanged.connect(self._target_mode_changed)
        card.body.addWidget(label("Адрес панели", "body"))
        card.body.addWidget(self.target_mode_combo)
        self.domain_container = QWidget()
        dl = QVBoxLayout(self.domain_container); dl.setContentsMargins(0, 0, 0, 0); dl.setSpacing(4)
        self.domain_edit = QLineEdit()
        self.domain_edit.setPlaceholderText("panel.example.com")
        self.domain_edit.textChanged.connect(self._params_changed)
        dl.addWidget(self.domain_edit)
        self.domain_tip = Banner(
            "A-запись домена должна указывать на публичный IPv4 этого VPS. В DNS-провайдере включите режим «Только DNS» (Cloudflare: серая тучка, DNS only), иначе выпуск сертификата и подключение могут не сработать.",
            "info", title="Домен: напоминание про «Только DNS»", wrap=True,
        )
        dl.addWidget(self.domain_tip)
        card.body.addWidget(self.domain_container)
        self.ip_container = QWidget()
        il = QVBoxLayout(self.ip_container); il.setContentsMargins(0, 0, 0, 0); il.setSpacing(4)
        self.ip_edit = QLineEdit()
        self.ip_edit.setPlaceholderText("203.0.113.10")
        self.ip_edit.textChanged.connect(self._params_changed)
        il.addWidget(self.ip_edit)
        il.addWidget(Banner("Установка по IPv4 поддерживается в WPP v3.0.0 и новее. Домен позже можно привязать в «Панель → Домен панели».", "info"))
        card.body.addWidget(self.ip_container)
        # Email + admin
        grid = QHBoxLayout()
        grid.setSpacing(12)
        ecol = QVBoxLayout(); ecol.setSpacing(4)
        ecol.addWidget(label("Email для сертификата (ACME)", "body"))
        self.email_edit = QLineEdit()
        self.email_edit.setPlaceholderText("admin@example.com")
        self.email_edit.textChanged.connect(self._params_changed)
        ecol.addWidget(self.email_edit)
        grid.addLayout(ecol, 1)
        lcol = QVBoxLayout(); lcol.setSpacing(4)
        lcol.addWidget(label("Логин администратора панели", "body"))
        self.login_edit = QLineEdit("admin")
        self.login_edit.setPlaceholderText("admin")
        self.login_edit.setMaxLength(64)
        self.login_edit.textChanged.connect(self._params_changed)
        lcol.addWidget(self.login_edit)
        grid.addLayout(lcol, 1)
        card.body.addLayout(grid)
        # Пароль
        card.body.addWidget(label("Пароль администратора панели", "body"))
        prow = QHBoxLayout(); prow.setSpacing(8)
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setPlaceholderText("Не короче 12 символов")
        self.password_edit.textChanged.connect(self._params_changed)
        prow.addWidget(self.password_edit, 1)
        self.show_password = QCheckBox("Показать")
        self.show_password.stateChanged.connect(lambda: self.password_edit.setEchoMode(QLineEdit.EchoMode.Normal if self.show_password.isChecked() else QLineEdit.EchoMode.Password))
        prow.addWidget(self.show_password)
        gen = button("Сгенерировать", icon_name="sparkles", variant="secondary")
        gen.clicked.connect(self._generate_password)
        prow.addWidget(gen)
        card.body.addLayout(prow)
        card.body.addWidget(label("Пароль передаётся установщику через stdin и не попадает в командную строку, журнал или предпросмотр.", "small", wrap=True))
        lay.addWidget(card)
        self.params_error = Banner("", "danger")
        self.params_error.setVisible(False)
        lay.addWidget(self.params_error)
        lay.addStretch(1)
        # начальная видимость
        self._target_mode_changed()
        self._apply_palette_to_params()
        return page

    def _apply_palette_to_params(self) -> None:
        pass

    def _target_mode_changed(self, *args) -> None:
        mode = self.target_mode_combo.currentData()
        self.domain_container.setVisible(mode == "domain")
        self.ip_container.setVisible(mode == "ip")
        self.params_error.setVisible(False)

    def _generate_password(self) -> None:
        self.password_edit.setText(generate_password())
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.show_password.setChecked(False)

    def _params_changed(self, *args) -> None:
        self.params_error.setVisible(False)
        self._update_footer()

    def _collect_params(self) -> dict | None:
        server = self.core.server(self.selected_server_id)
        if not server:
            self._param_error("Сервер не выбран")
            return None
        tag = self._selected_tag()
        try:
            tag = validate_tag(tag)
        except ValidationError as exc:
            self._param_error(str(exc))
            return None
        mode = self.target_mode_combo.currentData()
        try:
            if mode == "domain":
                target = validate_domain(self.domain_edit.text())
            else:
                target = validate_host(self.ip_edit.text())
                ipaddress.ip_address(target)
        except ValueError as exc:
            self._param_error(str(exc) if str(exc) else "Укажите корректный адрес панели")
            return None
        if mode == "ip" and version_key(tag) < (3, 0, 0):
            self._param_error("Установка по публичному IPv4 поддерживается только в WPP v3.0.0 и новее. Выберите более новый тег или укажите домен.")
            return None
        try:
            email = validate_email(self.email_edit.text())
            login = validate_panel_login(self.login_edit.text())
            password = validate_panel_password(self.password_edit.text())
        except ValidationError as exc:
            self._param_error(str(exc))
            return None
        return {"server_id": server["id"], "server": server, "tag": tag, "target": target, "target_mode": mode,
                "email": email, "admin_user": login, "admin_password": password}

    def _param_error(self, text: str) -> None:
        self.params_error.set_title("Проверьте параметры")
        self.params_error.set_text(text)
        self.params_error.setVisible(True)

    def _enter_command(self) -> None:
        params = self._collect_params()
        if not params:
            return
        self._install_params = params
        server = params["server"]
        tag = params["tag"]
        target = params["target"]
        email = params["email"]
        canonical = install_command(tag)
        env_command = (
            "wpp=$(curl -fsSL https://raw.githubusercontent.com/"
            f"{REPO_OWNER}/{REPO_NAME}/main/install.sh) && \\\n"
            f"env WEB_PANEL_PROXY_DOMAIN={shlex.quote(target)} \\\n"
            f"    WEB_PANEL_PROXY_ACME_EMAIL={shlex.quote(email)} \\\n"
            f'    bash -c "$wpp" -- {tag}\n\n'
            "# Логин и пароль администратора передаются установщику через stdin.\n"
            "# Пароль не отображается и не попадает в командную строку."
        )
        if params["target_mode"] == "ip":
            note = "Адрес — публичный IPv4. WPP v3.0.3 принимает его через WEB_PANEL_PROXY_DOMAIN и не запрашивает подтверждение по IP."
        else:
            note = "Домен должен иметь A-запись на этот VPS; в DNS включён режим «Только DNS»."
        self.command_note.setText(note)
        self.command_canonical.setPlainText(canonical)
        self.command_code.setPlainText(env_command)
        installed = bool(server.get("wpp_installed"))
        reinstall = installed
        self.command_warning.setVisible(reinstall)
        if reinstall:
            self.command_warning.set_tone("danger")
            self.command_warning.set_title("Переустановка с нуля")
            self.command_warning.set_text(
                f"WPP {server.get('wpp_version') or ''} на «{server['name']}» будет переустановлена. Перед запуском автоматически создаётся бэкап; "
                "после подтверждения команда установщика заменит панель, пользователей, подписки и настройки."
            )
        else:
            self.command_warning.set_tone("info")
            self.command_warning.set_title("Чистая установка")
            self.command_warning.set_text(
                "Выбран сервер без установленной WPP. Будет выполнена команда install.sh; перед запуском проверьте, что на сервере действительно нет важных данных панели."
            )
        summary = (
            f"Сервер: {server['name']} ({server['host']})\n"
            f"Версия: {tag}\n"
            f"Адрес панели: {target} ({'домен' if params['target_mode'] == 'domain' else 'IPv4'})\n"
            f"Email: {email}\n"
            f"Логин администратора: {params['admin_user']}\n"
            f"Пароль администратора: {'•' * 12} (скрыт; хранится в защищённом хранилище)"
        )
        self.command_summary.setPlainText(summary)
        self.command_confirm.setChecked(False)
        self.command_error.setVisible(False)
        self._go_step(3)

    # ------------------------------------------------------------------
    # Шаг 4: предпросмотр команды
    # ------------------------------------------------------------------
    def _build_command_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(9)
        lay.addWidget(label("Проверьте команду перед запуском", "h2"))
        lay.addWidget(label("Ниже — точная команда, которая будет выполнена на VPS от root. Пароль администратора в неё не входит.", "muted", wrap=True))
        cols = QHBoxLayout()
        cols.setSpacing(12)
        left = QVBoxLayout(); left.setSpacing(6)
        left.addWidget(label("Команда установки (с переменными окружения)", "h3"))
        self.command_code = QPlainTextEdit()
        self.command_code.setObjectName("code")
        self.command_code.setReadOnly(True)
        self.command_code.setMinimumHeight(132)
        self.command_code.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        left.addWidget(self.command_code)
        self.command_note = label("", "small", wrap=True)
        left.addWidget(self.command_note)
        left.addWidget(label("Команда из README (без переменных)", "h3"))
        self.command_canonical = QPlainTextEdit()
        self.command_canonical.setObjectName("code")
        self.command_canonical.setReadOnly(True)
        self.command_canonical.setFixedHeight(56)
        self.command_canonical.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        left.addWidget(self.command_canonical)
        cols.addLayout(left, 3)
        right = QVBoxLayout(); right.setSpacing(6)
        right.addWidget(label("Параметры", "h3"))
        self.command_summary = QPlainTextEdit()
        self.command_summary.setReadOnly(True)
        self.command_summary.setObjectName("code")
        self.command_summary.setMinimumHeight(132)
        self.command_summary.setStyleSheet(f"QPlainTextEdit {{ background: {palette()['card_alt']}; color: {palette()['text']}; font-family: 'Segoe UI', sans-serif; font-size: 12px; }}")
        right.addWidget(self.command_summary)
        right.addStretch(1)
        cols.addLayout(right, 2)
        lay.addLayout(cols)
        self.command_warning = Banner("", "info")
        lay.addWidget(self.command_warning)
        self.command_error = Banner("", "danger")
        self.command_error.setVisible(False)
        lay.addWidget(self.command_error)
        self.command_confirm = QCheckBox("Я проверил команду и параметры. Запустить установку WPP на выбранном сервере.")
        self.command_confirm.stateChanged.connect(self._update_footer)
        lay.addWidget(self.command_confirm)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Шаг 5: установка
    # ------------------------------------------------------------------
    def _build_installing_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("rocket", "violet", 44, 21), 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout(); col.setSpacing(2)
        self.installing_title = label("Установка WPP", "h2")
        col.addWidget(self.installing_title)
        self.installing_subtitle = label("", "muted", wrap=True)
        col.addWidget(self.installing_subtitle)
        head.addLayout(col, 1)
        self.install_badge = Badge("Выполняется", "info")
        head.addWidget(self.install_badge, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(head)
        self.install_progress = QProgressBar()
        self.install_progress.setRange(0, 0)
        self.install_progress.setTextVisible(False)
        self.install_progress.setFixedHeight(9)
        lay.addWidget(self.install_progress)
        self.install_status = label("Подготовка…", "muted")
        lay.addWidget(self.install_status)
        self.install_banner = Banner("", "info")
        self.install_banner.setVisible(False)
        lay.addWidget(self.install_banner)
        self.install_log = CollapsibleLog("Живой журнал установки", min_height=200)
        lay.addWidget(self.install_log, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        self.cancel_install_button = button("Отмена", icon_name="x", variant="dangerOutline")
        self.cancel_install_button.clicked.connect(self._cancel_install)
        row.addWidget(self.cancel_install_button)
        lay.addLayout(row)
        return page

    def _build_done_step(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.setSpacing(10)
        lay.addSpacing(10)
        lay.addWidget(IconTile("check-circle", "accent", 72, 34), 0, Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(label("WPP установлена", "h1", align=Qt.AlignmentFlag.AlignCenter))
        self.done_subtitle = label("", "muted", wrap=True, align=Qt.AlignmentFlag.AlignCenter)
        self.done_subtitle.setMaximumWidth(640)
        lay.addWidget(self.done_subtitle, 0, Qt.AlignmentFlag.AlignCenter)
        card = QFrame()
        card.setObjectName("cardAlt")
        card.setMaximumWidth(680)
        cl = QVBoxLayout(card)
        cl.setContentsMargins(18, 14, 18, 14)
        cl.setSpacing(7)
        self.done_rows = QVBoxLayout()
        self.done_rows.setSpacing(6)
        cl.addLayout(self.done_rows)
        url_row = QHBoxLayout()
        self.done_url = QLineEdit()
        self.done_url.setReadOnly(True)
        self.done_url.setObjectName("code")
        self.done_url.setStyleSheet(f"QLineEdit {{ background: {palette()['bg_elev']}; font-family: Consolas, monospace; }}")
        url_row.addWidget(self.done_url, 1)
        copy_url = button("Скопировать", icon_name="copy", variant="secondary")
        copy_url.clicked.connect(self._copy_url)
        url_row.addWidget(copy_url)
        cl.addWidget(label("HTTPS-адрес панели", "small"))
        cl.addLayout(url_row)
        lay.addWidget(card, 0, Qt.AlignmentFlag.AlignCenter)
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addStretch(1)
        again = button("Новая установка", icon_name="plus", variant="secondary")
        again.clicked.connect(lambda: self.reset_flow({}))
        row.addWidget(again)
        dash = button("На дашборд", icon_name="dashboard", variant="secondary")
        dash.clicked.connect(lambda: self.ctx.navigate.emit("dashboard", {}))
        row.addWidget(dash)
        open_btn = button("Открыть панель", icon_name="external", variant="primary")
        open_btn.clicked.connect(self._open_installed_panel)
        row.addWidget(open_btn)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Управление шагами
    # ------------------------------------------------------------------
    def _go_step(self, step: int) -> None:
        self.step = step
        self.stack.setCurrentIndex(step)
        self.stepper.set_current(step)
        self.footer.setVisible(step < len(STEPS))
        if step == 0:
            self._populate_servers()
        elif step == 1:
            self._version_mode_changed()
        elif step == 2:
            server = self.core.server(self.selected_server_id)
            if server:
                # если сервер сменился с прошлого захода, обновим подсказку и адрес
                current_host = self.domain_edit.text().strip() or self.ip_edit.text().strip()
                if current_host not in (server.get("host"), server.get("domain")):
                    self._prefill_for_server(server)
        self._update_footer()

    def _update_footer(self) -> None:
        if not hasattr(self, "footer") or self.step >= len(STEPS):
            return
        self.footer.setVisible(True)
        self.step_label.setText(f"Шаг {self.step + 1} из {len(STEPS)} · {STEPS[self.step]}")
        self.back_button.setVisible(self.step in (1, 2, 3))
        self.back_button.setEnabled(not self._running)
        if self.step == 0:
            server = self.core.server(self.selected_server_id) if self.selected_server_id else None
            enabled = bool(server and server.get("linked"))
            if server and server.get("wpp_installed"):
                enabled = enabled and self.reinstall_ack.isChecked()
            self.next_button.setText("Далее: версия")
            self.next_button.setEnabled(enabled and not self._running)
            self.next_button.setIcon(self._icon("arrow-right"))
        elif self.step == 1:
            self.next_button.setText("Далее: параметры")
            self.next_button.setEnabled(bool(re.fullmatch(r"v\d+\.\d+\.\d+", self._selected_tag())) and not self._running)
            self.next_button.setIcon(self._icon("arrow-right"))
        elif self.step == 2:
            self.next_button.setText("Предпросмотр команды")
            self.next_button.setEnabled(bool(self.selected_server_id) and not self._running)
            self.next_button.setIcon(self._icon("arrow-right"))
        elif self.step == 3:
            self.next_button.setText("Запустить установку")
            self.next_button.setEnabled(self.command_confirm.isChecked() and not self._running)
            self.next_button.setIcon(self._icon("play"))
        self.next_button.setIconSize(QSize(16, 16))

    @staticmethod
    def _icon(name: str):
        from ..icons import icon
        return icon(name, palette()["accent_ink"], 16)

    def _back(self) -> None:
        if self._running:
            return
        if self.step > 0:
            self._go_step(self.step - 1)

    def _next(self) -> None:
        if self._running:
            return
        if self.step == 0:
            server = self.core.server(self.selected_server_id) if self.selected_server_id else None
            if not server:
                return
            if server.get("wpp_installed") and not self.reinstall_ack.isChecked():
                return
            self._go_step(1)
        elif self.step == 1:
            if not re.fullmatch(r"v\d+\.\d+\.\d+", self._selected_tag()):
                self.version_error.set_title("Некорректный тег")
                self.version_error.set_text("Укажите стабильный тег в формате vX.Y.Z, например v3.0.3.")
                self.version_error.setVisible(True)
                return
            self._go_step(2)
        elif self.step == 2:
            if self._collect_params() is not None:
                self._enter_command()
        elif self.step == 3:
            if not self.command_confirm.isChecked():
                return
            self._start_install()

    # ------------------------------------------------------------------
    # Установка
    # ------------------------------------------------------------------
    def _start_install(self) -> None:
        params = self._collect_params()
        if not params:
            self._go_step(2)
            return
        server = params["server"]
        if server.get("wpp_installed"):
            confirm = ConfirmDialog(
                self, "Переустановить WPP с нуля?",
                f"На сервере «{server['name']}» ({server['host']}) будет выполнена переустановка WPP. Текущая панель, пользователи, подписки, ключи и настройки будут заменены. "
                "Это действие нельзя отменить.",
                confirm_text="Переустановить", tone="danger", icon_name="alert", require_text="ПЕРЕУСТАНОВИТЬ",
                checkbox_text="Я понимаю последствия. Автоматический бэкап будет создан перед переустановкой.",
                details="Только после этого подтверждения будет запущена команда install.sh. При ошибке установка остановится; резервная копия останется в приложении.",
            )
            self._dialogs.append(confirm)
            try:
                result = confirm.exec()
            finally:
                if confirm in self._dialogs:
                    self._dialogs.remove(confirm)
            if result != ConfirmDialog.DialogCode.Accepted or not confirm.confirmed:
                return
        self._install_params = params
        self._launch_install()

    def _launch_install(self) -> None:
        params = self._install_params
        if not params:
            return
        server = params["server"]
        self._cancelled = False
        self._running = True
        self.step = 4
        self.stack.setCurrentIndex(4)
        self.stepper.set_current(4)
        self.footer.setVisible(False)
        self.install_log.clear_log()
        self.install_log.title_label.setText("Живой журнал установки")
        self.install_progress.setRange(0, 0)
        self.install_status.setText("Подготовка сервера…")
        self.install_status.setStyleSheet(f"color: {palette()['muted']};")
        self.creating_banner = None
        self.install_banner.setVisible(False)
        self.install_badge.setText("Выполняется")
        self.install_badge.set_tone("info")
        self.cancel_install_button.setEnabled(True)
        self.installing_title.setText("Установка WPP " + params["tag"])
        self.installing_subtitle.setText(f"{server['name']} · {server['host']} · панель https://{params['target']}")
        self.install_log.append_line(f"[{datetime.now().strftime('%H:%M:%S')}] Запуск установки WPP {params['tag']} на {server['name']} ({server['host']})")
        self.install_log.append_line(f"Адрес панели: https://{params['target']} ({'домен' if params['target_mode'] == 'domain' else 'IPv4'}); email: {params['email']}")
        if params.get("target_mode") == "ip":
            self.install_log.append_line("WPP v3.0.0+: публичный IPv4 принимается установщиком через WEB_PANEL_PROXY_DOMAIN.")
        if server.get("wpp_installed"):
            self.install_log.append_line("Перед переустановкой будет создан бэкап. Требуется подтверждение пользователя (уже получено).")
        allow_reinstall = bool(server.get("wpp_installed"))
        fn = (lambda progress: self.core.install_panel(
            params["server_id"], tag=params["tag"], target=params["target"], target_mode=params["target_mode"],
            email=params["email"], admin_user=params["admin_user"], admin_password=params["admin_password"],
            allow_reinstall=allow_reinstall, progress=progress, tmp_workaround=self._tmp_workaround,
        ))
        worker = FunctionWorker(fn)
        self._install_worker = worker
        worker.progress.connect(self._install_progress)
        worker.succeeded.connect(self._install_succeeded)
        worker.failed.connect(self._install_failed)
        worker.finished.connect(self._install_worker_done)
        worker.start()

    def _install_progress(self, event) -> None:
        text = str(event)
        self.install_log.append_line(text)
        m = re.search(r"(\d{1,3})\s*%", text)
        if m:
            self.install_progress.setRange(0, 100)
            self.install_progress.setValue(max(0, min(100, int(m.group(1)))))
            self.install_status.setText(text.split("]", 1)[-1].strip())

    def _install_succeeded(self, result: dict) -> None:
        self._running = False
        if self._cancelled:
            self._finish_cancelled()
            return
        self._tmp_workaround = False
        self._cancel_reason = ""
        self.result = result
        self._show_done(result)

    def _install_failed(self, message: str, code: str, extra: dict) -> None:
        self._running = False
        if self._cancelled:
            self._finish_cancelled()
            return
        self.install_badge.setText("Ошибка")
        self.install_badge.set_tone("danger")
        self.install_progress.setRange(0, 100)
        self.install_progress.setValue(0)
        self.install_status.setText("Установка прервана")
        self.install_status.setStyleSheet(f"color: {palette()['danger']}; font-weight: 600;")
        self.install_banner.set_tone("danger")
        self.install_banner.set_title("Установка не завершена")
        self.install_banner.set_text(message)
        self.install_banner.setVisible(True)
        self.install_log.append_line("")
        self.install_log.append_line("[ошибка] " + message)
        self.cancel_install_button.setVisible(True)
        self.cancel_install_button.setEnabled(True)
        self.cancel_install_button.setText("Вернуться к параметрам")
        # Диалог с обходным путём при /tmp
        retry = ""
        if code == "tmp_full":
            retry = extra.get("retry_command", "") or ""
        dialog = MessageDialog(
            self, "Установка прервана" if code != "tmp_full" else "Заполнен /tmp — есть обходной путь",
            message + ("\n\nМожно повторить установку с TMPDIR=/var/tmp: рабочие файлы установщика будут размещены в /var/tmp." if code == "tmp_full" else ""),
            tone="danger" if code != "tmp_full" else "warn", icon_name="alert",
            primary_text="Закрыть", secondary_text="Применить исправление" if code == "tmp_full" else "",
            details=("Команда обходного пути:\n" + retry) if retry else "",
            hint="Перед повтором убедитесь, что в /var/tmp достаточно свободного места." if code == "tmp_full" else "",
        )
        self._dialogs.append(dialog)
        try:
            dialog.exec()
        finally:
            if dialog in self._dialogs:
                self._dialogs.remove(dialog)
        if code == "tmp_full" and dialog.choice == 1:
            self._tmp_workaround = True
            QTimer.singleShot(120, self._launch_install)

    def _install_worker_done(self) -> None:
        if self._install_worker is not None:
            self._install_worker.deleteLater()
            self._install_worker = None

    def _cancel_install(self) -> None:
        if not self._running:
            # после ошибки кнопка возвращает к параметрам
            self._go_step(2)
            return
        params = self._install_params
        server = params.get("server") or {}
        message = (
            "Остановить отображение установки? Удалённая команда уже выполняется на VPS и может продолжиться после закрытия мастера. "
            "Если установка завершится, результат не будет автоматически применён в приложении — пересканируйте сервер позже."
            if not server.get("demo") else
            "Прервать демонстрационную установку? Действие будет отменено до завершения."
        )
        if not self.confirm("Отменить установку?", message, confirm_text="Отменить установку", cancel_text="Продолжить установку", tone="warn", icon_name="alert"):
            return
        self._cancelled = True
        self.cancel_install_button.setEnabled(False)
        self.install_badge.setText("Отмена запрошена")
        self.install_badge.set_tone("warn")
        self.install_banner.set_tone("warn")
        self.install_banner.set_title("Отмена запрошена")
        self.install_banner.set_text("Ожидаем завершения текущего шага. На реальном VPS установщик может продолжить работу; после завершения проверьте сервер пересканированием.")
        self.install_banner.setVisible(True)
        self.install_log.append_line("Отмена запрошена пользователем.")

    def _finish_cancelled(self) -> None:
        self._running = False
        self._cancelled = False
        self._tmp_workaround = False
        self.toast("Установка отменена в интерфейсе. Проверьте состояние сервера пересканированием", "warn")
        self._go_step(2)

    def _show_done(self, result: dict) -> None:
        self.step = 5
        self.stack.setCurrentIndex(5)
        self.stepper.set_current(len(STEPS))
        self.footer.setVisible(False)
        self._running = False
        self._cancel_reason = ""
        server = self.core.server(result.get("server_id", "")) or {}
        params = self._install_params
        self.done_subtitle.setText(
            f"WPP {result.get('version')} установлена на «{server.get('name', '—')}». "
            "Данные входа сохранены в защищённом хранилище ОС; пароль не показывается в журнале."
        )
        clear_layout(self.done_rows)
        for key, value in (
            ("Сервер", f"{server.get('name', '—')} · {server.get('host', '—')}"),
            ("Версия WPP", result.get("version", "—")),
            ("Логин администратора", result.get("login", "—")),
            ("Пароль", "сохранён в защищённом хранилище (не отображается)"),
            ("Резервная копия", "создана перед переустановкой" if result.get("backup_id") else "не требовалась (чистая установка)"),
        ):
            row = QHBoxLayout()
            row.addWidget(label(key, "muted"))
            row.addStretch(1)
            row.addWidget(label(str(value), "body"))
            self.done_rows.addLayout(row)
        self.done_url.setText(result.get("panel_url", ""))
        self.result = result
        self.ctx.toast.emit(f"WPP {result.get('version')} установлена", "success")

    def _copy_url(self) -> None:
        from PySide6.QtGui import QGuiApplication
        QGuiApplication.clipboard().setText(self.done_url.text())
        self.toast("HTTPS-адрес панели скопирован", "success")

    def _open_installed_panel(self) -> None:
        if not self.result:
            return
        server = self.core.server(self.result.get("server_id", ""))
        if server:
            _open_panel(self, self.ctx, server)

    # ------------------------------------------------------------------
    # Вход/сброс
    # ------------------------------------------------------------------
    def reset_flow(self, payload: dict | None = None) -> None:
        if self._running:
            return
        self._payload = dict(payload or {})
        self.step = 0
        self.result = None
        self.selected_server_id = ""
        self._tmp_workaround = False
        self._cancelled = False
        self.command_confirm.setChecked(False)
        self.reinstall_ack.setChecked(False)
        self._go_step(0)

    def on_payload(self, payload) -> None:
        if self._running:
            if payload:
                self.toast("Дождитесь завершения текущей установки", "warn")
            return
        payload = payload if isinstance(payload, dict) else {}
        if not payload:
            self._payload = {}
            self._allow_installed = False
            self._go_step(0)
            return
        self.reset_flow(payload)

    def on_show(self) -> None:
        if self._running:
            return
        if self.step == 0:
            self._populate_servers()

    # ------------------------------------------------------------------
    # Совместимость с BasePage
    # ------------------------------------------------------------------
    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)

    def closeEvent(self, event) -> None:  # noqa: N802
        super().closeEvent(event)
