# -*- coding: utf-8 -*-
"""Дополнительные возможности WPP: домен, пароль, бэкап, OpenFlux, CDN, маршрутизация."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QFileDialog, QHBoxLayout, QLineEdit,
    QPlainTextEdit, QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
)

from .dialogs import ConfirmDialog, MessageDialog, OperationDialog
from .security import validate_domain
from .widgets import Banner, IconTile, button, label, setup_table


ROUTING_FLAGS = (
    ("ru_direct", "Российские сайты напрямую"),
    ("private_direct", "Локальные сети напрямую"),
    ("youtube_proxy", "YouTube через VPN"),
    ("push_proxy", "Push Apple/Google через VPN"),
    ("captive_direct", "Проверка интернета напрямую"),
    ("block_bittorrent", "Блокировать BitTorrent"),
    ("split_dns", "Раздельный DNS"),
)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


class OpenFluxProfileDialog(QDialog):
    """Создание/редактирование профиля OpenFlux."""

    def __init__(self, parent: QWidget | None, *, profile: dict | None = None):
        super().__init__(parent)
        self.profile = dict(profile or {})
        self.setWindowTitle("Профиль OpenFlux")
        self.setModal(True)
        self.setMinimumWidth(560)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(10)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("box", "violet", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Профиль OpenFlux", "h2"))
        col.addWidget(label(
            "Токены MAX не показываются после сохранения. Для транспорта oneme введите их заново при изменении.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        form = QVBoxLayout()
        form.setSpacing(6)
        self.name_edit = QLineEdit(str(self.profile.get("name", "")))
        self.name_edit.setPlaceholderText("Например, OpenFlux · телефон")
        self.url_edit = QLineEdit(str(self.profile.get("url", "")))
        self.url_edit.setPlaceholderText("Ссылка на документ/конференцию (для yandex/mailru/telemost)")
        self.platform_combo = QComboBox()
        for value, caption in (("android", "Android"), ("ios", "iOS")):
            self.platform_combo.addItem(caption, value)
        self.platform_combo.setCurrentIndex(max(0, self.platform_combo.findData(str(self.profile.get("platform", "android")))))
        self.transport_combo = QComboBox()
        for value, caption in (("yandex", "Яндекс Документы"), ("mailru", "Mail.ru Документы"),
                               ("telemost", "Яндекс Телемост"), ("oneme", "MAX")):
            self.transport_combo.addItem(caption, value)
        self.transport_combo.setCurrentIndex(max(0, self.transport_combo.findData(str(self.profile.get("transport", "yandex")))))
        self.max_server_edit = QLineEdit(str(self.profile.get("max_server_token", "") or ""))
        self.max_server_edit.setPlaceholderText("Только для MAX (oneme)")
        self.max_client_edit = QLineEdit(str(self.profile.get("max_client_token", "") or ""))
        self.max_client_edit.setPlaceholderText("Только для MAX (oneme)")
        self.max_uid_edit = QLineEdit(str(self.profile.get("max_uid", "") or ""))
        self.max_uid_edit.setPlaceholderText("Только для MAX (oneme)")
        for text, widget in (("Имя", self.name_edit), ("Ссылка на документ", self.url_edit),
                             ("Платформа", self.platform_combo), ("Транспорт", self.transport_combo),
                             ("Токен серверного аккаунта MAX", self.max_server_edit),
                             ("Токен клиентского аккаунта MAX", self.max_client_edit),
                             ("max_uid", self.max_uid_edit)):
            form.addWidget(label(text + (":" if text else ""), "small"))
            form.addWidget(widget)
        outer.addLayout(form)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = button("Отмена", variant="secondary")
        cancel.clicked.connect(self.reject)
        save = button("Сохранить профиль", icon_name="check", variant="primary")
        save.clicked.connect(self._save)
        row.addWidget(cancel)
        row.addWidget(save)
        outer.addLayout(row)

    def _save(self) -> None:
        if not self.name_edit.text().strip():
            MessageDialog(self, "Не указано имя", "Введите имя профиля OpenFlux.", tone="warn", icon_name="info").exec()
            return
        self.accept()

    def values(self) -> dict:
        return {
            "profile_id": str(self.profile.get("id", "") or ""),
            "name": self.name_edit.text().strip(),
            "url": self.url_edit.text().strip(),
            "platform": str(self.platform_combo.currentData() or "android"),
            "transport": str(self.transport_combo.currentData() or "yandex"),
            "max_server_token": self.max_server_edit.text().strip(),
            "max_client_token": self.max_client_edit.text().strip(),
            "max_uid": self.max_uid_edit.text().strip(),
        }


class PanelExtrasDialog(QDialog):
    """Окно дополнительных функций установленной панели WPP."""

    def __init__(self, parent: QWidget | None, ctx, server: dict, state: dict):
        super().__init__(parent)
        self.ctx = ctx
        self.core = ctx.core
        self.server = dict(server)
        self.server_id = str(server["id"])
        self.readonly = str(server.get("management_mode", "manage")) == "readonly"
        self.state = dict(state or {})
        self._routing_connections: list[dict] = []
        self._cdn_users: list[dict] = []
        self._openflux_profiles: list[dict] = []
        self._filling = False
        self.setWindowTitle("Дополнительные функции WPP")
        self.setModal(True)
        self.resize(940, 760)
        self.setMinimumSize(820, 620)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 20, 22, 18)
        outer.setSpacing(10)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("sliders", "blue", 42, 20))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label("Дополнительные функции WPP", "h2"))
        col.addWidget(label(
            f"{server.get('name', '')} · {self.state.get('version', '')}. Операции идут через API панели по SSH. "
            "Домен, пароль, резервная копия, OpenFlux, CDN Doctor и маршрутизация.",
            "muted", wrap=True,
        ))
        head.addLayout(col, 1)
        outer.addLayout(head)
        if self.readonly:
            outer.addWidget(Banner(
                "Режим «Только мониторинг»: можно смотреть состояние, скачивать резервную копию и запускать CDN-диагностику. "
                "Изменения отключены.",
                "warn", icon_name="eye",
            ))
        self.state_status = label("", "small")
        outer.addWidget(self.state_status)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.addTab(self._build_domain_tab(), "Домен")
        self.tabs.addTab(self._build_password_tab(), "Пароль")
        self.tabs.addTab(self._build_backup_tab(), "Резервная копия")
        self.tabs.addTab(self._build_openflux_tab(), "OpenFlux")
        self.tabs.addTab(self._build_cdn_tab(), "CDN Doctor")
        self.tabs.addTab(self._build_routing_tab(), "Маршрутизация")
        outer.addWidget(self.tabs, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        close = button("Закрыть", variant="secondary")
        close.clicked.connect(self.accept)
        row.addWidget(close)
        outer.addLayout(row)
        self._fill_from_state()

    # ------------------------------------------------------------------
    # Общие помощники
    # ------------------------------------------------------------------
    def _run_operation(self, *, title: str, description: str, fn, success_text: str,
                       on_success=None) -> None:
        captured: dict = {}

        def capture(result):
            captured["result"] = result
            if on_success:
                on_success(result)

        dialog = OperationDialog(
            self, title=title, icon_name="sliders", tone="blue", description=description,
            fn=fn, success_text=success_text, on_success=capture,
        )
        dialog.exec()
        result = captured.get("result")
        if result is None:
            return
        if isinstance(result, dict) and result.get("refresh_error"):
            self.ctx.toast.emit("Операция выполнена, но карта не обновлена: " + str(result["refresh_error"]), "warn")
        else:
            self.ctx.toast.emit(success_text, "success")
        self.ctx.data_changed.emit("servers")
        self._reload_state()

    def _reload_state(self) -> None:
        try:
            self.state = self.core.panel_state(self.server_id) or {}
        except Exception as exc:  # noqa: BLE001
            self.state_status.setText("Не удалось обновить состояние: " + str(exc)[:240])
            return
        self.state_status.setText("")
        self._fill_from_state()

    def _fill_from_state(self) -> None:
        self._filling = True
        try:
            self._fill_domain()
            self._fill_openflux()
            self._fill_cdn()
            self._fill_routing()
        finally:
            self._filling = False
        self._routing_connection_changed()

    # ------------------------------------------------------------------
    # Домен
    # ------------------------------------------------------------------
    def _build_domain_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "WPP 3.0.3 позволяет подключить домен только к панели, которая ещё работает по IP. "
            "Смена уже подключённого домена выполняется в веб-панели WPP.",
            "info", icon_name="globe",
        ))
        self.domain_info = label("", "body", wrap=True)
        lay.addWidget(self.domain_info)
        self.domain_url = QLineEdit()
        self.domain_url.setReadOnly(True)
        self.domain_url.setPlaceholderText("Адрес панели не определён")
        lay.addWidget(label("Текущий адрес панели", "small"))
        lay.addWidget(self.domain_url)
        self.domain_attach_box = QWidget()
        box_lay = QVBoxLayout(self.domain_attach_box)
        box_lay.setContentsMargins(0, 10, 0, 0)
        box_lay.setSpacing(6)
        box_lay.addWidget(label("Новый домен", "small"))
        self.new_domain_edit = QLineEdit()
        self.new_domain_edit.setPlaceholderText("panel.example.com — A-запись должна указывать на IP этого VPS")
        box_lay.addWidget(self.new_domain_edit)
        self.domain_attach_button = button("Подключить домен", icon_name="globe", variant="primary")
        self.domain_attach_button.clicked.connect(self._attach_domain)
        self.domain_attach_button.setEnabled(not self.readonly)
        box_lay.addWidget(self.domain_attach_button)
        lay.addWidget(self.domain_attach_box)
        self.domain_attach_note = label("", "small", wrap=True)
        lay.addWidget(self.domain_attach_note)
        lay.addStretch(1)
        return tab

    def _fill_domain(self) -> None:
        domain = str(self.state.get("domain", "") or "").strip()
        panel_path = str(self.state.get("panel_path", "") or "")
        url = f"https://{domain}{panel_path}" if domain and not _is_ip(domain) else (
            f"https://{domain}{panel_path}" if domain else ""
        )
        if domain:
            if _is_ip(domain):
                self.domain_info.setText(f"Панель работает по IP: {domain}. Домен можно подключить ниже.")
            else:
                self.domain_info.setText(f"Подключён домен: {domain}")
        else:
            self.domain_info.setText("Домен панели не определён; панель может работать по IP.")
        self.domain_url.setText(url)
        can_attach = (not domain) or _is_ip(domain)
        self.domain_attach_box.setVisible(can_attach)
        self.domain_attach_button.setEnabled(can_attach and not self.readonly)
        if can_attach:
            self.domain_attach_note.setText(
                "Перед подключением направьте A-запись домена на IP VPS (без проксирования). "
                "После переноса панель будет доступна по новому адресу."
                if not self.readonly else "В режиме «Только мониторинг» подключение домена отключено."
            )
        else:
            self.domain_attach_note.setText(
                "Домен уже подключён. Смена домена в WPP 3.0.3 выполняется через веб-панель."
            )

    def _attach_domain(self) -> None:
        if self.readonly:
            return
        raw = self.new_domain_edit.text().strip()
        try:
            domain = validate_domain(raw)
        except Exception as exc:  # noqa: BLE001
            MessageDialog(self, "Некорректный домен", str(exc) or "Введите домен, например panel.example.com",
                          tone="warn", icon_name="globe").exec()
            return
        if not ConfirmDialog(
            self, "Подключить домен панели?",
            f"Панель WPP перейдёт на https://{domain}. Убедитесь, что A-запись домена уже указывает на IP VPS. "
            "После переноса потребуется новый вход по адресу домена; ключи и пользователи сохраняются.",
            confirm_text="Подключить", tone="warn", icon_name="globe",
            checkbox_text="Я понимаю, что панель временно перезапустится и будет доступна по новому адресу.",
            details="Смена домена — операция самой панели WPP. При ошибке DNS она сообщит причину; проверьте состояние позже.",
        ).exec() != ConfirmDialog.DialogCode.Accepted:
            return
        self._run_operation(
            title="Подключение домена WPP",
            description=f"Панель WPP подключает домен {domain}: проверка DNS, сертификат и переключение адреса.",
            fn=lambda progress: self.core.attach_panel_domain(self.server_id, domain, progress=progress),
            success_text="Домен подключён (или результат уточняется в панели)",
        )

    # ------------------------------------------------------------------
    # Пароль панели
    # ------------------------------------------------------------------
    def _build_password_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "Смена пароля администратора панели WPP завершит все веб-сессии панели. "
            "Ключи, пользователи и подписки сохраняются. Новый пароль хранится в защищённом хранилище приложения.",
            "warn", icon_name="shield",
        ))
        self.password_new = QLineEdit()
        self.password_new.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_new.setPlaceholderText("От 3 до 256 символов")
        self.password_new.setEnabled(not self.readonly)
        self.password_repeat = QLineEdit()
        self.password_repeat.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_repeat.setPlaceholderText("Повторите пароль")
        self.password_repeat.setEnabled(not self.readonly)
        lay.addWidget(label("Новый пароль администратора", "small"))
        lay.addWidget(self.password_new)
        lay.addWidget(label("Повтор пароля", "small"))
        lay.addWidget(self.password_repeat)
        self.password_button = button("Сменить пароль панели", icon_name="shield", variant="primary")
        self.password_button.clicked.connect(self._change_password)
        self.password_button.setEnabled(not self.readonly)
        lay.addWidget(self.password_button)
        self.password_note = label(
            "После смены пароля приложение продолжит работу через ключ сессии панели.",
            "small", wrap=True,
        )
        lay.addWidget(self.password_note)
        lay.addStretch(1)
        return tab

    def _change_password(self) -> None:
        if self.readonly:
            return
        password = self.password_new.text()
        if len(password) < 3:
            MessageDialog(self, "Слишком короткий пароль", "Пароль панели должен содержать минимум 3 символа.",
                          tone="warn", icon_name="shield").exec()
            return
        if password != self.password_repeat.text():
            MessageDialog(self, "Пароли не совпадают", "Введите одинаковый пароль в оба поля.",
                          tone="warn", icon_name="shield").exec()
            return
        if not ConfirmDialog(
            self, "Сменить пароль панели WPP?",
            "Пароль администратора панели будет изменён. Все текущие веб-сессии панели завершатся; "
            "для входа в веб-панель используйте новый пароль. Приложение продолжит управление через ключ сессии.",
            confirm_text="Сменить пароль", tone="danger", icon_name="shield",
            checkbox_text="Я понимаю, что все веб-сессии панели будут завершены и понадобится новый вход.",
            details="Пароль не записывается в журнал и передаётся панели только по SSH.",
        ).exec() != ConfirmDialog.DialogCode.Accepted:
            return
        self._run_operation(
            title="Смена пароля панели WPP",
            description="Панель WPP проверит длину пароля, сохранит новый хеш и завершит активные сессии.",
            fn=lambda progress: self.core.change_panel_password(self.server_id, password, progress=progress),
            success_text="Пароль панели изменён",
        )
        self.password_new.clear()
        self.password_repeat.clear()

    # ------------------------------------------------------------------
    # Резервная копия WPP
    # ------------------------------------------------------------------
    def _build_backup_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "Это штатная резервная копия самой панели WPP в формате ZIP (клиенты, подписки, ключи, подключения, ноды, OpenFlux, сайт и учётная запись панели). "
            "Архив содержит пароль и секреты — храните его защищённо. Восстановление заменяет текущие настройки панели.",
            "info", icon_name="shield",
        ))
        self.backup_download_button = button("Скачать копию WPP (ZIP)…", icon_name="download", variant="primary")
        self.backup_download_button.clicked.connect(self._download_panel_backup)
        lay.addWidget(self.backup_download_button)
        self.backup_restore_button = button("Восстановить из ZIP WPP…", icon_name="upload", variant="dangerOutline")
        self.backup_restore_button.clicked.connect(self._restore_panel_backup)
        self.backup_restore_button.setEnabled(not self.readonly)
        lay.addWidget(self.backup_restore_button)
        if self.readonly:
            lay.addWidget(label("Восстановление отключено в режиме «Только мониторинг».", "small"))
        self.backup_status = label("", "small", wrap=True)
        lay.addWidget(self.backup_status)
        lay.addStretch(1)
        return tab

    def _download_panel_backup(self) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        target, _ = QFileDialog.getSaveFileName(
            self, "Сохранить резервную копию WPP",
            str(self.core.data_dir / f"wpp-settings-{stamp}.zip"), "ZIP-архив (*.zip)",
        )
        if not target:
            return
        if not target.lower().endswith(".zip"):
            target += ".zip"
        captured: dict = {}

        dialog = OperationDialog(
            self, title="Резервная копия WPP", icon_name="download", tone="blue",
            description="Панель WPP собирает собственный ZIP-архив настроек и передаёт его через SSH. Архив содержит секреты.",
            fn=lambda progress: self.core.download_panel_backup(self.server_id, target, progress=progress),
            success_text="Резервная копия WPP скачана",
            on_success=lambda result: captured.setdefault("result", result),
        )
        dialog.exec()
        result = captured.get("result")
        if result:
            self.backup_status.setText(f"Сохранено: {result.get('path')} · {result.get('size')} байт")
            self.ctx.toast.emit("Резервная копия WPP скачана", "success")

    def _restore_panel_backup(self) -> None:
        if self.readonly:
            return
        source, _ = QFileDialog.getOpenFileName(
            self, "Выберите ZIP-архив WPP", str(self.core.data_dir), "ZIP-архив (*.zip)",
        )
        if not source:
            return
        if not ConfirmDialog(
            self, "Восстановить резервную копию WPP?",
            "Текущие настройки панели будут заменены данными из архива: пользователи, подключения, подписки, ноды, OpenFlux, сайт и пароль администратора. "
            "Службы кратковременно перезапустятся. Действие необратимо для текущих настроек.",
            confirm_text="Восстановить", tone="danger", icon_name="upload",
            require_text="ВОССТАНОВИТЬ",
            checkbox_text="Я понимаю, что текущие настройки WPP будут заменены резервной копией.",
            details="Архив должен быть штатной резервной копией WPP (ZIP, до 16 МБ). После восстановления пароль входа в веб-панель будет из архива.",
        ).exec() != ConfirmDialog.DialogCode.Accepted:
            return
        self._run_operation(
            title="Восстановление резервной копии WPP",
            description="Панель WPP проверит ZIP-архив, заменит настройки и перезапустит службы. После этого приложение пересканирует сервер.",
            fn=lambda progress: self.core.restore_panel_backup(self.server_id, source, progress=progress),
            success_text="Резервная копия WPP восстановлена",
        )
        self.backup_status.setText("Восстановление завершено; проверьте панель и пересканируйте сервер.")

    # ------------------------------------------------------------------
    # OpenFlux
    # ------------------------------------------------------------------
    def _build_openflux_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "OpenFlux — отдельный транспорт панели WPP. Настройки документа и ключа применяются панелью; "
            "профили можно создавать, изменять, включать, ротировать и удалять.",
            "info", icon_name="box",
        ))
        self.openflux_state = label("", "body", wrap=True)
        lay.addWidget(self.openflux_state)
        lay.addWidget(label("Ссылка на документ", "small"))
        self.openflux_url_edit = QLineEdit()
        self.openflux_url_edit.setPlaceholderText("Документ Яндекс/Mail.ru или конференция Telemost")
        lay.addWidget(self.openflux_url_edit)
        self.openflux_ios_check = QCheckBox("Совместимость с iOS")
        lay.addWidget(self.openflux_ios_check)
        row = QHBoxLayout()
        self.openflux_save = button("Сохранить", icon_name="check", variant="primary")
        self.openflux_save.clicked.connect(self._save_openflux)
        self.openflux_enable = button("Включить", icon_name="power")
        self.openflux_enable.clicked.connect(lambda: self._openflux_main_action("enable"))
        self.openflux_disable = button("Выключить", icon_name="power")
        self.openflux_disable.clicked.connect(lambda: self._openflux_main_action("disable"))
        self.openflux_rotate = button("Перевыпустить ключ", icon_name="refresh")
        self.openflux_rotate.clicked.connect(lambda: self._openflux_main_action("rotate"))
        for widget in (self.openflux_save, self.openflux_enable, self.openflux_disable, self.openflux_rotate):
            widget.setEnabled(not self.readonly)
            row.addWidget(widget)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addWidget(label("Дополнительные профили OpenFlux", "small"))
        self.openflux_table = QTableWidget()
        setup_table(self.openflux_table, ["Имя", "Платформа", "Состояние", "ID"], stretch_col=0, row_height=32)
        self.openflux_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.openflux_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.openflux_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        lay.addWidget(self.openflux_table, 1)
        row2 = QHBoxLayout()
        self.openflux_create = button("Создать…", icon_name="plus", variant="primary")
        self.openflux_create.clicked.connect(self._create_openflux_profile)
        self.openflux_edit = button("Изменить…", icon_name="edit")
        self.openflux_edit.clicked.connect(self._edit_openflux_profile)
        self.openflux_profile_toggle = button("Вкл/выкл", icon_name="power")
        self.openflux_profile_toggle.clicked.connect(self._toggle_openflux_profile)
        self.openflux_profile_rotate = button("Ротация ключа", icon_name="refresh")
        self.openflux_profile_rotate.clicked.connect(self._rotate_openflux_profile)
        self.openflux_profile_delete = button("Удалить", icon_name="trash", variant="dangerOutline")
        self.openflux_profile_delete.clicked.connect(self._delete_openflux_profile)
        for widget in (self.openflux_create, self.openflux_edit, self.openflux_profile_toggle,
                       self.openflux_profile_rotate, self.openflux_profile_delete):
            widget.setEnabled(not self.readonly)
            row2.addWidget(widget)
        row2.addStretch(1)
        lay.addLayout(row2)
        return tab

    def _fill_openflux(self) -> None:
        config = self.state.get("openflux") if isinstance(self.state.get("openflux"), dict) else {}
        profiles = self.state.get("openflux_profiles") if isinstance(self.state.get("openflux_profiles"), list) else []
        self._openflux_profiles = [item for item in profiles if isinstance(item, dict)]
        configured = bool(config.get("url"))
        enabled = bool(config.get("enabled", True)) if configured else False
        self.openflux_state.setText(
            ("Основной профиль: настроен" if configured else "Основной профиль: не настроен")
            + (f" · {'включён' if enabled else 'выключен'}" if configured else "")
        )
        self.openflux_url_edit.setText(str(config.get("url", "") or ""))
        self.openflux_ios_check.setChecked(bool(config.get("ios_compatible", False)))
        self.openflux_table.setRowCount(len(self._openflux_profiles))
        for row, item in enumerate(self._openflux_profiles):
            name = QTableWidgetItem(str(item.get("name", "") or "OpenFlux"))
            name.setData(Qt.ItemDataRole.UserRole, str(item.get("id", "")))
            self.openflux_table.setItem(row, 0, name)
            self.openflux_table.setItem(row, 1, QTableWidgetItem(str(item.get("platform", "android"))))
            self.openflux_table.setItem(row, 2, QTableWidgetItem("включён" if item.get("enabled", True) else "выключен"))
            self.openflux_table.setItem(row, 3, QTableWidgetItem(str(item.get("id", ""))))

    def _selected_openflux_profile(self) -> dict | None:
        rows = self.openflux_table.selectionModel().selectedRows() if self.openflux_table.selectionModel() else []
        if not rows:
            return None
        row = rows[0].row()
        item = self.openflux_table.item(row, 0)
        profile_id = str(item.data(Qt.ItemDataRole.UserRole) or "") if item else ""
        return next((prof for prof in self._openflux_profiles if str(prof.get("id")) == profile_id), None)

    def _save_openflux(self) -> None:
        if self.readonly:
            return
        url = self.openflux_url_edit.text().strip()
        if not url:
            MessageDialog(self, "Не указана ссылка", "Введите ссылку на документ OpenFlux.", tone="warn", icon_name="box").exec()
            return
        self._run_operation(
            title="Настройка OpenFlux",
            description="Панель WPP сохранит документ, режим совместимости с iOS и перезапустит основной профиль OpenFlux.",
            fn=lambda progress: self.core.save_openflux(
                self.server_id, url=url, ios_compatible=self.openflux_ios_check.isChecked(), progress=progress,
            ),
            success_text="Настройки OpenFlux сохранены",
        )

    def _openflux_main_action(self, operation: str) -> None:
        if self.readonly:
            return
        if operation == "rotate" and not ConfirmDialog(
            self, "Перевыпустить ключ OpenFlux?",
            "Основной профиль OpenFlux получит новый ключ шифрования. Клиентам понадобится новая ссылка OpenFlux.",
            confirm_text="Перевыпустить", tone="danger", icon_name="refresh",
            checkbox_text="Я понимаю, что старые ссылки OpenFlux перестанут работать.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        label_text = {"enable": "Включение OpenFlux", "disable": "Выключение OpenFlux",
                      "rotate": "Перевыпуск ключа OpenFlux"}.get(operation, "OpenFlux")
        success = {"enable": "OpenFlux включён", "disable": "OpenFlux выключен",
                   "rotate": "Ключ OpenFlux перевыпущен"}.get(operation, "OpenFlux")
        self._run_operation(
            title=label_text,
            description="Выполняется собственным API панели WPP.",
            fn=lambda progress: self.core.openflux_action(self.server_id, operation, progress=progress),
            success_text=success,
        )

    def _create_openflux_profile(self) -> None:
        if self.readonly:
            return
        dialog = OpenFluxProfileDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        values = dialog.values()
        values.pop("profile_id", None)
        self._run_operation(
            title="Создание профиля OpenFlux",
            description="Панель WPP проверит документ, создаст профиль и запустит его службу.",
            fn=lambda progress: self.core.save_openflux_profile(self.server_id, progress=progress, **values),
            success_text="Профиль OpenFlux создан",
        )

    def _edit_openflux_profile(self) -> None:
        if self.readonly:
            return
        profile = self._selected_openflux_profile()
        if not profile:
            MessageDialog(self, "Профиль не выбран", "Выберите профиль OpenFlux в таблице.", tone="warn", icon_name="info").exec()
            return
        dialog = OpenFluxProfileDialog(self, profile=profile)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        values = dialog.values()
        self._run_operation(
            title="Изменение профиля OpenFlux",
            description="Панель WPP обновит параметры профиля и перезапустит его службу.",
            fn=lambda progress: self.core.save_openflux_profile(self.server_id, progress=progress, **values),
            success_text="Профиль OpenFlux изменён",
        )

    def _toggle_openflux_profile(self) -> None:
        if self.readonly:
            return
        profile = self._selected_openflux_profile()
        if not profile:
            MessageDialog(self, "Профиль не выбран", "Выберите профиль OpenFlux в таблице.", tone="warn", icon_name="info").exec()
            return
        operation = "disable" if profile.get("enabled", True) else "enable"
        self._run_operation(
            title="Профиль OpenFlux",
            description=f"Профиль «{profile.get('name', '')}» будет {'выключен' if operation == 'disable' else 'включён'}.",
            fn=lambda progress: self.core.openflux_profile_action(
                self.server_id, str(profile.get("id", "")), operation, progress=progress,
            ),
            success_text="Профиль OpenFlux изменён",
        )

    def _rotate_openflux_profile(self) -> None:
        if self.readonly:
            return
        profile = self._selected_openflux_profile()
        if not profile:
            return
        if not ConfirmDialog(
            self, "Перевыпустить ключ профиля?",
            f"Профиль OpenFlux «{profile.get('name', '')}» получит новый ключ. Старые ссылки этого профиля перестанут работать.",
            confirm_text="Перевыпустить", tone="danger", icon_name="refresh",
            checkbox_text="Я понимаю, что старые ссылки профиля перестанут работать.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        self._run_operation(
            title="Ротация ключа профиля OpenFlux",
            description=f"Профиль «{profile.get('name', '')}».",
            fn=lambda progress: self.core.openflux_profile_action(
                self.server_id, str(profile.get("id", "")), "rotate", progress=progress,
            ),
            success_text="Ключ профиля OpenFlux перевыпущен",
        )

    def _delete_openflux_profile(self) -> None:
        if self.readonly:
            return
        profile = self._selected_openflux_profile()
        if not profile:
            return
        if not ConfirmDialog(
            self, "Удалить профиль OpenFlux?",
            f"Профиль OpenFlux «{profile.get('name', '')}» будет удалён, его ссылки перестанут работать.",
            confirm_text="Удалить", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что профиль и его ссылки будут удалены.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        self._run_operation(
            title="Удаление профиля OpenFlux",
            description=f"Профиль «{profile.get('name', '')}» и его служба.",
            fn=lambda progress: self.core.openflux_profile_action(
                self.server_id, str(profile.get("id", "")), "delete", progress=progress,
            ),
            success_text="Профиль OpenFlux удалён",
        )

    # ------------------------------------------------------------------
    # CDN Doctor
    # ------------------------------------------------------------------
    def _build_cdn_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "CDN Doctor проверяет VLESS-профили с включённым CDN. «Восстановить» исправляет локальную часть WPP; "
            "настройки у CDN-провайдера не изменяются.",
            "info", icon_name="activity",
        ))
        self.cdn_combo = QComboBox()
        lay.addWidget(label("Пользователь с CDN", "small"))
        lay.addWidget(self.cdn_combo)
        row = QHBoxLayout()
        self.cdn_run = button("Проверить", icon_name="activity", variant="primary")
        self.cdn_run.clicked.connect(lambda: self._run_cdn(False))
        self.cdn_repair = button("Восстановить", icon_name="wrench", variant="dangerOutline")
        self.cdn_repair.clicked.connect(lambda: self._run_cdn(True))
        self.cdn_repair.setEnabled(not self.readonly)
        row.addWidget(self.cdn_run)
        row.addWidget(self.cdn_repair)
        row.addStretch(1)
        lay.addLayout(row)
        self.cdn_report = QPlainTextEdit()
        self.cdn_report.setReadOnly(True)
        self.cdn_report.setObjectName("code")
        self.cdn_report.setPlaceholderText("Здесь появится отчёт CDN Doctor.")
        lay.addWidget(self.cdn_report, 1)
        self.cdn_note = label("", "small", wrap=True)
        lay.addWidget(self.cdn_note)
        return tab

    def _fill_cdn(self) -> None:
        users = self.state.get("users") if isinstance(self.state.get("users"), list) else []
        self._cdn_users = []
        for user in users:
            if not isinstance(user, dict) or user.get("protocol") != "vless":
                continue
            cdn = user.get("cdn") if isinstance(user.get("cdn"), dict) else {}
            if not cdn.get("enabled"):
                continue
            self._cdn_users.append(user)
        self.cdn_combo.clear()
        for user in self._cdn_users:
            self.cdn_combo.addItem(f"{user.get('name', '')} · {user.get('id', '')}", str(user.get("id", "")))
        has = bool(self._cdn_users)
        self.cdn_run.setEnabled(has)
        self.cdn_repair.setEnabled(has and not self.readonly)
        self.cdn_note.setText(
            f"Найдено VLESS CDN-профилей: {len(self._cdn_users)}" if has
            else "VLESS-профили с включённым CDN не найдены."
        )

    def _run_cdn(self, repair: bool) -> None:
        if repair and self.readonly:
            return
        user_id = str(self.cdn_combo.currentData() or "")
        if not user_id:
            return
        if repair and not ConfirmDialog(
            self, "CDN Doctor: восстановление",
            "Будет восстановлена локальная часть CDN-маршрутизации WPP. Внешние настройки CDN-провайдера не изменяются.",
            confirm_text="Восстановить", tone="warn", icon_name="wrench",
            checkbox_text="Я понимаю, что будут изменены локальные файлы и маршруты WPP.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        captured: dict = {}
        dialog = OperationDialog(
            self, title="CDN Doctor: восстановление" if repair else "CDN Doctor: проверка",
            icon_name="activity", tone="violet",
            description="Панель WPP проверяет CDN-подключение и возвращает отчёт.",
            fn=lambda progress: self.core.run_cdn_doctor(self.server_id, user_id, repair=repair, progress=progress),
            success_text="CDN-восстановление выполнено" if repair else "CDN-диагностика выполнена",
            on_success=lambda result: captured.setdefault("result", result),
        )
        dialog.exec()
        result = captured.get("result")
        if result:
            data = result.get("data") if isinstance(result.get("data"), dict) else result
            self.cdn_report.setPlainText(json.dumps(data, ensure_ascii=False, indent=2))
            self.cdn_note.setText("Диагностика выполнена. Проверьте отчёт выше.")
            self.ctx.toast.emit("CDN Doctor завершён", "success")
            self.ctx.data_changed.emit("servers")
            self._reload_state()

    # ------------------------------------------------------------------
    # Маршрутизация
    # ------------------------------------------------------------------
    def _build_routing_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setContentsMargins(10, 12, 10, 10)
        lay.setSpacing(8)
        lay.addWidget(Banner(
            "Отметьте только те правила, которые нужно добавить или убрать. "
            "Изменения применяются к выбранному подключению и вступают в силу в клиентских приложениях после обновления подписки.",
            "info", icon_name="route",
        ))
        lay.addWidget(label("Подключение", "small"))
        self.routing_combo = QComboBox()
        self.routing_combo.currentIndexChanged.connect(lambda _: self._routing_connection_changed())
        lay.addWidget(self.routing_combo)
        self.routing_current = label("", "small", wrap=True)
        lay.addWidget(self.routing_current)
        self.routing_rules_box = QWidget()
        rules_lay = QVBoxLayout(self.routing_rules_box)
        rules_lay.setContentsMargins(0, 0, 0, 0)
        rules_lay.setSpacing(4)
        self.routing_checks: dict[str, QCheckBox] = {}
        for key, caption in ROUTING_FLAGS:
            check = QCheckBox(caption)
            self.routing_checks[key] = check
            rules_lay.addWidget(check)
        rules_lay.addWidget(label("Домены напрямую (по одному в строке)", "small"))
        self.routing_direct = QPlainTextEdit()
        self.routing_direct.setMaximumHeight(72)
        self.routing_direct.setPlaceholderText("example.ru\nexample.com")
        rules_lay.addWidget(self.routing_direct)
        rules_lay.addWidget(label("Домены через VPN (по одному в строке)", "small"))
        self.routing_proxy = QPlainTextEdit()
        self.routing_proxy.setMaximumHeight(72)
        self.routing_proxy.setPlaceholderText("example.com")
        rules_lay.addWidget(self.routing_proxy)
        lay.addWidget(self.routing_rules_box)
        self.routing_awg_box = QWidget()
        awg_lay = QVBoxLayout(self.routing_awg_box)
        awg_lay.setContentsMargins(0, 0, 0, 0)
        awg_lay.setSpacing(4)
        awg_lay.addWidget(label("IP-адреса или CIDR (по одному в строке)", "small"))
        self.routing_allowed_ips = QPlainTextEdit()
        self.routing_allowed_ips.setMaximumHeight(90)
        self.routing_allowed_ips.setPlaceholderText("203.0.113.0/24\n198.51.100.7")
        awg_lay.addWidget(self.routing_allowed_ips)
        lay.addWidget(self.routing_awg_box)
        row = QHBoxLayout()
        self.routing_add = button("Добавить маршрутизацию", icon_name="plus", variant="primary")
        self.routing_add.clicked.connect(lambda: self._save_routing("add-selected"))
        self.routing_remove = button("Убрать маршрутизацию", icon_name="trash", variant="dangerOutline")
        self.routing_remove.clicked.connect(lambda: self._save_routing("remove-selected"))
        self.routing_add.setEnabled(not self.readonly)
        self.routing_remove.setEnabled(not self.readonly)
        row.addWidget(self.routing_add)
        row.addWidget(self.routing_remove)
        row.addStretch(1)
        lay.addLayout(row)
        self.routing_note = label("", "small", wrap=True)
        lay.addWidget(self.routing_note)
        lay.addStretch(1)
        return tab

    def _fill_routing(self) -> None:
        connections = self.state.get("connections") if isinstance(self.state.get("connections"), list) else []
        self._routing_connections = [
            item for item in connections
            if isinstance(item, dict) and item.get("enabled", True)
            and item.get("protocol") in ("vless", "hysteria", "awg20", "awg31")
        ]
        current = str(self.routing_combo.currentData() or "")
        self.routing_combo.blockSignals(True)
        self.routing_combo.clear()
        for item in self._routing_connections:
            self.routing_combo.addItem(
                f"{item.get('name') or item.get('id')} · {item.get('protocol')} · {item.get('id')}",
                str(item.get("id", "")),
            )
        index = self.routing_combo.findData(current)
        self.routing_combo.setCurrentIndex(index if index >= 0 else 0)
        self.routing_combo.blockSignals(False)
        self._routing_connection_changed()

    def _routing_profile(self) -> tuple[str, dict, dict]:
        cid = str(self.routing_combo.currentData() or "")
        conn = next((item for item in self._routing_connections if str(item.get("id")) == cid), {})
        routing = self.state.get("routing") if isinstance(self.state.get("routing"), dict) else {}
        protocol = str(conn.get("protocol", ""))
        if protocol in ("awg20", "awg31"):
            profiles = routing.get("awg_profiles") if isinstance(routing.get("awg_profiles"), dict) else {}
        else:
            profiles = routing.get("profiles") if isinstance(routing.get("profiles"), dict) else {}
        profile = profiles.get(cid) if isinstance(profiles.get(cid), dict) else {}
        return protocol, conn, profile

    def _routing_connection_changed(self) -> None:
        if not hasattr(self, "routing_current") or self._filling:
            return
        protocol, conn, profile = self._routing_profile()
        if not conn:
            self.routing_current.setText("Нет подходящих включённых подключений VLESS, Hysteria2 или AWG.")
            self.routing_add.setEnabled(False)
            self.routing_remove.setEnabled(False)
            self.routing_rules_box.setVisible(False)
            self.routing_awg_box.setVisible(False)
            return
        is_awg = protocol in ("awg20", "awg31")
        self.routing_rules_box.setVisible(not is_awg)
        self.routing_awg_box.setVisible(is_awg)
        if is_awg:
            allowed = profile.get("allowed_ips") if isinstance(profile.get("allowed_ips"), list) else []
            mode = str(profile.get("mode", "direct"))
            self.routing_current.setText(
                f"Текущая маршрутизация AWG: {', '.join(str(x) for x in allowed) if allowed else 'не задана'} · режим: {mode}"
            )
        else:
            active = [caption for key, caption in ROUTING_FLAGS if profile.get(key)]
            direct = profile.get("direct_domains") if isinstance(profile.get("direct_domains"), list) else []
            proxy = profile.get("proxy_domains") if isinstance(profile.get("proxy_domains"), list) else []
            parts = []
            if active:
                parts.append("правила: " + ", ".join(active))
            if direct:
                parts.append("напрямую: " + ", ".join(str(x) for x in direct))
            if proxy:
                parts.append("через VPN: " + ", ".join(str(x) for x in proxy))
            self.routing_current.setText("Текущая маршрутизация: " + ("; ".join(parts) if parts else "не настроена"))
        self.routing_add.setEnabled(not self.readonly)
        self.routing_remove.setEnabled(not self.readonly)
        self.routing_note.setText(
            "Маршрутизация применяется панелью WPP; после изменения обновите подписку в клиенте."
            if not self.readonly else "В режиме «Только мониторинг» изменение отключено."
        )

    def _save_routing(self, operation: str) -> None:
        if self.readonly:
            return
        cid = str(self.routing_combo.currentData() or "")
        protocol, conn, _ = self._routing_profile()
        if not cid or not conn:
            return
        if protocol in ("awg20", "awg31"):
            allowed_ips = self.routing_allowed_ips.toPlainText().strip()
            if not allowed_ips:
                MessageDialog(self, "Не указаны IP/CIDR", "Введите хотя бы один IP-адрес или CIDR для AWG.",
                              tone="warn", icon_name="route").exec()
                return
            flags, direct, proxy = [], "", ""
        else:
            flags = [key for key, check in self.routing_checks.items() if check.isChecked()]
            direct = self.routing_direct.toPlainText().strip()
            proxy = self.routing_proxy.toPlainText().strip()
            if not flags and not direct and not proxy:
                MessageDialog(self, "Ничего не выбрано", "Отметьте правило или укажите домены.",
                              tone="warn", icon_name="route").exec()
                return
            allowed_ips = ""
        if operation == "remove-selected" and not ConfirmDialog(
            self, "Убрать маршрутизацию?",
            f"Убрать выбранные правила у подключения «{conn.get('name') or cid}»? Остальные правила сохранятся.",
            confirm_text="Убрать", tone="danger", icon_name="trash",
            checkbox_text="Я понимаю, что выбранные правила будут отключены.",
        ).exec() == ConfirmDialog.DialogCode.Accepted:
            return
        self._run_operation(
            title="Маршрутизация подключения",
            description=f"Подключение «{conn.get('name') or cid}»: {'добавление' if operation == 'add-selected' else 'удаление'} правил маршрутизации.",
            fn=lambda progress: self.core.save_routing(
                self.server_id, cid, operation, protocol=protocol, flags=flags,
                direct_domains=direct, proxy_domains=proxy, allowed_ips=allowed_ips, progress=progress,
            ),
            success_text="Маршрутизация изменена",
        )
