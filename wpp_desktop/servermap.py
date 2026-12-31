"""Дерево «Карта сервера» и модальное окно для подключённого VPS."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from .config import PROTOCOLS_BY_CODE
from .theme import palette
from .widgets import Badge, Banner, IconTile, button, label


def _pix(icon_name: str, tone: str, size: int = 16):
    from .icons import icon_label_pixmap
    p = palette()
    color = {"ok": p["accent"], "accent": p["accent"], "warn": p["warn"], "fail": p["danger"],
             "danger": p["danger"], "info": p["blue"], "muted": p["muted"], "violet": p["violet"]}.get(tone, p["muted"])
    return icon_label_pixmap(icon_name, color, size)


class ServerMapWidget(QWidget):
    """Древовидная сводка: ОС → WPP → протоколы → пользователи → порты → домен → файрвол."""

    def __init__(self, parent: QWidget | None = None, *, max_height: int | None = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.tree = QTreeWidget()
        self.tree.setColumnCount(2)
        self.tree.setHeaderHidden(True)
        self.tree.setRootIsDecorated(True)
        self.tree.setIndentation(18)
        self.tree.setAnimated(True)
        self.tree.setUniformRowHeights(False)
        self.tree.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.tree.setSelectionMode(QTreeWidget.SelectionMode.NoSelection)
        self.tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.tree.setStyleSheet(
            "QTreeWidget { background: transparent; border: none; outline: 0; }"
            f"QTreeWidget::item {{ padding: 5px 2px; border: none; color: {palette()['text']}; }}"
            f"QTreeWidget::item:hover {{ background: {palette()['card_alt']}; border-radius: 6px; }}"
        )
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setStretchLastSection(False)
        layout.addWidget(self.tree)
        if max_height:
            self.setMaximumHeight(max_height)
        self.scan: dict = {}

    def _add(self, parent, title: str, detail: str, *, icon_name: str, tone: str = "muted",
             detail_tone: str | None = None, bold: bool = False) -> QTreeWidgetItem:
        item = QTreeWidgetItem(parent)
        item.setText(0, "  " + title)
        item.setIcon(0, _pix(icon_name, tone, 16))
        item.setText(1, detail)
        p = palette()
        item.setForeground(0, QColor(p["text"]))
        item.setForeground(1, QColor(p[{"ok": "accent", "warn": "warn", "fail": "danger", "danger": "danger",
                                         "info": "blue", "violet": "violet"}.get(detail_tone or tone, "muted")]))
        if bold:
            font = QFont(item.font(0))
            font.setBold(True)
            item.setFont(0, font)
        return item

    def set_scan(self, scan: dict) -> None:
        self.scan = scan or {}
        p = palette()
        self.tree.clear()
        scan = self.scan
        installed = bool(scan.get("wpp_installed"))
        host = scan.get("host", "")
        root = QTreeWidgetItem(self.tree)
        root.setText(0, f"  {scan.get('hostname') or host or 'VPS'}")
        root.setIcon(0, _pix("server", "accent", 18))
        root.setText(1, scan.get("source_label", "") or host)
        root.setForeground(0, QColor(p["text"]))
        root.setForeground(1, QColor(p["muted"]))
        f = QFont(root.font(0)); f.setBold(True); root.setFont(0, f)
        root.setExpanded(True)

        # ОС и доступ
        checks = {c.get("id"): c for c in scan.get("checks", [])}
        os_ok = scan.get("arch") == "x86_64" and scan.get("root")
        os_item = self._add(
            root, "ОС и доступ",
            f"{scan.get('os_name') or 'ОС не определена'} · {scan.get('arch') or '—'} · {'root' if scan.get('root') else 'не root'}",
            icon_name="shield", tone="ok" if os_ok else "warn", detail_tone="ok" if os_ok else "warn",
        )
        os_item.setExpanded(False)
        disk_mb = scan.get("tmp_free_mb")
        self._add(os_item, "Свободное место /tmp", f"{disk_mb} МБ" if disk_mb is not None else "не определено",
                  icon_name="hard-drive", tone="warn" if scan.get("disk_risk") else "ok")
        self._add(os_item, "Свободное место /var/tmp", f"{scan.get('vartmp_free_mb')} МБ" if scan.get("vartmp_free_mb") is not None else "не определено",
                  icon_name="hard-drive", tone="ok")

        # WPP
        if installed:
            version = scan.get("wpp_version") or "версия не определена"
            latest = scan.get("latest_version") or ""
            detail = version + (f" → {latest}" if latest and latest != version else " · актуально")
            self._add(root, f"WEB PANEL PROXY · {version}", detail, icon_name="box",
                      tone="warn" if latest and latest != version else "ok", bold=True)
        else:
            self._add(root, "WEB PANEL PROXY", "не обнаружена — можно установить", icon_name="box",
                      tone="info", detail_tone="blue", bold=True)

        # Протоколы
        protocols = scan.get("protocols", [])
        enabled_count = sum(1 for x in protocols if x.get("enabled"))
        proto_root = self._add(root, "Протоколы", f"{enabled_count} активно из {len(protocols)}", icon_name="sliders",
                               tone="ok" if protocols else "muted", detail_tone="muted", bold=True)
        proto_root.setExpanded(True)
        for proto in protocols:
            spec = PROTOCOLS_BY_CODE.get(proto.get("code", ""), {})
            name = spec.get("name") or proto.get("name") or proto.get("code", "—")
            enabled = bool(proto.get("enabled"))
            self._add(proto_root, name, f"{'включён' if enabled else 'выключен'} · {proto.get('port')}/{proto.get('transport')}",
                      icon_name="dot" if False else "zap", tone="ok" if enabled else "muted",
                      detail_tone="ok" if enabled else "muted")
        if not protocols:
            self._add(proto_root, "Нет данных о протоколах", "импорт не выполнен или реестр недоступен", icon_name="alert",
                      tone="warn", detail_tone="warn")

        # Пользователи
        users = scan.get("users", [])
        users_root = self._add(root, "Пользователи", f"{len(users)} профилей", icon_name="users",
                               tone="ok" if users else "muted", detail_tone="muted", bold=True)
        users_root.setExpanded(False)
        for user in users[:30]:
            spec = PROTOCOLS_BY_CODE.get(user.get("protocol_code", user.get("protocol", "")), {})
            limit = user.get("traffic_limit_gb", user.get("limit_gb", 0)) or 0
            used = user.get("traffic_used_gb", user.get("used_gb", 0)) or 0
            self._add(users_root, str(user.get("name", "user")),
                      f"{spec.get('name', user.get('protocol_code', '—'))} · {used:g}/{limit:g} ГБ" if limit else f"{spec.get('name', user.get('protocol_code', '—'))} · без лимита",
                      icon_name="user", tone="ok" if user.get("status", "active") == "active" else "muted")
        if len(users) > 30:
            self._add(users_root, f"…и ещё {len(users) - 30}", "", icon_name="more", tone="muted")

        # Подписки
        subs = scan.get("subscriptions", [])
        if subs:
            subs_root = self._add(root, "Подписки", f"{len(subs)} шт.", icon_name="link", tone="info",
                                  detail_tone="muted", bold=True)
            subs_root.setExpanded(False)
            for sub in subs:
                self._add(subs_root, str(sub.get("name", "Подписка")),
                          f"устройств {sub.get('device_count', 0)}/{sub.get('max_devices', 0) or '∞'} · {sub.get('traffic_used_gb', 0):g} ГБ",
                          icon_name="link", tone="info" if sub.get("enabled", True) else "muted")

        # Порты
        ports = scan.get("ports", [])
        open_count = sum(1 for p in ports if p.get("state") == "open")
        ports_root = self._add(root, "Порты и сервисы", f"{open_count} открыто · сервисов: {len(scan.get('services', []))}",
                               icon_name="activity", tone="ok" if open_count else "warn", detail_tone="muted", bold=True)
        ports_root.setExpanded(False)
        for port in ports:
            state = port.get("state", "unknown")
            self._add(ports_root, str(port.get("key", "—")), f"{'прослушивается' if state == 'open' else 'не прослушивается'} · {port.get('label', '')}",
                      icon_name="wifi", tone="ok" if state == "open" else "warn", detail_tone="ok" if state == "open" else "muted")

        # Домен
        domain = scan.get("domain") or ""
        cert = scan.get("cert") or {}
        domain_root = self._add(root, "Домен и сертификат",
                                (domain or "домен не привязан") + (f" · TLS действителен, {cert.get('days_left')} дн." if cert.get("valid") else ""),
                                icon_name="globe", tone="ok" if domain and cert.get("valid", True) else ("info" if not domain else "warn"),
                                detail_tone="ok" if domain and cert.get("valid", True) else "warn", bold=True)
        domain_root.setExpanded(False)
        self._add(domain_root, "A-запись и режим DNS", "Требуется «Только DNS» (без проксирования CDN)" if domain else "Панель доступна по IP",
                  icon_name="info", tone="info")
        if cert:
            self._add(domain_root, "Сертификат", (f"{cert.get('issuer') or 'издатель неизвестен'} · осталось {cert.get('days_left')} дн." if cert.get("valid") else "не подтверждён с этой машины"),
                      icon_name="shield", tone="ok" if cert.get("valid") else "warn")

        # Файрвол
        firewall = scan.get("firewall") or {}
        backend = firewall.get("backend") or "не обнаружен"
        fw_status = firewall.get("status") or "unknown"
        allowed = firewall.get("allowed") or []
        fw_root = self._add(root, "Файрвол", f"{backend} · {fw_status}" + (f" · правил: {len(allowed)}" if allowed else ""),
                            icon_name="shield", tone="ok" if fw_status in ("active", "configured", "активен") else "warn",
                            detail_tone="ok" if fw_status in ("active", "configured", "активен") else "warn", bold=True)
        fw_root.setExpanded(False)
        for rule in allowed[:20]:
            self._add(fw_root, str(rule), "разрешён", icon_name="check", tone="ok")
        if not allowed:
            self._add(fw_root, "Правила не прочитаны", "проверьте файрвол вручную или через веб-панель", icon_name="info", tone="muted")

        # Ноды и каскады
        nodes = scan.get("nodes", [])
        cascades = scan.get("cascades", [])
        if nodes or cascades:
            extra_root = self._add(root, "Ноды и каскады", f"нод: {len(nodes)} · каскадов: {len(cascades)}",
                                   icon_name="route", tone="violet", detail_tone="muted", bold=True)
            extra_root.setExpanded(False)
            for node in nodes:
                self._add(extra_root, f"Нода · {node.get('name', '—')}", node.get("domain", ""), icon_name="server", tone="info")
            for cascade in cascades:
                self._add(extra_root, f"Каскад · {cascade.get('name', '—')}",
                          f"{cascade.get('protocol_code', '')} → {cascade.get('exit_host', '')}", icon_name="route", tone="violet")

        warnings = scan.get("warnings") or []
        if warnings:
            warnings_root = self._add(root, "Предупреждения", f"{len(warnings)}", icon_name="alert", tone="warn",
                                      detail_tone="warn", bold=True)
            warnings_root.setExpanded(True)
            for warning in warnings:
                self._add(warnings_root, warning, "", icon_name="alert", tone="warn")


class ServerMapDialog(QDialog):
    def __init__(self, parent: QWidget | None, ctx, server: dict):
        super().__init__(parent)
        self.ctx = ctx
        self.server = server
        self.setWindowTitle(f"Карта сервера · {server['name']}")
        self.setModal(True)
        self.resize(1020, 760)
        self.setMinimumSize(860, 620)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(IconTile("server", "accent", 46, 22))
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(server["name"], "h2"))
        col.addWidget(label(f"{server['host']} · {server.get('ssh_user', 'root')}@{server['host']}:{server.get('ssh_port', 22)} · {'демо-стенд' if server.get('demo') else 'реальный VPS'}", "muted"))
        head.addLayout(col, 1)
        if server.get("kind") == "existing":
            head.addWidget(Badge("Существующий", "violet"), 0, Qt.AlignmentFlag.AlignTop)
        else:
            head.addWidget(Badge("Новый", "info"), 0, Qt.AlignmentFlag.AlignTop)
        outer.addLayout(head)
        drift = server.get("drift") or []
        self.banner_holder = QVBoxLayout()
        outer.addLayout(self.banner_holder)
        self.map = ServerMapWidget()
        outer.addWidget(self.map, 1)
        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        self.audit_note = label("install.sh при подключении не запускается. Изменения — только после подтверждения.", "small", wrap=True)
        buttons.addWidget(self.audit_note, 1)
        open_button = button("Открыть панель", icon_name="external", variant="secondary")
        open_button.clicked.connect(lambda: _open_panel(self, ctx, server))
        buttons.addWidget(open_button)
        if server.get("linked") and drift:
            sync = button(f"Синхронизировать ({len(drift)})", icon_name="refresh", variant="primary")
            sync.clicked.connect(self._sync)
            buttons.addWidget(sync)
        close = button("Закрыть", variant="secondary" if not (server.get("linked") and drift) else "ghost")
        close.clicked.connect(self.accept)
        buttons.addWidget(close)
        outer.addLayout(buttons)
        self.refresh()

    def refresh(self) -> None:
        server = self.ctx.core.server(self.server["id"]) or self.server
        self.server = server
        self.map.set_scan(server.get("snapshot") or {})
        from .widgets import clear_layout
        clear_layout(self.banner_holder)
        drift = server.get("drift") or []
        if drift:
            text = "\n".join(f"• {d['title']}: {d['detail']}" for d in drift[:6])
            if len(drift) > 6:
                text += f"\n…и ещё {len(drift) - 6} расхождений"
            self.banner_holder.addWidget(Banner(text, "warn", title=f"Дрейф конфигурации: {len(drift)}", wrap=True))
        elif server.get("linked"):
            self.banner_holder.addWidget(Banner("Сервер подключён. Локальные данные совпадают с последним снимком.", "success"))

    def _sync(self) -> None:
        try:
            count = self.ctx.core.synchronize_server(self.server["id"])
        except Exception as exc:  # noqa: BLE001
            from .dialogs import MessageDialog
            MessageDialog(self, "Не удалось синхронизировать", str(exc), tone="danger").exec()
            return
        self.ctx.toast.emit(f"Синхронизировано расхождений: {count}", "success")
        self.refresh()


def _open_panel(parent, ctx, server: dict) -> None:
    from .dialogs import MessageDialog
    url = server.get("panel_url") or ""
    if not url:
        MessageDialog(parent, "Адрес панели неизвестен", "Пересканируйте сервер или установите WPP, чтобы получить HTTPS-адрес панели.", tone="warn").exec()
        return
    if server.get("demo"):
        dialog = MessageDialog(
            parent, "Демо-панель недоступна по сети",
            f"Адрес {url} принадлежит вымышленному домену .example.com и не открывается из браузера.\n\n"
            "В реальном подключении эта кнопка откроет веб-панель WPP. Сейчас вы можете изучить управление протоколами, пользователями и подписками во вкладке «Панель» — демо-стенд полностью функционален.",
            tone="info", primary_text="Понятно", secondary_text="Открыть URL всё равно", icon_name="globe",
        )
        dialog.exec()
        if dialog.choice != 1:
            return
    from PySide6.QtCore import QUrl
    from PySide6.QtGui import QDesktopServices
    QDesktopServices.openUrl(QUrl(url))

