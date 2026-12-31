"""Главное окно: боковая навигация, верхняя панель, стек экранов и тосты."""

from __future__ import annotations

import os

from PySide6.QtCore import QPoint, QRectF, QSize, Qt, QTimer, QUrl
from PySide6.QtGui import QColor, QFont, QIcon, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QFrame, QHBoxLayout, QLabel, QMainWindow, QPushButton,
    QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)

from . import __version__
from .config import APP_NAME, REPO_URL
from .dialogs import DisclaimerDialog, UnlockDialog
from .icons import clear_icon_cache, icon, icon_label_pixmap
from .pages.assistant import AssistantPage
from .pages.dashboard import DashboardPage
from .pages.install import InstallPage
from .pages.logs import LogsPage
from .pages.panel import PanelPage
from .pages.servers import ServersPage
from .pages.settings import SettingsPage
from .pages.updates import UpdatesPage
from .theme import apply_app_palette, build_qss, palette, set_theme
from .widgets import Badge, IconTile, button, icon_button, label
from .wizard_connect import ConnectWizard


NAV_ITEMS = [
    ("dashboard", "Дашборд", "Dashboard", "dashboard"),
    ("servers", "Серверы (VPS)", "Servers (VPS)", "server"),
    ("install", "Установка", "Install", "install"),
    ("panel", "Панель", "Panel", "sliders"),
    ("assistant", "AI-ассистент", "AI Assistant", "sparkles"),
    ("updates", "Обновления", "Updates", "updates"),
    ("logs", "Логи", "Logs", "logs"),
    ("settings", "Настройки", "Settings", "settings"),
]


class LogoMark(QWidget):
    def __init__(self, size: int = 38, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        p = palette()
        rect = QRectF(1, 1, self.width() - 2, self.height() - 2)
        gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
        gradient.setColorAt(0.0, QColor(p["accent"]))
        gradient.setColorAt(0.55, QColor(p["blue"]))
        gradient.setColorAt(1.0, QColor(p["violet"]))
        path = QPainterPath()
        path.addRoundedRect(rect, 11, 11)
        painter.fillPath(path, gradient)
        # Стилизованная W
        pen = QPen(QColor("#07131F" if p["name"] == "dark" else "#FFFFFF"), max(2.2, self.width() * 0.075), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        w, h = self.width(), self.height()
        points = [
            QPoint(int(w * 0.22), int(h * 0.32)), QPoint(int(w * 0.34), int(h * 0.69)),
            QPoint(int(w * 0.50), int(h * 0.41)), QPoint(int(w * 0.66), int(h * 0.69)),
            QPoint(int(w * 0.78), int(h * 0.32)),
        ]
        for i in range(len(points) - 1):
            painter.drawLine(points[i], points[i + 1])
        painter.end()


class MainWindow(QMainWindow):
    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.core = ctx.core
        self.setWindowTitle(f"{APP_NAME} · {__version__}")
        self.resize(1500, 940)
        self.setMinimumSize(1220, 760)
        self.pages: dict[str, QWidget] = {}
        self.nav_buttons: dict[str, QPushButton] = {}
        self.nav_group: QButtonGroup | None = None
        self.current_page_name = "dashboard"
        self._onboarding_checked = False
        self._rebuild_scheduled = False
        self._toast_tone = "success"
        self._build_ui()
        self.ctx.navigate.connect(self.navigate)
        self.ctx.open_connect_wizard.connect(self.open_connect_wizard)
        self.ctx.open_install_wizard.connect(lambda payload: self.navigate("install", payload or {}))
        self.ctx.toast.connect(self.show_toast)
        self.ctx.lock_requested.connect(self.lock)
        self.ctx.data_changed.connect(self._on_data_changed)
        self.navigate("dashboard", {})

    # ------------------------------------------------------------------
    # Построение
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        set_theme(str(self.core.setting("theme", "dark") or "dark"))
        app = QApplication.instance()
        if app is not None:
            apply_app_palette(app)
        clear_icon_cache()
        p = palette()
        old = self.takeCentralWidget()
        if old is not None:
            old.deleteLater()
        root = QWidget()
        root.setObjectName("appRoot")
        self.setCentralWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._build_sidebar())
        main_col = QVBoxLayout()
        main_col.setContentsMargins(0, 0, 0, 0)
        main_col.setSpacing(0)
        main_col.addWidget(self._build_topbar())
        self.stack = QStackedWidget()
        self.stack.setObjectName("stack")
        self.pages = {
            "dashboard": DashboardPage(self.ctx),
            "servers": ServersPage(self.ctx),
            "install": InstallPage(self.ctx),
            "panel": PanelPage(self.ctx),
            "assistant": AssistantPage(self.ctx),
            "updates": UpdatesPage(self.ctx),
            "logs": LogsPage(self.ctx),
            "settings": SettingsPage(self.ctx),
        }
        for page in self.pages.values():
            self.stack.addWidget(page)
        main_col.addWidget(self.stack, 1)
        layout.addLayout(main_col, 1)
        self.toast_label = QLabel(root)
        self.toast_label.setObjectName("toast")
        self.toast_label.setVisible(False)
        self.toast_label.setMaximumWidth(560)
        self.toast_label.setWordWrap(True)
        self.toast_label.raise_()
        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)
        self._toast_timer.timeout.connect(self.toast_label.hide)
        self._toast_tone = "success"
        # восстановить выбранный пункт
        if self.current_page_name in self.nav_buttons:
            self.nav_buttons[self.current_page_name].setChecked(True)
        self.navigate(self.current_page_name if self.current_page_name in self.pages else "dashboard", {})

    def _build_sidebar(self) -> QFrame:
        p = palette()
        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(236)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(14, 18, 14, 14)
        lay.setSpacing(4)
        brand = QHBoxLayout()
        brand.setSpacing(9)
        brand.setContentsMargins(4, 0, 0, 0)
        brand.addWidget(LogoMark(38))
        bcol = QVBoxLayout()
        bcol.setSpacing(0)
        bcol.addWidget(label("WPP Desktop", "brandTitle"))
        bcol.addWidget(label("MANAGER", "brandSub"))
        brand.addLayout(bcol, 1)
        lay.addLayout(brand)
        lay.addSpacing(18)
        lay.addWidget(label(self.ctx.tr("НАВИГАЦИЯ", "NAVIGATION"), "navSection"))
        lay.addSpacing(2)
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_buttons = {}
        for name, ru, en, icon_name in NAV_ITEMS:
            btn = QPushButton(self.ctx.tr(ru, en))
            btn.setObjectName("navBtn")
            btn.setCheckable(True)
            btn.setAutoExclusive(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setIcon(icon(icon_name, p["muted"], 18))
            btn.setIconSize(QSize(18, 18))
            btn.setFixedHeight(42)
            btn.clicked.connect(lambda checked=False, n=name: self.navigate(n, {}))
            btn.toggled.connect(lambda checked, b=btn, i=icon_name: b.setIcon(icon(i, p["accent"] if checked else p["muted"], 18)))
            self.nav_group.addButton(btn)
            self.nav_buttons[name] = btn
            lay.addWidget(btn)
        lay.addSpacing(12)
        lay.addStretch(1)
        # Карточка безопасности
        sec = QFrame()
        sec.setObjectName("cardAlt")
        sl = QVBoxLayout(sec)
        sl.setContentsMargins(12, 11, 12, 11)
        sl.setSpacing(6)
        sh = QHBoxLayout(); sh.setSpacing(8)
        sh.addWidget(IconTile("shield", "accent", 28, 14))
        sh.addWidget(label("Локальное хранилище", "body"))
        sl.addLayout(sh)
        backend = self.core.secrets.backend
        short = backend.split("·")[0].strip()
        sl.addWidget(label(short, "small", wrap=True))
        sl.addWidget(label("Соединения с VPS идут напрямую по SSH. Телеметрия не отправляется.", "tiny", wrap=True))
        lay.addWidget(sec)
        lay.addSpacing(8)
        # Профиль
        prof = QHBoxLayout()
        prof.setSpacing(9)
        prof.setContentsMargins(2, 0, 2, 4)
        name = str(self.core.setting("profile_name", "Алексей") or "Алексей").strip()
        initials = "".join(w[0] for w in name.split()[:2]).upper() if name else "W"
        avatar = QLabel(initials[:2] or "W")
        avatar.setObjectName("avatar")
        avatar.setFixedSize(36, 36)
        avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        prof.addWidget(avatar)
        pcol = QVBoxLayout(); pcol.setSpacing(0)
        pcol.addWidget(label(name or "Профиль", "body"))
        pcol.addWidget(label("Локальный профиль", "small"))
        prof.addLayout(pcol, 1)
        lay.addLayout(prof)
        lay.addWidget(label(f"Версия {__version__} · {self.ctx.tr('работает офлайн', 'offline-ready')}", "tiny"), 0, Qt.AlignmentFlag.AlignHCenter)
        return side

    def _build_topbar(self) -> QFrame:
        p = palette()
        bar = QFrame()
        bar.setObjectName("topbar")
        bar.setFixedHeight(58)
        lay = QHBoxLayout(bar)
        lay.setContentsMargins(26, 0, 22, 0)
        lay.setSpacing(8)
        self.top_title = label("", "h3")
        self.top_crumb = label("WPP Desktop Manager", "small")
        lay.addWidget(self.top_crumb)
        lay.addWidget(label("/", "small"))
        lay.addWidget(self.top_title)
        lay.addStretch(1)
        if any(s.get("demo") for s in self.core.servers()):
            lay.addWidget(Badge("ДЕМО-СТЕНД", "neutral"))
        self.top_status = label("● Локальный режим", "small")
        self.top_status.setStyleSheet(f"color: {p['accent']}; font-weight: 600;")
        lay.addWidget(self.top_status)
        ai_btn = button("Спросить AI", icon_name="sparkles", variant="secondary")
        ai_btn.setFixedHeight(34)
        ai_btn.clicked.connect(lambda: self.navigate("assistant", {}))
        lay.addWidget(ai_btn)
        return bar

    # ------------------------------------------------------------------
    # Навигация
    # ------------------------------------------------------------------
    def navigate(self, name: str, payload=None) -> None:
        if name not in self.pages:
            return
        self.current_page_name = name
        page = self.pages[name]
        for key, btn in self.nav_buttons.items():
            btn.blockSignals(True)
            btn.setChecked(key == name)
            btn.blockSignals(False)
        self.stack.setCurrentWidget(page)
        display = next((self.ctx.tr(ru, en) for n, ru, en, _ in NAV_ITEMS if n == name), name)
        self.top_title.setText(display)
        try:
            page.on_payload(payload if payload is not None else {})
        except Exception:
            pass
        page.on_show()

    def open_connect_wizard(self, prefill: dict | None = None) -> None:
        dialog = ConnectWizard(self, self.ctx, prefill or {})
        dialog.exec()
        self.ctx.data_changed.emit("servers")
        if self.current_page_name in self.pages:
            self.pages[self.current_page_name].on_show()

    # ------------------------------------------------------------------
    # Уведомления и блокировка
    # ------------------------------------------------------------------
    def show_toast(self, message: str, tone: str = "success") -> None:
        if not hasattr(self, "toast_label"):
            return
        p = palette()
        color = {"success": p["accent"], "warn": p["warn"], "danger": p["danger"], "info": p["blue"]}.get(tone, p["accent"])
        glyph = {"success": "OK", "warn": "!", "danger": "!", "info": "i"}.get(tone, "OK")
        self._toast_tone = tone
        self.toast_label.setText(f"  {glyph}  {message}")
        self.toast_label.setStyleSheet(
            f"background: {p['card_hover']}; color: {p['text']}; border: 1px solid {color}; border-radius: 12px; "
            "padding: 10px 16px; font-weight: 600;"
        )
        self.toast_label.adjustSize()
        self.toast_label.setVisible(True)
        self.toast_label.raise_()
        self._position_toast()
        QTimer.singleShot(0, self._position_toast)
        self._toast_timer.start(3800)

    def _position_toast(self) -> None:
        if not hasattr(self, "toast_label") or self.toast_label.parentWidget() is None:
            return
        parent = self.centralWidget()
        if parent is None:
            return
        width = min(self.toast_label.sizeHint().width() + 16, max(320, parent.width() - 60))
        self.toast_label.setFixedWidth(width)
        self.toast_label.adjustSize()
        x = max(16, parent.width() - width - 26)
        y = max(70, parent.height() - self.toast_label.height() - 22)
        self.toast_label.move(x, y)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._position_toast()

    def lock(self) -> None:
        if not self.core.secrets.has_master_password:
            self.show_toast("Мастер-пароль не задан — блокировка недоступна", "info")
            return
        self.core.secrets._password_key = None
        dialog = UnlockDialog(self.ctx, self)
        if dialog.exec() != UnlockDialog.DialogCode.Accepted:
            self.close()
        else:
            self.show_toast("Приложение разблокировано", "success")

    # ------------------------------------------------------------------
    # Смена темы / языка
    # ------------------------------------------------------------------
    def _on_data_changed(self, topic: str) -> None:
        if topic != "settings":
            return
        theme = str(self.core.setting("theme", "dark") or "dark")
        language = str(self.core.setting("language", "ru") or "ru")
        if theme != palette()["name"] or language != self.ctx.language:
            if self._rebuild_scheduled:
                return
            self._rebuild_scheduled = True
            QTimer.singleShot(0, self._rebuild_for_settings)
        elif hasattr(self, "top_status"):
            self.top_status.setStyleSheet(f"color: {palette()['accent']}; font-weight: 600;")

    def _rebuild_for_settings(self) -> None:
        self._rebuild_scheduled = False
        theme = str(self.core.setting("theme", "dark") or "dark")
        language = str(self.core.setting("language", "ru") or "ru")
        self.ctx.language = "en" if language == "en" else "ru"
        from .i18n import set_language
        set_language(language)
        set_theme(theme)
        app = QApplication.instance()
        if app is not None:
            apply_app_palette(app)
            app.setStyleSheet(build_qss(theme))
        current = self.current_page_name
        self._build_ui()
        self.current_page_name = current
        self.navigate(current, {})
        self.show_toast("Оформление применено", "success")

    # ------------------------------------------------------------------
    # Первый запуск
    # ------------------------------------------------------------------
    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._onboarding_checked:
            self._onboarding_checked = True
            if int(self.core.setting("onboarding_done", 0) or 0) != 1 and os.environ.get("WPP_DESKTOP_SKIP_ONBOARDING") != "1":
                QTimer.singleShot(180, self._show_disclaimer)

    def _show_disclaimer(self) -> None:
        dialog = DisclaimerDialog(self.ctx, self)
        if dialog.exec() != DisclaimerDialog.DialogCode.Accepted:
            self.close()
