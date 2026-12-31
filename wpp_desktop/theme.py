"""Тёмная и светлая темы оформления (QSS + палитра для кастомной отрисовки)."""

from __future__ import annotations

DARK = {
    "name": "dark", "bg": "#080D1A", "bg_elev": "#0C1324", "sidebar": "#0A1120",
    "card": "#101A2E", "card_alt": "#0D1628", "card_hover": "#14213A",
    "border": "#1E2C47", "border_soft": "#17243C",
    "text": "#ECF3FF", "muted": "#8B9BB8", "dim": "#5D6E8E",
    "accent": "#7DF3C3", "accent_hover": "#A0F9D7", "accent_ink": "#06271F", "accent_soft": "#102D2B",
    "violet": "#A294FF", "violet_soft": "#201F43", "blue": "#6AAEFF", "blue_soft": "#12243F",
    "warn": "#FFC15A", "warn_soft": "#332911", "danger": "#FF7A8A", "danger_soft": "#351923",
    "success": "#7DF3C3", "success_soft": "#102D2B",
    "input": "#0A1222", "input_border": "#223252",
    "selection": "#264C48", "scroll": "#22314D", "shadow": "#040711",
    "hero_a": "#102B2B", "hero_b": "#11203A", "hero_c": "#181C3B",
}

LIGHT = {
    "name": "light", "bg": "#F3F6FB", "bg_elev": "#FFFFFF", "sidebar": "#FFFFFF",
    "card": "#FFFFFF", "card_alt": "#F7F9FD", "card_hover": "#F1F5FB",
    "border": "#DEE5F0", "border_soft": "#E9EEF6",
    "text": "#111A2E", "muted": "#61708B", "dim": "#8996AD",
    "accent": "#0D9B76", "accent_hover": "#0A8363", "accent_ink": "#FFFFFF", "accent_soft": "#DDF5ED",
    "violet": "#6554E8", "violet_soft": "#ECE9FF", "blue": "#286FD6", "blue_soft": "#E4F0FF",
    "warn": "#B36A00", "warn_soft": "#FFF1D8", "danger": "#C73750", "danger_soft": "#FFE8ED",
    "success": "#0D8F6D", "success_soft": "#DFF6EE",
    "input": "#FFFFFF", "input_border": "#CFD8E8",
    "selection": "#BFEDE0", "scroll": "#CAD4E4", "shadow": "#B9C4D6",
    "hero_a": "#DDF6EE", "hero_b": "#E8F0FF", "hero_c": "#EEEBFF",
}

_current = "dark"


def set_theme(name: str) -> None:
    global _current
    _current = "light" if name == "light" else "dark"


def palette() -> dict:
    return LIGHT if _current == "light" else DARK


def apply_app_palette(app) -> None:
    """Нативные чекбоксы/радио/стрелки Fusion берут цвета из QPalette."""
    from PySide6.QtGui import QColor, QPalette
    p = palette()
    pal = app.palette()
    mapping = {
        QPalette.ColorRole.Window: p["bg"], QPalette.ColorRole.WindowText: p["text"],
        QPalette.ColorRole.Base: p["input"], QPalette.ColorRole.AlternateBase: p["card_alt"],
        QPalette.ColorRole.Text: p["text"], QPalette.ColorRole.Button: p["card"],
        QPalette.ColorRole.ButtonText: p["text"], QPalette.ColorRole.Highlight: p["accent"],
        QPalette.ColorRole.HighlightedText: p["accent_ink"], QPalette.ColorRole.ToolTipBase: p["card_hover"],
        QPalette.ColorRole.ToolTipText: p["text"], QPalette.ColorRole.PlaceholderText: p["muted"],
        QPalette.ColorRole.Mid: p["border"], QPalette.ColorRole.Dark: p["shadow"],
        QPalette.ColorRole.Light: p["card_hover"],
    }
    for role, color in mapping.items():
        pal.setColor(role, QColor(color))
    app.setPalette(pal)


def build_qss(theme: str = "dark") -> str:
    set_theme(theme)
    p = palette()
    return f"""
* {{ outline: 0; }}
QWidget {{ color: {p['text']}; font-family: "Segoe UI", "Inter", "Noto Sans", "Helvetica Neue", sans-serif; font-size: 13px; }}
QMainWindow, QDialog {{ background: {p['bg']}; }}
QToolTip {{ background: {p['card_hover']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 8px; padding: 6px 9px; }}
QWidget#appRoot {{ background: {p['bg']}; }}
QFrame#sidebar {{ background: {p['sidebar']}; border-right: 1px solid {p['border_soft']}; }}
QFrame#topbar {{ background: {p['bg']}; border-bottom: 1px solid {p['border_soft']}; }}
QPushButton#navBtn {{ background: transparent; color: {p['muted']}; border: 1px solid transparent; border-radius: 11px; text-align: left; padding: 0 10px; min-height: 42px; max-height: 42px; font-weight: 500; font-size: 13px; }}
QPushButton#navBtn:hover {{ background: {p['card']}; color: {p['text']}; }}
QPushButton#navBtn:checked {{ background: {p['accent_soft']}; color: {p['accent']}; border: 1px solid {p['accent']}; font-weight: 700; }}
QLabel#navSection {{ color: {p['dim']}; font-size: 9px; font-weight: 700; letter-spacing: 1.5px; }}
QLabel#avatar {{ background: {p['accent']}; color: {p['accent_ink']}; border-radius: 18px; font-weight: 700; font-size: 13px; }}
QLabel#toast {{ background: {p['card_hover']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 12px; padding: 10px 16px; font-weight: 600; }}
QLabel#brandTitle {{ font-size: 17px; font-weight: 700; color: {p['text']}; }}
QLabel#brandSub {{ font-size: 9px; font-weight: 700; color: {p['muted']}; letter-spacing: 2px; }}
QLabel#h1 {{ font-size: 28px; font-weight: 700; color: {p['text']}; }}
QLabel#h2 {{ font-size: 19px; font-weight: 700; color: {p['text']}; }}
QLabel#h3 {{ font-size: 15px; font-weight: 600; color: {p['text']}; }}
QLabel#body {{ font-size: 13px; color: {p['text']}; }}
QLabel#muted {{ color: {p['muted']}; font-size: 13px; }}
QLabel#small {{ color: {p['muted']}; font-size: 11px; }}
QLabel#tiny {{ color: {p['dim']}; font-size: 10px; }}
QLabel#kpiTitle {{ color: {p['muted']}; font-size: 11px; font-weight: 700; letter-spacing: 1px; }}
QLabel#kpiValue {{ color: {p['text']}; font-size: 30px; font-weight: 700; }}
QLabel#heroTitle {{ color: {p['text']}; font-size: 25px; font-weight: 700; }}
QLabel#heroText {{ color: {p['muted']}; font-size: 13px; }}
QLabel#badge {{ border-radius: 9px; padding: 3px 9px; font-size: 11px; font-weight: 600; }}
QLabel#badge[tone="success"] {{ background: {p['success_soft']}; color: {p['success']}; }}
QLabel#badge[tone="accent"] {{ background: {p['accent_soft']}; color: {p['accent']}; }}
QLabel#badge[tone="warn"] {{ background: {p['warn_soft']}; color: {p['warn']}; }}
QLabel#badge[tone="danger"] {{ background: {p['danger_soft']}; color: {p['danger']}; }}
QLabel#badge[tone="info"] {{ background: {p['blue_soft']}; color: {p['blue']}; }}
QLabel#badge[tone="violet"] {{ background: {p['violet_soft']}; color: {p['violet']}; }}
QLabel#badge[tone="neutral"] {{ background: {p['card_alt']}; color: {p['muted']}; border: 1px solid {p['border_soft']}; }}
QLabel#badge[tone="outline"] {{ background: transparent; color: {p['muted']}; border: 1px solid {p['border']}; }}
QFrame#card, QFrame#statCard, QFrame#serverCard, QFrame#miniCard, QFrame#wizardCard {{ background: {p['card']}; border: 1px solid {p['border']}; border-radius: 16px; }}
QFrame#serverCard:hover {{ background: {p['card_hover']}; border-color: {p['input_border']}; }}
QFrame#cardAlt {{ background: {p['card_alt']}; border: 1px solid {p['border_soft']}; border-radius: 14px; }}
QFrame#hero {{ border: 1px solid {p['border']}; border-radius: 18px; background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 {p['hero_a']}, stop:0.55 {p['hero_b']}, stop:1 {p['hero_c']}); }}
QFrame#banner {{ border-radius: 12px; border: 1px solid {p['border']}; background: {p['card_alt']}; }}
QFrame#banner[tone="warn"] {{ background: {p['warn_soft']}; border-color: {p['warn']}; }}
QFrame#banner[tone="danger"] {{ background: {p['danger_soft']}; border-color: {p['danger']}; }}
QFrame#banner[tone="info"] {{ background: {p['blue_soft']}; border-color: {p['blue']}; }}
QFrame#banner[tone="success"] {{ background: {p['success_soft']}; border-color: {p['success']}; }}
QFrame#banner[tone="violet"] {{ background: {p['violet_soft']}; border-color: {p['violet']}; }}
QFrame#divider {{ background: {p['border_soft']}; max-height: 1px; min-height: 1px; border: none; }}
QFrame#vdivider {{ background: {p['border_soft']}; max-width: 1px; min-width: 1px; border: none; }}
QFrame#iconTile {{ background: {p['accent_soft']}; border-radius: 11px; }}
QFrame#iconTile[tone="violet"] {{ background: {p['violet_soft']}; }}
QFrame#iconTile[tone="blue"] {{ background: {p['blue_soft']}; }}
QFrame#iconTile[tone="warn"] {{ background: {p['warn_soft']}; }}
QFrame#iconTile[tone="danger"] {{ background: {p['danger_soft']}; }}
QFrame#iconTile[tone="neutral"] {{ background: {p['card_alt']}; }}
QFrame#navActive {{ background: {p['accent_soft']}; border-radius: 12px; }}
QSplitter::handle {{ background: transparent; width: 10px; }}
QScrollArea {{ border: none; background: transparent; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 9px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {p['scroll']}; min-height: 30px; border-radius: 4px; }}
QScrollBar::handle:vertical:hover {{ background: {p['input_border']}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
QScrollBar:horizontal {{ background: transparent; height: 9px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {p['scroll']}; min-width: 30px; border-radius: 4px; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}
QPushButton {{ border-radius: 10px; padding: 0 14px; min-height: 36px; font-weight: 600; font-size: 13px; }}
QPushButton[variant="primary"] {{ background: {p['accent']}; color: {p['accent_ink']}; border: 1px solid {p['accent']}; }}
QPushButton[variant="primary"]:hover {{ background: {p['accent_hover']}; border-color: {p['accent_hover']}; }}
QPushButton[variant="primary"]:pressed {{ background: {p['accent']}; }}
QPushButton[variant="secondary"] {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; }}
QPushButton[variant="secondary"]:hover {{ background: {p['card_hover']}; border-color: {p['input_border']}; }}
QPushButton[variant="ghost"] {{ background: transparent; color: {p['muted']}; border: 1px solid transparent; }}
QPushButton[variant="ghost"]:hover {{ background: {p['card_alt']}; color: {p['text']}; }}
QPushButton[variant="danger"] {{ background: {p['danger']}; color: #FFFFFF; border: 1px solid {p['danger']}; }}
QPushButton[variant="danger"]:hover {{ background: #FF8D9A; }}
QPushButton[variant="dangerOutline"] {{ background: transparent; color: {p['danger']}; border: 1px solid {p['danger']}; }}
QPushButton[variant="dangerOutline"]:hover {{ background: {p['danger_soft']}; }}
QPushButton[variant="soft"] {{ background: {p['accent_soft']}; color: {p['accent']}; border: 1px solid transparent; }}
QPushButton[variant="soft"]:hover {{ border-color: {p['accent']}; }}
QPushButton[variant="chip"] {{ background: {p['card_alt']}; color: {p['muted']}; border: 1px solid {p['border']}; border-radius: 16px; padding: 0 13px; min-height: 32px; font-weight: 500; font-size: 12px; }}
QPushButton[variant="chip"]:hover {{ color: {p['text']}; border-color: {p['input_border']}; }}
QPushButton[variant="chip"]:checked {{ background: {p['accent_soft']}; color: {p['accent']}; border-color: {p['accent']}; }}
QPushButton[variant="icon"] {{ background: transparent; color: {p['muted']}; border: 1px solid transparent; padding: 0; min-height: 32px; max-height: 32px; min-width: 32px; max-width: 32px; border-radius: 9px; }}
QPushButton[variant="icon"]:hover {{ background: {p['card_alt']}; color: {p['text']}; }}
QPushButton[variant="link"] {{ background: transparent; color: {p['accent']}; border: none; padding: 0 2px; min-height: 22px; font-weight: 600; }}
QPushButton[variant="link"]:hover {{ color: {p['accent_hover']}; }}
QPushButton:disabled {{ color: {p['dim']}; background: {p['card_alt']}; border-color: {p['border_soft']}; }}
QPushButton::menu-indicator {{ image: none; }}
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QDateEdit, QComboBox {{
    background: {p['input']}; color: {p['text']}; border: 1px solid {p['input_border']};
    border-radius: 10px; padding: 8px 11px; selection-background-color: {p['selection']}; selection-color: {p['text']};
}}
QLineEdit {{ min-height: 22px; }}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, QDateEdit:focus, QComboBox:focus {{ border: 1px solid {p['accent']}; }}
QLineEdit:disabled, QTextEdit:disabled, QComboBox:disabled {{ color: {p['dim']}; background: {p['card_alt']}; }}
QLineEdit[error="true"] {{ border: 1px solid {p['danger']}; }}
QComboBox {{ min-height: 22px; padding-right: 28px; }}
QComboBox QAbstractItemView {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 10px; selection-background-color: {p['accent_soft']}; selection-color: {p['accent']}; outline: 0; padding: 4px; }}
QTextEdit#code, QPlainTextEdit#code, QPlainTextEdit#log, QTextEdit#log {{ font-family: "Cascadia Mono", "JetBrains Mono", Consolas, "Courier New", monospace; font-size: 12px; background: {p['bg_elev']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 11px; padding: 10px; }}
QTextEdit#code {{ padding: 12px; }}
QCheckBox, QRadioButton {{ color: {p['text']}; spacing: 8px; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid {p['input_border']}; border-radius: 5px; background: {p['input']}; }}
QCheckBox::indicator:hover {{ border-color: {p['accent']}; }}
QCheckBox::indicator:checked {{ background: {p['accent']}; border: 1px solid {p['accent']}; }}
QRadioButton::indicator {{ width: 16px; height: 16px; border-radius: 9px; border: 1px solid {p['input_border']}; background: {p['input']}; }}
QRadioButton::indicator:hover {{ border-color: {p['accent']}; }}
QRadioButton::indicator:checked {{ border: 1px solid {p['accent']}; background: qradialgradient(cx:0.5, cy:0.5, radius:0.5, fx:0.5, fy:0.5, stop:0 {p['accent']}, stop:0.40 {p['accent']}, stop:0.48 {p['input']}, stop:1 {p['input']}); }}
QTableWidget, QTableView {{ background: transparent; alternate-background-color: {p['card_alt']}; border: none; gridline-color: transparent; selection-background-color: {p['accent_soft']}; selection-color: {p['text']}; outline: 0; }}
QTableWidget::item, QTableView::item {{ padding: 9px 8px; border: none; border-bottom: 1px solid {p['border_soft']}; }}
QTableWidget::item:selected {{ background: {p['accent_soft']}; color: {p['text']}; }}
QHeaderView {{ background: transparent; border: none; }}
QHeaderView::section {{ background: transparent; color: {p['muted']}; border: none; border-bottom: 1px solid {p['border']}; padding: 9px 8px; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; text-transform: uppercase; }}
QTableCornerButton::section {{ background: transparent; border: none; }}
QTabWidget::pane {{ border: none; background: transparent; top: -1px; }}
QTabBar {{ background: transparent; }}
QTabBar::tab {{ background: transparent; color: {p['muted']}; padding: 10px 15px; margin-right: 4px; border-bottom: 2px solid transparent; font-weight: 600; }}
QTabBar::tab:hover {{ color: {p['text']}; }}
QTabBar::tab:selected {{ color: {p['accent']}; border-bottom: 2px solid {p['accent']}; }}
QListWidget {{ background: transparent; border: none; outline: 0; }}
QListWidget::item {{ border-radius: 10px; padding: 9px 10px; margin: 2px 0; color: {p['text']}; }}
QListWidget::item:hover {{ background: {p['card_alt']}; }}
QListWidget::item:selected {{ background: {p['accent_soft']}; color: {p['accent']}; }}
QProgressBar {{ background: {p['card_alt']}; border: none; border-radius: 5px; height: 9px; text-align: center; color: transparent; }}
QProgressBar::chunk {{ background: {p['accent']}; border-radius: 5px; }}
QProgressBar#thin {{ height: 5px; }}
QMenu {{ background: {p['card']}; color: {p['text']}; border: 1px solid {p['border']}; border-radius: 10px; padding: 6px; }}
QMenu::item {{ padding: 8px 26px 8px 12px; border-radius: 7px; }}
QMenu::item:selected {{ background: {p['accent_soft']}; color: {p['accent']}; }}
QMenu::separator {{ height: 1px; background: {p['border_soft']}; margin: 6px 4px; }}
QMenu::icon {{ padding-left: 8px; }}
QToolButton {{ background: transparent; border: none; color: {p['muted']}; border-radius: 8px; padding: 4px; }}
QToolButton:hover {{ background: {p['card_alt']}; color: {p['text']}; }}
QGroupBox {{ border: 1px solid {p['border']}; border-radius: 14px; margin-top: 14px; padding-top: 12px; font-weight: 600; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 14px; padding: 0 6px; color: {p['muted']}; }}
QSplitter::handle:horizontal {{ width: 12px; }}
QSplitter::handle:vertical {{ height: 12px; }}
QFileDialog {{ background: {p['bg']}; }}
QMessageBox {{ background: {p['bg']}; }}
QToolBar {{ background: transparent; border: none; spacing: 4px; }}
QStatusBar {{ background: {p['bg']}; color: {p['muted']}; border-top: 1px solid {p['border_soft']}; }}
"""
