"""Лёгкая локализация. Русский — основной; английский включает ключевые элементы навигации и заголовки."""

from __future__ import annotations

_LANG = "ru"


def set_language(lang: str) -> None:
    global _LANG
    _LANG = "en" if str(lang).lower().startswith("en") else "ru"


def language() -> str:
    return _LANG


def tr(ru: str, en: str | None = None) -> str:
    if _LANG == "en" and en is not None:
        return en
    return ru

