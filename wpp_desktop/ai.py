"""AI-ассистент: локальный планировщик действий и опциональный LLM.

Безопасность:
  * LLM не получает пароли, ключи и токены — только имена/адреса/версии VPS;
  * LLM не может вернуть произвольную shell-команду: только whitelisted tools;
  * деструктивные шаги (удаление, откат, обновление, отвязка) всегда требуют
    подтверждения в GUI, независимо от ответа модели;
  * перед удалением/обновлением в план принудительно добавляется бэкап.
"""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any

from .config import PROTOCOLS_BY_CODE, is_stable_tag, normalize_tag, update_command

AI_TOOLS = {
    "open_connect_wizard", "open_install_wizard", "scan_server", "drift_report",
    "analyze_protocol", "backup", "update_panel", "rollback_panel",
    "uninstall_panel", "unlink_server", "open_panel",
}
DESTRUCTIVE_TOOLS = {"update_panel", "rollback_panel", "uninstall_panel", "unlink_server"}
PRE_BACKUP_TOOLS = {"update_panel", "rollback_panel", "uninstall_panel"}

PROTOCOL_ALIASES = [
    (r"amnezia\s*wg\s*3[.,]1|awg\s*3[.,]1|амнези\w*\s*3[.,]1", "awg31"),
    (r"amnezia\s*wg|awg|амнези\w*", "awg20"),
    (r"vless\s*reality|reality|реалити", "vless_reality"),
    (r"vless\s*xhttp|xhttp|влeсс|vless", "vless_xhttp"),
    (r"hysteria\s*2?|гистери\w*|хyster\w*", "hysteria2"),
    (r"naive\s*proxy|naive|наив", "naive"),
    (r"mieru|миеру|миру", "mieru"),
    (r"mtproto|мтпрото|мт-прото", "mtproto"),
    (r"telegram\s*web|web\s*proxy|веб[\s-]*прокси|tg\s*web", "tg_web"),
    (r"openflux|опенфлюкс|открытый\s*поток", "openflux"),
]

STOP_WORDS = {
    "vps", "vps.", "сервер", "сервера", "сервере", "панель", "панели", "панелью", "main", "edge",
    "резерв", "новый", "новая", "существующий", "действующий", "установленной",
    "установить", "подключить", "сделай", "бэкап", "удали", "обнови", "тест", "test",
}


def _normalize(text: str) -> str:
    return (text or "").replace("ё", "е").replace("Ё", "Е").strip()


def _find_host(text: str) -> str:
    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    if m:
        return m.group(0)
    m = re.search(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", text, re.I)
    if m and not m.group(0).lower().endswith((".sh", ".py", ".json", ".txt", ".md")):
        return m.group(0).lower()
    return ""


def _find_url(text: str) -> str:
    m = re.search(r"https?://[^\s<>\"']+", text)
    return m.group(0).rstrip(".,;)") if m else ""


def _protocol_from_text(text: str) -> str:
    low = _normalize(text).lower()
    for pattern, code in PROTOCOL_ALIASES:
        if re.search(pattern, low, re.I):
            return code
    return ""


def _resolve_server(text: str, core) -> dict | None:
    servers = [s for s in core.servers() if s.get("linked")]
    if not servers:
        return None
    low = _normalize(text).lower()
    m = re.search(r"(?:vps|сервер|машин[ауы]?|нод[ауы]?)\s*№?\s*(\d+)(?![\d.])", low)
    if not m:
        m = re.search(r"№\s*(\d+)(?![\d.])", low)
    if m:
        n = int(m.group(1))
        if 1 <= n <= len(servers):
            return servers[n - 1]
    for server in servers:
        candidates = [server.get("host", "").lower(), server.get("domain", "").lower()]
        if any(c and c in low for c in candidates):
            return server
    matches = []
    for server in servers:
        words = [w for w in re.findall(r"[a-zа-я0-9]+", _normalize(server.get("name", "")).lower()) if w not in STOP_WORDS]
        for word in words:
            stem = word[:5] if len(word) >= 6 else word
            if len(stem) >= 4 and stem in low:
                matches.append(server)
                break
    if len(matches) == 1:
        return matches[0]
    online = [s for s in servers if s.get("status") == "online" and s.get("wpp_installed")]
    return (online or servers)[0]


def _step(title: str, detail: str, tool: str, **args) -> dict:
    return {"title": title, "detail": detail, "tool": tool, "args": args, "status": "pending", "requires_confirmation": False}


def _plan(reply: str, title: str, steps: list[dict], *, server: dict | None = None, intent: str = "",
          requires_confirmation: bool = False, confirm_label: str = "") -> dict:
    if any(s["tool"] in DESTRUCTIVE_TOOLS for s in steps):
        requires_confirmation = True
    return {
        "reply": reply, "title": title, "steps": steps, "requires_confirmation": requires_confirmation,
        "confirm_label": confirm_label or "Выполнить план", "intent": intent,
        "server_id": (server or {}).get("id", ""), "fallback": False,
    }


def _help_plan(text: str) -> dict:
    reply = (
        "Я понимаю команды о VPS и WPP. Например:\n"
        "• «Подключи существующий VPS 203.0.113.42, там уже стоит панель»\n"
        "• «Проверь, не сломалось ли что-то на сервере»\n"
        "• «Обнови панель до v3.0.3» или «Сделай бэкап»\n"
        "• «Почему не работает AmneziaWG?»\n"
        "• «Сделай бэкап и удали панель с VPS №2»\n"
        "• «Установи панель на 203.0.113.50 с доменом panel.example.com»\n"
        "• «Открой панель на Франкфурте»\n\n"
        "Протоколы, пользователи, подписки и домен можно изменить на вкладке «Панель» приложения или в веб-панели WPP — для второго я открою её в браузере. "
        "Перед выполнением я покажу план. Удаление, обновление и отвязка требуют подтверждения; "
        "перед ними автоматически создаётся резервная копия."
    )
    return _plan(reply, "Чем помочь?", [], intent="help")


def build_plan(text: str, core) -> dict:
    """Локальный детерминированный планировщик (работает без сети и LLM)."""
    raw = (text or "").strip()
    if not raw:
        return _help_plan(raw)
    low = _normalize(raw).lower()
    server = _resolve_server(raw, core)
    host = _find_host(raw)
    protocol = _protocol_from_text(raw)
    tag_match = re.search(r"\bv\d+\.\d+\.\d+\b", low)
    tag = tag_match.group(0) if tag_match else ""

    # --- подключение существующего VPS ------------------------------------
    wants_import = "импорт" in low and any(x in low for x in ("панел", "пользовател", "подпис", "нод"))
    wants_connect = (
        ("подключ" in low and any(x in low for x in ("существующ", "действующ", "уже стоит", "уже установлен", "мой vps", "existing")))
        or ("connect" in low and "existing" in low)
    )
    if wants_import or wants_connect:
        url = _find_url(raw)
        wizard_host = host or ""
        steps = [_step(
            "Открыть мастер подключения (автообнаружение)",
            f"Адрес: {wizard_host or (url if wants_import else '') or 'будет указан в мастере'}. Мастер выполнит только чтение по SSH и не запустит install.sh.",
            "open_connect_wizard", mode="A", host=wizard_host,
        )]
        if wants_import:
            reply = (
                "Прямой импорт пользователей, подписок и нод из веб-панели WPP не поддерживается: у панели нет полного API, "
                "а подключаться к ней по паролю администратора приложение не будет. "
                "Открою мастер подключения по SSH: он прочитает установленную панель на сервере и импортирует доступные данные."
            )
        else:
            reply = (
                "Открою мастер «Подключить действующий VPS». Он проверит SSH, найдёт WPP, покажет карту сервера "
                "и предложит режим «Управлять как есть». По умолчанию панель не переустанавливается и конфиги не перезаписываются."
            )
        return _plan(reply, "Подключение существующего VPS", steps, server=server, intent="connect_existing")

    # --- установка (только мастер, без автоматического запуска) ----------
    if any(x in low for x in ("установи", "установить", "поставь", "install")) and any(x in low for x in ("панел", "wpp", "panel")):
        if not host:
            host = _find_host(low) or ""
        domain = ""
        m = re.search(r"(?:с\s+доменом|домен|domain)\s+([a-z0-9.-]+\.[a-z]{2,})", low, re.I)
        if m:
            domain = m.group(1)
        existing = next((s for s in core.servers() if s.get("host") == host and s.get("linked")), None)
        prefill = {"host": host, "domain": domain, "tag": tag, "server_id": existing["id"] if existing else ""}
        if existing and existing.get("wpp_installed"):
            reply = (
                f"На {host} уже установлена WPP {existing.get('wpp_version')}. Я не буду переустанавливать её автоматически. "
                "Открою мастер установки: чистая установка на существующем VPS потребует отдельного подтверждения и бэкапа."
            )
            title = "Переустановка существующего VPS"
        else:
            reply = (
                "Открою мастер установки с заполненными адресом и версией. В мастере нужно указать email, логин и пароль "
                "администратора и проверить точную команду install.sh перед запуском."
            )
            title = "Установка WPP"
        steps = [_step("Открыть мастер установки", f"VPS: {host or 'не указан'}; домен: {domain or 'не указан'}; тег: {tag or 'последний стабильный'}", "open_install_wizard", **prefill)]
        return _plan(reply, title, steps, server=existing, intent="install")

    # --- откат -------------------------------------------------------------
    if any(x in low for x in ("откат", "rollback")) and any(x in low for x in ("панел", "wpp", "верси", "rollback")) or low.startswith("откати"):
        if not server:
            return _plan("Не нашёл сервер для отката. Добавьте VPS и повторите команду.", "Откат", [], intent="rollback")
        target = tag
        if not target:
            history = core.db.update_history(server["id"])
            candidates = [h.get("from_version") for h in history if h.get("from_version") and is_stable_tag(h["from_version"])]
            if candidates:
                target = candidates[0]
        if not target:
            reply = "В истории обновлений этого сервера нет версии для отката. Укажите тег явно, например «откати панель на v3.0.2»."
            return _plan(reply, "Откат", [], server=server, intent="rollback")
        steps = [
            _step("Резервная копия", "Автоматический бэкап текущих настроек перед откатом.", "backup", server_id=server["id"], kind="pre_update"),
            _step("Откатить панель", f"Запустить обновление на {target} через штатный web-panel-proxy-update.", "rollback_panel", server_id=server["id"], tag=target),
        ]
        return _plan(
            f"План отката WPP на «{server['name']}»: {server.get('wpp_version') or '—'} → {target}. Сначала бэкап, затем откат и проверка результата.",
            "Откат версии WPP", steps, server=server, intent="rollback", requires_confirmation=True, confirm_label="Подтвердить откат",
        )

    # --- удаление панели ---------------------------------------------------
    if "удал" in low and any(x in low for x in ("панел", "wpp")) and not any(x in low for x in ("из списка", "из базы", "запись")):
        if not server:
            return _plan("Не нашёл VPS, с которого нужно удалить панель.", "Удаление панели", [], intent="uninstall")
        if not server.get("wpp_installed"):
            return _plan(f"На сервере «{server['name']}» панель не установлена — удалять нечего.", "Удаление панели", [], server=server, intent="uninstall")
        steps = [
            _step("Резервная копия", "Сначала сохранить настройки WPP локально. Без успешного бэкапа удаление не начнётся.", "backup", server_id=server["id"], kind="pre_uninstall"),
            _step("Удалить панель WPP", "Будут удалены службы, пользователи, подписки, ключи, настройки и файлы сайта. Отменить это действие нельзя.", "uninstall_panel", server_id=server["id"]),
        ]
        return _plan(
            f"Удаление панели WPP на «{server['name']}» ({server['host']}) — необратимая операция. "
            "Сначала будет создан бэкап, затем панель будет удалена. Понадобится явное подтверждение.",
            "Удаление панели WPP", steps, server=server, intent="uninstall", requires_confirmation=True, confirm_label="Удалить панель",
        )

    # --- отвязка -----------------------------------------------------------
    if any(x in low for x in ("отвяж", "отвязать")) and any(x in low for x in ("vps", "сервер", "нод", "его")):
        if not server:
            return _plan("Не нашёл сервер для отвязки.", "Отвязка", [], intent="unlink")
        steps = [_step("Отвязать только здесь", "Исключить VPS из управления на этом компьютере. На сервере ничего не изменится.", "unlink_server", server_id=server["id"])]
        return _plan(
            f"Отвязка «{server['name']}» только на этом компьютере. Панель и ключи на VPS продолжат работать; ранее выданные ключи могут оставаться активными.",
            "Отвязать VPS локально", steps, server=server, intent="unlink", requires_confirmation=True, confirm_label="Отвязать только здесь",
        )

    # --- обновление --------------------------------------------------------
    if (any(x in low for x in ("обнови", "обновить", "update")) and any(x in low for x in ("панел", "wpp", "верси", "до v", "update")) and "проверь обновлен" not in low):
        if not server:
            return _plan("Не нашёл сервер для обновления.", "Обновление WPP", [], intent="update")
        target = tag or (server.get("latest_version") or core.latest_stable())
        if not server.get("wpp_installed"):
            return _plan(f"На сервере «{server['name']}» не установлена WPP. Для установки используйте мастер установки.", "Обновление WPP", [], server=server, intent="update")
        if target == server.get("wpp_version"):
            return _plan(f"На сервере «{server['name']}» уже установлена версия {target}.", "Обновление WPP", [], server=server, intent="update")
        steps = [
            _step("Резервная копия", "Автоматический бэкап настроек перед изменением действующего VPS.", "backup", server_id=server["id"], kind="pre_update"),
            _step(f"Обновить до {target}", f"Штатная команда: {update_command(target)}", "update_panel", server_id=server["id"], tag=target),
        ]
        return _plan(
            f"План обновления «{server['name']}»: {server.get('wpp_version') or '—'} → {target}. Сначала бэкап, затем обновление; при ошибке /tmp будет предложен обходной путь.",
            "Обновление WPP", steps, server=server, intent="update", requires_confirmation=True, confirm_label="Подтвердить обновление",
        )

    # --- диагностика -------------------------------------------------------
    diagnostic_words = ("проверь", "проверить", "диагност", "не работает", "сломал", "дрейф", "пересканир", "rescан", "scan", "почему")
    if any(x in low for x in diagnostic_words) and not any(x in low for x in ("обнови", "установи", "бэкап", "удали")):
        if not server:
            return _plan("Сначала добавьте или подключите VPS — тогда я смогу провести диагностику.", "Диагностика", [], intent="diagnostics")
        if protocol and any(x in low for x in ("почему", "не работает", "диагност", "проверь")):
            steps = [
                _step("Пересканировать сервер", f"Прочитать состояние «{server['name']}» без изменений.", "scan_server", server_id=server["id"]),
                _step(f"Проверить {PROTOCOLS_BY_CODE[protocol]['name']}", "Сверить состояние протокола, порт, файрвол и последние данные сканирования.", "analyze_protocol", server_id=server["id"], code=protocol),
            ]
            return _plan(
                f"Проверю «{server['name']}» и разберу, почему {PROTOCOLS_BY_CODE[protocol]['name']} может не работать. Сначала пересканирование, затем анализ порта, файрвола и статуса протокола.",
                f"Диагностика: {PROTOCOLS_BY_CODE[protocol]['name']}", steps, server=server, intent="diagnostics",
            )
        steps = [
            _step("Пересканировать сервер", "Повторное автообнаружение WPP, сервисов, портов, домена и файрвола. Только чтение.", "scan_server", server_id=server["id"]),
            _step("Отчёт о дрейфе", "Сравнить новый снимок с локальной инвентаризацией и показать расхождения.", "drift_report", server_id=server["id"]),
        ]
        return _plan(
            f"Проверю «{server['name']}»: пересканирую сервер и сравню с локальной базой. Если на сервере что-то меняли вне GUI, я покажу дрейф и предложу синхронизировать данные.",
            "Проверка состояния и дрейфа", steps, server=server, intent="drift",
        )

    # --- протоколы, пользователи, подписки: только веб-панель --------------
    wants_protocol_change = bool(protocol) and any(
        x in low for x in ("настро", "включ", "выключ", "отключ", "измени", "поставь", "configure", "enable", "disable")
    )
    wants_user = any(x in low for x in ("создай пользовател", "добавь пользовател", "new user", "create user")) and "пользовател" in low
    wants_subscription = any(x in low for x in ("создай подписк", "новая подписк", "create subscription"))
    if wants_protocol_change or wants_user or wants_subscription:
        if not server:
            return _plan("Сначала добавьте или подключите VPS — тогда я помогу открыть его панель.", "Веб-панель WPP", [], intent="open_panel")
        if not server.get("wpp_installed"):
            return _plan(f"На сервере «{server['name']}» панель WPP не установлена. Сначала установите её через мастер установки.", "Веб-панель WPP", [], server=server, intent="open_panel")
        steps = [_step("Открыть веб-панель WPP", server.get("panel_url") or f"https://{server['host']}", "open_panel", server_id=server["id"])]
        reply = (
            "Протоколы, пользователи и подписки можно изменить на вкладке «Панель» приложения или в веб-панели WPP. "
            "Ассистент не выполняет эти изменения сам и откроет панель в браузере; после изменений пересканируйте сервер, чтобы обновить локальную карту."
        )
        return _plan(reply, "Изменение через веб-панель WPP", steps, server=server, intent="open_panel")

    # --- только бэкап ------------------------------------------------------
    if any(x in low for x in ("бэкап", "backup", "резервн")):
        if not server:
            return _plan("Не нашёл сервер для резервной копии.", "Резервная копия", [], intent="backup")
        if not server.get("wpp_installed"):
            return _plan(f"На сервере «{server['name']}» не установлена WPP — сохранять нечего.", "Резервная копия", [], server=server, intent="backup")
        steps = [_step("Создать резервную копию", f"Сохранить настройки WPP с «{server['name']}» в локальное защищённое хранилище приложения.", "backup", server_id=server["id"], kind="manual")]
        return _plan(f"Создам резервную копию настроек WPP с «{server['name']}» и сохраню её локально.", "Резервная копия", steps, server=server, intent="backup")

    # --- домен -------------------------------------------------------------
    if any(x in low for x in ("привяжи домен", "смени домен", "установи домен", "домен панели")) and any(x in low for x in ("привяж", "смен", "установ", "подключ", "domain")):
        if not server:
            return _plan("Не нашёл сервер для привязки домена.", "Домен панели", [], intent="open_panel")
        steps = [_step("Открыть веб-панель WPP", server.get("panel_url") or f"https://{server['host']}", "open_panel", server_id=server["id"])]
        reply = (
            "Домен привязывается в веб-панели WPP в разделе настроек: приложение не меняет DNS и домен на сервере автоматически. "
            "Открою панель в браузере. Напоминание: A-запись должна указывать на VPS, а проксирование DNS — быть выключено («Только DNS»)."
        )
        return _plan(reply, "Домен панели", steps, server=server, intent="open_panel")

    # --- открыть панель ----------------------------------------------------
    if any(x in low for x in ("открой панел", "open panel")) and server:
        steps = [_step("Открыть панель в браузере", server.get("panel_url") or "Адрес панели не сохранён.", "open_panel", server_id=server["id"])]
        return _plan(f"Открою панель «{server['name']}» в браузере: {server.get('panel_url') or '—'}.", "Открыть панель", steps, server=server, intent="open_panel")

    return _help_plan(raw)


# ---------------------------------------------------------------------------
# Анализ протокола для диагностики
# ---------------------------------------------------------------------------

def analyze_protocol(core, server_id: str, code: str) -> str:
    server = core.server(server_id)
    if not server:
        raise ValueError("Сервер не найден")
    spec = PROTOCOLS_BY_CODE.get(code)
    if not spec:
        raise ValueError("Неизвестный протокол")
    protocols = {p["code"]: p for p in core.db.protocols(server_id)}
    snapshot = server.get("snapshot") or {}
    proto = protocols.get(code)
    findings: list[tuple[str, str]] = []
    advice: list[str] = []
    if not proto:
        findings.append(("fail", f"{spec['name']} не найден в подключениях на сервере."))
        advice.append("Включите протокол в веб-панели WPP в разделе «Подключения».")
    elif not proto.get("enabled"):
        findings.append(("fail", f"{spec['name']} выключен — клиенты не могут подключиться."))
        advice.append("Включите протокол и проверьте, что его порт открыт в файрволе VPS и провайдера.")
    else:
        findings.append(("ok", f"{spec['name']} включён, порт {proto['port']}/{proto['transport']}."))
        occupied = [
            p for p in protocols.values()
            if p["id"] != proto["id"] and p.get("enabled") and p["port"] == proto["port"] and p["transport"] == proto["transport"]
        ]
        shared = proto["port"] == 443 and proto["transport"] == "tcp" and code in ("vless_xhttp", "naive", "tg_web")
        if occupied and not shared:
            findings.append(("fail", "Порт занят другим включённым протоколом: " + ", ".join(p["name"] for p in occupied) + "."))
            advice.append("Назначьте протоколу отдельный порт или выключите конфликтующее подключение.")
        # Файрвол
        firewall = snapshot.get("firewall") or {}
        allowed = [str(a).lower() for a in firewall.get("allowed", [])]
        port = int(proto["port"])
        port_allowed = any(
            (a.startswith(str(port) + "/") and proto["transport"] in a)
            or (":" in a and a.split(":")[0].isdigit() and int(a.split(":")[0]) <= port <= int(re.match(r"^\d+:(\d+)", a).group(1)) and (a.endswith("/udp") == (proto["transport"] == "udp")))
            for a in allowed
        )
        if firewall and not port_allowed:
            findings.append(("warn", f"В правилах {firewall.get('backend', 'файрвола')} не найдено разрешение для {port}/{proto['transport']}."))
            advice.append(f"Откройте {port}/{proto['transport']} в файрволе VPS и у хостинг-провайдера.")
        elif firewall:
            findings.append(("ok", f"Порт {port}/{proto['transport']} присутствует в правилах файрвола."))
        # Наблюдаемые сокеты
        observed = [p for p in snapshot.get("ports", []) if p.get("key") == f"{port}/{proto['transport']}"]
        if observed and observed[0].get("state") != "open":
            findings.append(("warn", f"Порт {port}/{proto['transport']} не прослушивается по данным последнего сканирования."))
            advice.append("Проверьте службу протокола: systemctl status tproxy-server / caddy / web-panel-proxy-awg@… и журнал через SSH.")
        elif observed:
            findings.append(("ok", f"Порт {port}/{proto['transport']} прослушивается на сервере."))
        if code == "hysteria2" and proto["port"] != 443:
            findings.append(("info", "Hysteria2 использует нестандартный порт — проверьте его в клиентской ссылке."))
        if code in ("awg20", "awg31") and not 52000 <= port <= 52999:
            findings.append(("warn", f"Порт {port} вне диапазона 52000–52999, который WPP использует для AWG."))
        if code in ("awg20", "awg31"):
            findings.append(("info", "Для AWG: проверьте, что профиль не устарел после смены ключей/каскада, и скачайте свежий .conf или QR."))
            if (snapshot.get("firewall") or {}).get("status") not in ("active", "configured"):
                findings.append(("warn", "Файрвол не активен или его состояние не определено — UDP-порт может быть закрыт провайдером."))
        if code in ("vless_reality",) and not server.get("domain"):
            findings.append(("info", "Панель установлена по IP: VLESS REALITY ожидается на 8443/tcp, а не на 443/tcp."))
        if code == "naive" and not server.get("domain"):
            findings.append(("fail", "NaiveProxy требует привязанный домен и действующий сертификат."))
            advice.append("Привяжите домен к панели (A-запись, «Только DNS») и включите NaiveProxy заново.")
    if server.get("disk_risk"):
        findings.append(("info", f"/tmp свободно {server.get('tmp_free_mb')} МБ — для обновления используйте обходной путь через /var/tmp."))
    icons = {"ok": "OK", "warn": "!", "fail": "!", "info": "i"}
    lines = [f"Диагностика «{spec['name']}» на {server['name']} ({server['host']}):"]
    lines += [f"  {icons.get(level, '•')} {text}" for level, text in findings]
    if advice:
        lines.append("Что сделать:")
        lines += [f"  {i}. {item}" for i, item in enumerate(dict.fromkeys(advice), start=1)]
    lines.append("Это анализ последнего снимка. Для реального VPS пересканируйте сервер перед выводами.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# LLM-планировщик (OpenAI-совместимый API / Ollama)
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """Ты — планировщик действий приложения WPP Desktop Manager для управления WEB PANEL PROXY на VPS.
Верни ТОЛЬКО валидный JSON без markdown:
{"reply": "краткое объяснение на русском", "title": "заголовок плана", "requires_confirmation": false, "confirm_label": "Подтвердить", "steps": [{"title": "...", "detail": "...", "tool": "имя_инструмента", "args": {...}}]}

Доступные инструменты и аргументы:
- open_connect_wizard {mode: "A"|"C", host?: "..."} — открыть мастер подключения существующего VPS (A — автообнаружение по SSH, C — ручная настройка).
- open_install_wizard {host?: "...", domain?: "...", tag?: "...", server_id?: "..."} — открыть мастер установки. Никогда не запускай установку как инструмент.
- scan_server {server_id} — пересканировать VPS (только чтение).
- drift_report {server_id} — отчёт о расхождениях после сканирования.
- analyze_protocol {server_id, code} — диагностика протокола (vless_xhttp, vless_reality, hysteria2, awg20, awg31, naive, mieru, mtproto, tg_web, openflux).
- backup {server_id, kind: "manual"|"pre_update"|"pre_uninstall"}.
- update_panel {server_id, tag: "vX.Y.Z"}.
- rollback_panel {server_id, tag: "vX.Y.Z"}.
- uninstall_panel {server_id}.
- unlink_server {server_id}.
- open_panel {server_id} — открыть веб-панель WPP в браузере.

Правила:
1. Используй только server_id из списка ниже. Не выдумывай id, адреса и версии.
2. Для update_panel, rollback_panel и uninstall_panel всегда ставь первым шагом backup; в requires_confirmation=true.
3. Никогда не планируй переустановку существующего VPS без явной просьбы пользователя. Если просят установить панель на VPS, где она уже есть, открой мастер установки и предупреди.
4. Протоколы, пользователи, подписки и домен можно изменить на вкладке «Панель» приложения или в веб-панели WPP. Для таких запросов не выдумывай инструменты изменения: предложи шаг open_panel и объясни в reply, что действие выполняется в панели (или на вкладке «Панель» приложения), а затем при желании пересканировать сервер.
5. Прямой импорт данных из веб-панели не поддерживается — предлагай подключение по SSH (режим A мастера).
6. Не выводи пароли, ключи, токены, ссылки подключений. Не придумывай shell-команды.
7. Если запрос не про WPP/VPS, верни steps=[] и короткий полезный ответ.
8. В reply не обещай, что действие уже выполнено: сначала показывается план и запрашивается подтверждение.
9. Отвечай на языке пользователя (по умолчанию русский)."""


def _context_for_llm(core) -> str:
    lines = ["Серверы (только метаданные, без секретов):"]
    for item in core.servers_brief():
        lines.append(
            f"{item['index']}. id={item['id']}; имя={item['name']}; host={item['host']}; "
            f"тип={'существующий' if item['kind'] == 'existing' else 'новый'}; статус={item['status']}; "
            f"WPP={item['version'] or 'не установлена'}; домен={item['domain'] or '—'}; пользователей={item['users']}"
        )
    if len(lines) == 1:
        lines.append("(серверов пока нет)")
    return "\n".join(lines)


def request_llm_plan(text: str, core) -> dict:
    provider = core.db.setting("ai_provider", "off")
    base_url = (core.db.setting("ai_base_url", "") or "").rstrip("/")
    model = core.db.setting("ai_model", "") or ""
    if provider == "off":
        raise RuntimeError("AI-провайдер выключен")
    if not base_url:
        raise RuntimeError("Не указан base URL AI-провайдера")
    if not model:
        raise RuntimeError("Не указана модель AI")
    user_content = f"{_context_for_llm(core)}\n\nЗапрос пользователя: {text}"
    if provider == "openai":
        key = core.secrets.get("ai_api_key", "app")
        if not key:
            raise RuntimeError("Не указан API-ключ OpenAI-совместимого провайдера")
        url = base_url + ("/chat/completions" if not base_url.endswith("/chat/completions") else "")
        payload = {
            "model": model, "temperature": 0.1, "messages": [
                {"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_content},
            ],
        }
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
    elif provider == "ollama":
        url = base_url + ("/api/chat" if not base_url.endswith("/api/chat") else "")
        payload = {
            "model": model, "stream": False, "format": "json",
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_content}],
        }
        headers = {"Content-Type": "application/json"}
    else:
        raise RuntimeError("Неизвестный AI-провайдер")
    request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=45) as response:
        data = json.loads(response.read().decode("utf-8"))
    if provider == "openai":
        content = data["choices"][0]["message"]["content"]
    else:
        content = data.get("message", {}).get("content") or data.get("response", "")
    if isinstance(content, list):
        content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
    return _parse_llm_json(str(content))


def _parse_llm_json(content: str) -> dict:
    text = content.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    try:
        value = json.loads(text)
    except ValueError:
        start, end = text.find("{"), text.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("LLM вернул не JSON")
        value = json.loads(text[start:end + 1])
    if not isinstance(value, dict):
        raise ValueError("LLM вернул не объект плана")
    return value


def sanitize_llm_plan(plan: dict, core) -> dict | None:
    """Проверяет план LLM и оставляет только безопасные известные инструменты."""
    if not isinstance(plan, dict):
        return None
    server_ids = {s["id"] for s in core.servers()}
    raw_steps = plan.get("steps") if isinstance(plan.get("steps"), list) else []
    steps: list[dict] = []
    for raw in raw_steps[:12]:
        if not isinstance(raw, dict):
            continue
        tool = str(raw.get("tool", ""))
        if tool not in AI_TOOLS:
            continue
        args_in = raw.get("args") if isinstance(raw.get("args"), dict) else {}
        args: dict[str, Any] = {}
        needed_id = tool not in ("open_connect_wizard", "open_install_wizard")
        sid = str(args_in.get("server_id", ""))
        if needed_id:
            if sid not in server_ids:
                continue
            args["server_id"] = sid
        if tool in ("scan_server", "drift_report", "update_panel", "rollback_panel", "uninstall_panel", "unlink_server", "open_panel"):
            pass
        elif tool == "open_connect_wizard":
            mode = str(args_in.get("mode", "A")).upper()
            args["mode"] = mode if mode in ("A", "C") else "A"
            args["host"] = str(args_in.get("host", ""))[:253]
        elif tool == "open_install_wizard":
            args["host"] = str(args_in.get("host", ""))[:253]
            args["domain"] = str(args_in.get("domain", ""))[:253]
            candidate_tag = normalize_tag(str(args_in.get("tag", "")))
            args["tag"] = candidate_tag if is_stable_tag(candidate_tag) else ""
            args["server_id"] = sid if sid in server_ids else ""
        elif tool == "analyze_protocol":
            code = str(args_in.get("code", ""))
            if code not in PROTOCOLS_BY_CODE:
                continue
            args["code"] = code
        elif tool == "backup":
            kind = str(args_in.get("kind", "manual"))
            args["kind"] = kind if kind in ("manual", "pre_update", "pre_uninstall") else "manual"
        elif tool in ("update_panel", "rollback_panel"):
            candidate = normalize_tag(str(args_in.get("tag", "")))
            if not is_stable_tag(candidate):
                continue
            args["tag"] = candidate
        steps.append({
            "title": str(raw.get("title") or tool)[:120], "detail": str(raw.get("detail") or "")[:500],
            "tool": tool, "args": args, "status": "pending", "requires_confirmation": False,
        })
    # Принудительно добавляем бэкап перед опасными операциями и запрещаем дубли.
    final_steps: list[dict] = []
    for step_item in steps:
        tool = step_item["tool"]
        if tool in PRE_BACKUP_TOOLS and not any(s["tool"] == "backup" and s["args"].get("server_id") == step_item["args"].get("server_id") for s in final_steps):
            final_steps.append({
                "title": "Резервная копия", "detail": "Автоматический бэкап настроек перед изменением.",
                "tool": "backup", "args": {"server_id": step_item["args"]["server_id"], "kind": "pre_update"}, "status": "pending",
                "requires_confirmation": False,
            })
        # Бэкап ставим и перед удалением, если модели не удалось его добавить.
        if tool == "uninstall_panel" and not any(s["tool"] == "backup" and s["args"].get("server_id") == step_item["args"].get("server_id") for s in final_steps):
            final_steps.append({
                "title": "Резервная копия", "detail": "Сначала сохранить настройки WPP локально.",
                "tool": "backup", "args": {"server_id": step_item["args"]["server_id"], "kind": "pre_uninstall"}, "status": "pending",
                "requires_confirmation": False,
            })
        final_steps.append(step_item)
    requires_confirmation = bool(plan.get("requires_confirmation")) or any(s["tool"] in DESTRUCTIVE_TOOLS for s in final_steps)
    confirm_label = str(plan.get("confirm_label") or "Выполнить план")[:60]
    reply = str(plan.get("reply") or "").strip()
    if not reply:
        reply = "План действий готов. Проверьте шаги и подтвердите выполнение."
    server_id = str(plan.get("server_id") or "")
    if server_id not in server_ids:
        server_id = steps[0]["args"].get("server_id", "") if steps else ""
    return {
        "reply": reply, "title": str(plan.get("title") or "План действий")[:120], "steps": final_steps,
        "requires_confirmation": requires_confirmation, "confirm_label": confirm_label,
        "server_id": server_id, "intent": "llm", "fallback": False,
    }
