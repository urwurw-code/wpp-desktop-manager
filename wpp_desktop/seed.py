"""Демо-стенд: три синтетических VPS, журнал, история и приветствие ассистента.

Демо-данные используют только зарезервированные IP (RFC 5737) и домены
.example.com. Они не содержат настоящих ключей и не требуют сети.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from .config import DEMO_LATEST, PROTOCOL_CATALOG, PROTOCOLS_BY_CODE, utc_now
from .discovery import demo_scan, diff_snapshots


def _iso_ago(**kwargs) -> str:
    return (datetime.now(timezone.utc) - timedelta(**kwargs)).isoformat(timespec="seconds")


def _base_server(core, **extra) -> dict:
    now = utc_now()
    data = {
        "id": "", "name": "", "host": "", "ssh_port": 22, "ssh_user": "root",
        "auth_type": "password", "key_path": "", "environment": "production",
        "kind": "existing", "linked": 1, "status": "online", "demo": 1,
        "wpp_installed": 1, "wpp_version": "", "latest_version": DEMO_LATEST,
        "domain": "", "panel_url": "", "panel_login": "admin", "management_mode": "manage",
        "os_name": "", "arch": "x86_64", "tmp_free_mb": 0, "vartmp_free_mb": 0,
        "users_count": 0, "traffic_today": 0.0, "ports_json": "[]", "firewall_json": "{}",
        "cert_json": "{}", "snapshot_json": "{}", "drift_json": "[]", "tags": "",
        "notes": "Демонстрационный сервер. IP и домены вымышленные.", "last_seen": now,
        "created_at": now, "updated_at": now,
    }
    data.update(extra)
    return data


def _server_fields_from_scan(scan: dict, drift: list | None = None) -> dict:
    return {
        "status": "online", "wpp_installed": int(bool(scan.get("wpp_installed"))),
        "wpp_version": scan.get("wpp_version", ""), "latest_version": scan.get("latest_version", DEMO_LATEST),
        "domain": scan.get("domain", ""), "panel_url": scan.get("panel_url", ""),
        "os_name": scan.get("os_name", ""), "arch": scan.get("arch", "x86_64"),
        "tmp_free_mb": scan.get("tmp_free_mb"), "vartmp_free_mb": scan.get("vartmp_free_mb"),
        "users_count": len(scan.get("users", [])),
        "traffic_today": round(sum(float(u.get("traffic_used_gb", 0) or 0) for u in scan.get("users", [])), 2),
        "ports_json": json.dumps(scan.get("ports", []), ensure_ascii=False),
        "firewall_json": json.dumps(scan.get("firewall", {}), ensure_ascii=False),
        "cert_json": json.dumps(scan.get("cert", {}), ensure_ascii=False),
        "snapshot_json": json.dumps(scan, ensure_ascii=False),
        "drift_json": json.dumps(drift or [], ensure_ascii=False),
        "last_seen": scan.get("collected_at") or utc_now(),
    }


def seed_demo(core) -> None:
    db = core.db
    if int(db.scalar("SELECT COUNT(*) FROM servers", default=0) or 0) > 0:
        return

    # --- Франкфурт: действующая WPP 2.9.1, есть обновление и дефицит /tmp ---
    fra = demo_scan("203.0.113.42", scenario="frankfurt")
    fra_id = "srv-demo-fra"
    _insert_server(core, _base_server(
        core, id=fra_id, name="Франкфурт · main", host="203.0.113.42", tags="existing,imported,production",
        kind="existing", **_server_fields_from_scan(fra),
    ))
    db.replace_imported_inventory(fra_id, fra)

    # --- Хельсинки: WPP 3.0.3, но локальная инвентаризация отстала (дрейф) ---
    hel_new = demo_scan("198.51.100.17", scenario="helsinki_drift")
    hel_old = json.loads(json.dumps(hel_new))
    hel_old["protocols"] = [p for p in hel_old["protocols"] if p["code"] != "mieru"]
    hel_old["users"] = [u for u in hel_old["users"] if u["name"] != "external-admin"]
    hel_old["warnings"] = []
    drift = diff_snapshots(hel_old, hel_new)
    hel_id = "srv-demo-hel"
    _insert_server(core, _base_server(
        core, id=hel_id, name="Хельсинки · edge", host="198.51.100.17", tags="existing,imported,edge",
        kind="existing", **_server_fields_from_scan(hel_new, drift),
    ))
    # users_count должен отражать импортированную локальную базу, а не удалённый снимок
    db.update_server(hel_id, users_count=len(hel_old.get("users", [])))
    db.replace_imported_inventory(hel_id, hel_old)

    # --- Москва: новый VPS, ещё онлайн не выходил ---
    msk_id = "srv-demo-msk"
    _insert_server(core, _base_server(
        core, id=msk_id, name="Москва · резерв", host="192.0.2.88", kind="new", demo=1,
        status="offline", wpp_installed=0, wpp_version="", domain="", panel_url="",
        tags="new,резерв", tmp_free_mb=None, vartmp_free_mb=None, last_seen="",
        os_name="", notes="Чистый VPS для установки WPP. Демо-стенд: сеть не используется.",
    ))

    # --- История обновлений и один реальный локальный демо-бэкап -----------
    fra_prev = "v2.8.1"
    db.add_update_history({
        "id": "upd-demo-fra-1", "server_id": fra_id, "server_name": "Франкфурт · main",
        "from_version": fra_prev, "to_version": "v2.9.1", "kind": "update", "status": "done",
        "details": "Плановое обновление. Перед обновлением создана резервная копия.",
        "created_at": _iso_ago(days=2, hours=3),
    })
    db.add_update_history({
        "id": "upd-demo-hel-1", "server_id": hel_id, "server_name": "Хельсинки · edge",
        "from_version": "v3.0.2", "to_version": "v3.0.3", "kind": "update", "status": "done",
        "details": "Обновление до актуальной стабильной версии.",
        "created_at": _iso_ago(hours=20),
    })

    # Резервная копия создаётся после логов, чтобы не засорять ленту событий.
    # --- Журнал -------------------------------------------------------------
    events = [
        (_iso_ago(minutes=9), fra_id, "Франкфурт · main", "Обнаружен дрейф конфигурации", "warn",
         "Хельсинки · edge: на сервере включён Mieru и появился пользователь external-admin вне GUI. Требуется синхронизация.", "warn"),
        (_iso_ago(minutes=46), fra_id, "Франкфурт · main", "Резервная копия создана", "ok",
         "Настройки WPP сохранены локально перед плановым обслуживанием.", "info"),
        (_iso_ago(hours=2, minutes=12), fra_id, "Франкфурт · main", "Сканирование сервера", "ok",
         "WPP: v2.9.1 · протоколов: 9 · пользователей: 4 · расхождений: 0", "info"),
        (_iso_ago(hours=7), hel_id, "Хельсинки · edge", "Проверка доступности панели", "ok",
         "HTTPS отвечает, сертификат действителен ещё 54 дня.", "info"),
        (_iso_ago(days=1, hours=2), msk_id, "Москва · резерв", "Проверка подключения", "warn",
         "VPS ещё не выходил на связь. Установите WPP через мастер установки.", "warn"),
        (_iso_ago(days=2, hours=3), fra_id, "Франкфурт · main", "Обновление WPP выполнено", "ok",
         f"{fra_prev} → v2.9.1. Резервная копия создана автоматически.", "info"),
        (_iso_ago(days=3, hours=1), hel_id, "Хельсинки · edge", "Подключён существующий VPS", "ok",
         "Автообнаружение: WPP v3.0.3. Режим «Управлять как есть». install.sh не запускался.", "info"),
        (_iso_ago(days=4, hours=5), fra_id, "Франкфурт · main", "Подключён существующий VPS", "ok",
         "Импортированы пользователи, подписки, ноды и каскад. Пароли сохранены в защищённом хранилище.", "info"),
        (_iso_ago(days=6), msk_id, "Москва · резерв", "VPS добавлен", "ok",
         "Новый сервер · 192.0.2.88:22 · демо-стенд.", "info"),
    ]
    for ts, server_id, server_name, action, result, details, level in events:
        db.execute(
            "INSERT INTO logs(ts, server_id, server_name, action, result, details, level) VALUES(?,?,?,?,?,?,?)",
            (ts, server_id, server_name, action, result, details, level),
        )

    try:
        backup = core.create_backup(fra_id, kind="manual", note="Демо-бэкап для примеров экспорта")
        # Сдвигаем время бэкапа в прошлое, чтобы лента выглядела естественно.
        db.execute("UPDATE backups SET created_at=? WHERE id=?", (_iso_ago(hours=5), backup["id"]))
        db.execute("UPDATE logs SET ts=? WHERE action='Создана резервная копия' AND server_id=?", (_iso_ago(hours=5), fra_id))
    except Exception:
        pass

    # --- Приветствие ассистента --------------------------------------------
    db.add_assistant_message(
        "assistant",
        "Здравствуйте! Я AI-ассистент WPP Desktop Manager.\n\n"
        "Опишите задачу обычными словами — я составлю план и выполню его после вашего подтверждения. "
        "Перед удалением, обновлением или откатом сначала создаётся резервная копия.\n\n"
        "Попробуйте: «Проверь, не сломалось ли что-то на сервере» или «Почему не работает AmneziaWG?».\n\n"
        "Сейчас активен локальный планировщик. OpenAI-совместимый провайдер или Ollama можно включить в Настройках.",
    )
    db.set_setting("demo_seeded", 1)


def _insert_server(core, data: dict) -> None:
    core.db.insert_server(data)
    core.secrets.set("ssh_password", data["id"], "demo-not-a-real-password")

