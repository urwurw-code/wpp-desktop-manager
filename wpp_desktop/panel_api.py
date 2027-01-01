"""Удалённый помощник для управления панелью WPP через её собственный HTTP API.

Помощник выполняется на VPS по SSH, читает локальный ключ сессии панели и
отправляет запрос на loopback-интерфейс панели. Это те же самые операции,
которые выполняет веб-интерфейс WPP: валидация, применение Xray/Caddy,
перезапуск служб и запись JSON выполняются самой панелью.

Ключ сессии, пароли и секреты клиентов никогда не возвращаются в локальный
журнал и не передаются в аргументах командной строки.
"""

from __future__ import annotations

import base64
import json

RESULT_MARKER = "WPP_PANEL_RESULT:"

REMOTE_HELPER = r'''
# -*- coding: utf-8 -*-
import base64, hashlib, hmac, json, os, re, secrets, sys, time
import urllib.error, urllib.parse, urllib.request

REQUEST = json.loads(base64.b64decode("__REQUEST_B64__").decode("utf-8"))
SERVICE_FILE = REQUEST.get("service_file") or "/etc/systemd/system/tproxy-panel.service"
KEY_FILE = REQUEST.get("key_file") or "/var/lib/tproxy-panel/session.key"
BASE_URL = REQUEST.get("base_url") or "http://127.0.0.1:8090"
SENSITIVE = {
    "secret", "secrets", "token", "tokens", "password", "passwords", "passphrase", "key",
    "hwid_hash", "device_secrets", "private_key", "privatekey", "api_key", "hash",
    "session", "session_key", "credential", "credentials",
}
SENSITIVE_FRAGMENTS = (
    "secret", "token", "password", "passwd", "passphrase", "private", "preshared",
    "hwid", "api_key", "session", "credential", "import_uri",
)


def emit(value):
    line = "WPP_PANEL_RESULT:" + json.dumps(value, ensure_ascii=False)
    try:
        sys.stdout.buffer.write(line.encode("utf-8") + b"\n")
        sys.stdout.buffer.flush()
    except Exception:
        print(line)


def read_text(path, default=""):
    try:
        with open(path, encoding="utf-8") as stream:
            return stream.read()
    except OSError:
        return default


def read_json(path, default):
    try:
        return json.loads(read_text(path, ""))
    except (ValueError, TypeError):
        return default


def service_env(name):
    text = read_text(SERVICE_FILE)
    match = re.search(r"(?m)^Environment=" + re.escape(name) + r"=(.*)$", text)
    return match.group(1).strip() if match else ""


def panel_path():
    return service_env("WEBPROXY_PANEL_PATH")


def panel_domain():
    domain = service_env("WEBPROXY_DOMAIN").strip()
    if not domain:
        dropin = read_text("/etc/systemd/system/caddy.service.d/tproxy.conf")
        match = re.search(r"(?m)^Environment=TPROXY_HOSTNAME=(.*)$", dropin)
        domain = match.group(1).strip() if match else ""
    return domain


def panel_config():
    return service_env("WEBPROXY_DOMAIN").strip(), panel_path()


def is_sensitive_key(key):
    name = str(key).lower()
    return name in SENSITIVE or any(fragment in name for fragment in SENSITIVE_FRAGMENTS)


def scrub(value, key=""):
    if key and is_sensitive_key(key):
        return None
    if isinstance(value, dict):
        return {k: scrub(v, k) for k, v in value.items() if not is_sensitive_key(k)}
    if isinstance(value, list):
        return [scrub(item) for item in value]
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def session_values():
    key = open(KEY_FILE, "rb").read()
    token = str(int(time.time())) + "-" + secrets.token_hex(16)
    sid = token + "." + hmac.new(key, token.encode(), hashlib.sha256).hexdigest()
    csrf = hmac.new(key, b"csrf:" + sid.encode(), hashlib.sha256).hexdigest()
    return "sid=" + sid, csrf


def collect_openflux():
    base = REQUEST.get("openflux_dir") or "/etc/web-proxy-panel/openflux"
    main = read_json(base + "/config.json", {})
    profiles = []
    try:
        for entry in os.listdir(base + "/profiles"):
            if not re.fullmatch(r"[a-f0-9]{16}", entry):
                continue
            profile = read_json(base + "/profiles/" + entry + "/config.json", None)
            if isinstance(profile, dict):
                profiles.append(profile)
    except OSError:
        pass
    return scrub(main if isinstance(main, dict) else {}), scrub(profiles)


def collect_state():
    users_path = REQUEST.get("users_file") or "/etc/web-proxy-panel/users.json"
    connections_path = REQUEST.get("connections_file") or "/etc/web-proxy-panel/connections.json"
    nodes_path = REQUEST.get("nodes_file") or "/var/lib/tproxy-panel/nodes.json"
    cascades_path = REQUEST.get("cascades_file") or "/etc/web-proxy-panel/cascades.json"
    users_doc = read_json(users_path, {"users": [], "subscriptions": []})
    connections_doc = read_json(connections_path, {"connections": []})
    nodes_doc = read_json(nodes_path, [])
    cascades_doc = read_json(cascades_path, {})
    routing_doc = read_json(REQUEST.get("routing_file") or "/var/lib/tproxy-panel/routing.json", {})
    traffic_doc = read_json(
        REQUEST.get("traffic_file") or "/var/lib/tproxy-panel/traffic.json", {}
    )
    if not isinstance(traffic_doc, dict) or not traffic_doc:
        fallback_traffic = users_doc.get("traffic") if isinstance(users_doc, dict) else None
        traffic_doc = fallback_traffic if isinstance(fallback_traffic, dict) else {}
    openflux_main, openflux_profiles = collect_openflux()
    if not isinstance(users_doc, dict):
        users_doc = {}
    if not isinstance(connections_doc, dict):
        connections_doc = {}

    def traffic_gb(profile_id):
        entry = traffic_doc.get(str(profile_id))
        if not isinstance(entry, dict):
            return None
        total = 0.0
        for key in ("up", "down"):
            try:
                total += max(0.0, float(entry.get(key, 0) or 0))
            except (TypeError, ValueError):
                return None
        return round(total / (1024 ** 3), 2)

    raw_users = users_doc.get("users", []) if isinstance(users_doc.get("users"), list) else []
    users_with_traffic = []
    for item in raw_users:
        if not isinstance(item, dict):
            continue
        prepared = dict(item)
        used = traffic_gb(prepared.get("id", ""))
        if used is not None:
            prepared["traffic_used_gb"] = used
        users_with_traffic.append(prepared)
    raw_subscriptions = (
        users_doc.get("subscriptions", []) if isinstance(users_doc.get("subscriptions"), list) else []
    )
    subscriptions_with_traffic = []
    for item in raw_subscriptions:
        if not isinstance(item, dict):
            continue
        prepared = dict(item)
        profile_ids = prepared.get("profile_ids") if isinstance(prepared.get("profile_ids"), list) else []
        observed = [traffic_gb(str(pid)) for pid in profile_ids]
        observed = [value for value in observed if value is not None]
        if observed:
            prepared["traffic_used_gb"] = round(sum(observed), 2)
        subscriptions_with_traffic.append(prepared)
    if isinstance(nodes_doc, dict):
        nodes_doc = nodes_doc.get("nodes", [])
    if not isinstance(nodes_doc, list):
        nodes_doc = []
    domain = panel_domain()
    connections = []
    for item in connections_doc.get("connections", []) if isinstance(connections_doc.get("connections"), list) else []:
        if not isinstance(item, dict):
            continue
        published = scrub(item)
        published.pop("advanced", None)
        connections.append(published)
    emit({
        "ok": True,
        "domain": domain,
        "panel_path": panel_path(),
        "version": read_text("/etc/web-proxy-panel/version").strip(),
        "connections": connections,
        "users": scrub(users_with_traffic),
        "subscriptions": scrub(subscriptions_with_traffic),
        "traffic": scrub(traffic_doc),
        "nodes": scrub(nodes_doc),
        "cascades": scrub(cascades_doc),
        "routing": scrub(routing_doc),
        "openflux": openflux_main,
        "openflux_profiles": openflux_profiles,
    })


def collect_links():
    users_path = REQUEST.get("users_file") or "/etc/web-proxy-panel/users.json"
    key_path = REQUEST.get("api_key_file") or "/var/lib/tproxy-panel/api.key"
    users_doc = read_json(users_path, {"users": [], "subscriptions": []})
    if not isinstance(users_doc, dict):
        users_doc = {}
    subscriptions = []
    for item in users_doc.get("subscriptions", []) if isinstance(users_doc.get("subscriptions"), list) else []:
        if isinstance(item, dict) and item.get("id") and item.get("token"):
            custom = item.get("custom_id", "")
            segment = custom + "/" if (
                isinstance(custom, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", custom)
            ) else ""
            subscriptions.append({
                "id": str(item["id"]), "name": str(item.get("name", "")),
                "url": "https://" + panel_domain() + "/wpp-sub/" + segment + str(item["token"]),
            })
    profiles = {}
    try:
        key = read_text(key_path).strip()
        request = urllib.request.Request(
            BASE_URL + "/wpp-api/v1/profiles",
            headers={"Authorization": "Bearer " + key, "Accept": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        for item in data.get("profiles", []) if isinstance(data, dict) else []:
            if isinstance(item, dict) and item.get("id") and isinstance(item.get("link"), str):
                profiles[str(item["id"])] = {
                    "name": str(item.get("name", "")), "protocol": str(item.get("protocol", "")),
                    "enabled": bool(item.get("enabled", True)), "link": item["link"],
                }
    except Exception:
        profiles = {}
    emit({"ok": True, "subscriptions": subscriptions, "profiles": profiles})


def post():
    endpoint = str(REQUEST.get("endpoint", ""))
    form = REQUEST.get("form") or {}
    if not endpoint.startswith("/") or "://" in endpoint or ".." in endpoint:
        emit({"ok": False, "message": "Недопустимый адрес операции панели."})
        return
    try:
        cookie, csrf = session_values()
    except OSError:
        emit({"ok": False, "message": "Не удалось прочитать ключ сессии панели WPP. Проверьте, что панель установлена и служба tproxy-panel запущена."})
        return
    payload = {str(k): str(v) for k, v in form.items() if v is not None}
    payload["csrf"] = csrf
    data = urllib.parse.urlencode(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Cookie": cookie,
        "X-WPP-Async": "1",
        "Accept": "application/json",
        "User-Agent": "WPP-Desktop-Manager",
    }
    url = BASE_URL + panel_path() + endpoint
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")

    opener = urllib.request.build_opener(NoRedirect)
    status = 0
    body = b""
    location = ""
    set_cookie = ""
    try:
        with opener.open(request, timeout=int(REQUEST.get("timeout", 180))) as response:
            status = response.status
            body = response.read()
            location = response.headers.get("Location", "")
            set_cookie = response.headers.get("Set-Cookie", "")
    except urllib.error.HTTPError as exc:
        status = exc.code
        body = exc.read()
        location = exc.headers.get("Location", "") if exc.headers else ""
        set_cookie = exc.headers.get("Set-Cookie", "") if exc.headers else ""
    except Exception as exc:
        emit({"ok": False, "message": "Не удалось обратиться к панели WPP: " + str(exc)})
        return
    text = body.decode("utf-8", "replace")
    if 300 <= status < 400:
        if "/login" in location:
            if endpoint == "/password" and status == 303 and "max-age=0" in set_cookie.lower():
                # Успешная смена пароля: панель ротирует ключ сессии и
                # принудительно завершает вход, поэтому редирект на /login
                # здесь является признаком успеха.
                emit({"ok": True, "status": status, "location": location})
            else:
                emit({"ok": False, "message": "Не удалось авторизоваться в панели WPP. Проверьте службу tproxy-panel и файл ключа сессии."})
        else:
            emit({"ok": True, "status": status, "location": location})
        return
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        if parsed.get("ok") is False or status >= 400:
            emit({"ok": False, "status": status, "message": str(parsed.get("message") or "Панель WPP отклонила операцию.")})
        else:
            emit({"ok": True, "status": status, "data": parsed, "location": location})
        return
    if status >= 400:
        message = re.sub(r"<[^>]+>", " ", text)
        message = re.sub(r"\s+", " ", message).strip()[:500]
        emit({"ok": False, "status": status, "message": message or ("HTTP %d" % status)})
        return
    emit({"ok": True, "status": status, "location": location, "body": text[:300]})


def download_backup():
    try:
        cookie, _ = session_values()
    except OSError:
        emit({"ok": False, "message": "Не удалось прочитать ключ сессии панели WPP."})
        return
    url = BASE_URL + panel_path() + "/backup-download"
    request = urllib.request.Request(
        url, headers={"Cookie": cookie, "Accept": "application/zip,*/*", "User-Agent": "WPP-Desktop-Manager"},
    )
    opener = urllib.request.build_opener(NoRedirect)
    status = 0
    body = b""
    location = ""
    disposition = ""
    content_type = ""
    try:
        with opener.open(request, timeout=120) as response:
            status = response.status
            body = response.read()
            location = response.headers.get("Location", "")
            disposition = response.headers.get("Content-Disposition", "")
            content_type = response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        status = exc.code
        body = exc.read()
        location = exc.headers.get("Location", "") if exc.headers else ""
    except Exception as exc:
        emit({"ok": False, "message": "Не удалось скачать резервную копию WPP: " + str(exc)})
        return
    if 300 <= status < 400 and "/login" in location:
        emit({"ok": False, "message": "Не удалось авторизоваться в панели WPP."})
        return
    if status != 200:
        emit({"ok": False, "status": status, "message": "Панель WPP не отдала резервную копию (HTTP %d)." % status})
        return
    if "text/html" in content_type.lower():
        emit({"ok": False, "message": "Панель WPP вернула страницу вместо архива. Проверьте службу tproxy-panel."})
        return
    match = re.search(r'filename="?([^";]+)"?', disposition)
    filename = match.group(1) if match else "wpp-settings-backup.zip"
    emit({"ok": True, "filename": filename, "size": len(body),
          "content_b64": base64.b64encode(body).decode("ascii")})


def restore_backup():
    try:
        raw = base64.b64decode(REQUEST.get("content_b64", "") or "")
    except Exception:
        emit({"ok": False, "message": "Некорректные данные резервной копии."})
        return
    if not raw or len(raw) > 16 * 1024 * 1024:
        emit({"ok": False, "message": "Архив пуст или превышает лимит 16 МБ."})
        return
    try:
        cookie, csrf = session_values()
    except OSError:
        emit({"ok": False, "message": "Не удалось прочитать ключ сессии панели WPP."})
        return
    url = BASE_URL + panel_path() + "/backup-restore"
    request = urllib.request.Request(
        url, data=raw, method="POST",
        headers={
            "Cookie": cookie, "X-WPP-CSRF": csrf, "Content-Type": "application/zip",
            "Accept": "application/json", "User-Agent": "WPP-Desktop-Manager",
        },
    )
    opener = urllib.request.build_opener(NoRedirect)
    status = 0
    body = b""
    location = ""
    try:
        with opener.open(request, timeout=240) as response:
            status = response.status
            body = response.read()
            location = response.headers.get("Location", "")
    except urllib.error.HTTPError as exc:
        status = exc.code
        body = exc.read()
        location = exc.headers.get("Location", "") if exc.headers else ""
    except Exception as exc:
        emit({"ok": False, "message": "Не удалось восстановить резервную копию WPP: " + str(exc)})
        return
    if 300 <= status < 400:
        emit({"ok": False, "message": "Не удалось авторизоваться в панели WPP для восстановления."})
        return
    try:
        parsed = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        parsed = None
    if isinstance(parsed, dict) and parsed.get("ok") is True and status < 400:
        emit({"ok": True, "status": status, "data": parsed})
        return
    if isinstance(parsed, dict) and parsed.get("message"):
        emit({"ok": False, "status": status, "message": str(parsed["message"])})
        return
    emit({"ok": False, "status": status, "message": "Панель WPP отклонила восстановление (HTTP %d)." % status})


def domain_status():
    job = read_json(REQUEST.get("domain_state_file") or "/run/web-panel-proxy-domain.json", {})
    if not isinstance(job, dict):
        job = {}
    emit({"ok": True, "job": {key: job.get(key) for key in (
        "id", "domain", "previous", "state", "message", "started",
    ) if key in job}})


try:
    action = REQUEST.get("action")
    if action == "state":
        collect_state()
    elif action == "links":
        collect_links()
    elif action == "post":
        post()
    elif action == "domain_status":
        domain_status()
    elif action == "download_backup":
        download_backup()
    elif action == "restore_backup":
        restore_backup()
    else:
        emit({"ok": False, "message": "Неизвестная операция панели."})
except Exception as exc:
    emit({"ok": False, "message": "Ошибка помощника панели: " + str(exc)})
'''


def build_remote_script(request: dict) -> str:
    encoded = base64.b64encode(json.dumps(request, ensure_ascii=False).encode("utf-8")).decode("ascii")
    return REMOTE_HELPER.replace("__REQUEST_B64__", encoded)


def parse_remote_output(output: str) -> dict:
    for line in reversed((output or "").splitlines()):
        if line.startswith(RESULT_MARKER):
            try:
                value = json.loads(line[len(RESULT_MARKER):])
            except ValueError:
                break
            if isinstance(value, dict):
                return value
            break
    raise ValueError("Панель WPP не вернула результат операции")


# Разрешённые изменяющие endpoints панели WPP.
PANEL_WRITE_ENDPOINTS = {
    "/connection-action",
    "/create-account",
    "/client-action",
    "/subscription-action",
    "/delete-user",
    "/node-action",
    "/cascade-action",
    "/ssh-cascade-action",
    "/cascade-ops",
    "/password",
    "/domain-action",
    "/backup-restore",
    "/openflux",
    "/openflux-profile",
    "/cdn-doctor-run",
    "/cdn-doctor-repair",
    "/routing-action",
}

CONNECTION_PROTOCOLS = ("vless", "hysteria", "awg20", "awg31", "mtproto", "web", "naive", "mieru")
DIRECT_ACCOUNT_PROTOCOLS = ("web", "mtproto", "vless", "hysteria", "awg20", "awg31", "naive", "mieru")
