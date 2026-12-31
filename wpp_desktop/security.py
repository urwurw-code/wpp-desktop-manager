"""Секреты, мастер-пароль, редакция чувствительных данных и валидация ввода."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import os
import re
import secrets
import sys
from pathlib import Path
from typing import Any

from .config import HOST_RE, EMAIL_RE, DOMAIN_RE, normalize_tag, is_stable_tag, utc_now
from .crypto import aead_decrypt, aead_encrypt, random_nonce

_AAD_SYSTEM = b"wpp-secret-v1:device"
_AAD_PASSWORD = b"wpp-secret-v1:password"
_PBKDF2_ROUNDS = 390_000


class SecretStoreError(RuntimeError):
    pass


class ValidationError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Редакция секретов в логах и сообщениях
# ---------------------------------------------------------------------------

_SENSITIVE_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)([A-Za-z0-9._\-]+)"), r"\1***"),
    (re.compile(r"(?i)\b(password|passwd|pwd|passphrase|token|api[_-]?key|secret|authorization)\b(\s*[:=]\s*)(['\"]?)([^\s'\",;]+)"), r"\1\2\3***"),
    (re.compile(r"(?i)(https?://)([^/\s:@]+):([^/\s@]+)@"), r"\1\2:***@"),
    (re.compile(r"(?i)(--password(?:=|\s+))(\S+)"), r"\1***"),
    (re.compile(r"(?i)(wpp-sub/)([A-Za-z0-9_\-]{16,})"), r"\1***"),
]


def redact(text: Any) -> str:
    """Убирает пароли/токены из строки перед записью в журнал или показом."""
    value = "" if text is None else str(text)
    for pattern, replacement in _SENSITIVE_PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def mask_secret(value: str | None, visible: int = 3) -> str:
    if not value:
        return "—"
    if len(value) <= visible * 2:
        return "•" * len(value)
    return value[:visible] + "•" * 8 + value[-visible:]


def generate_password(length: int = 20) -> str:
    """Пароль без неоднозначных символов, с гарантией всех классов."""
    if length < 12:
        raise ValueError("Пароль должен быть не короче 12 символов")
    lower = "abcdefghijkmnopqrstuvwxyz"
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    digits = "23456789"
    symbols = "!@#$%^&*()-_=+"
    alphabet = lower + upper + digits + symbols
    chars = [secrets.choice(lower), secrets.choice(upper), secrets.choice(digits), secrets.choice(symbols)]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# ---------------------------------------------------------------------------
# Криптографические примитивы ОС
# ---------------------------------------------------------------------------


def _dpapi_available() -> bool:
    return sys.platform.startswith("win")


def _dpapi_protect(data: bytes) -> bytes:
    if not _dpapi_available():
        raise SecretStoreError("DPAPI доступен только в Windows")
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "WPP Desktop Manager",
        None,
        None,
        None,
        0x01,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(blob_out),
    )
    if not ok:
        raise SecretStoreError("Windows DPAPI не смог зашифровать секрет")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    if not _dpapi_available():
        raise SecretStoreError("DPAPI доступен только в Windows")
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    blob_in = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out)
    )
    if not ok:
        raise SecretStoreError("Windows DPAPI не смог расшифровать секрет (другой пользователь или повреждён профиль)")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _derive_password_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ROUNDS, dklen=32)


def _keychain_available() -> bool:
    if sys.platform == "darwin":
        return bool(_which("security"))
    if sys.platform.startswith("linux"):
        return bool(_which("secret-tool"))
    return False


def _which(name: str) -> str | None:
    import shutil
    return shutil.which(name)


class SecretStore:
    """Шифрует каждый секрет отдельно.

    Режимы:
      * system — Windows DPAPI (привязка к пользователю ОС) либо keychain
        macOS/Linux, либо локальный ключ устройства с правами 0600;
      * password — ChaCha20-Poly1305 с ключом из мастер-пароля (PBKDF2-SHA256).

    Формат blob: первый байт — режим ('S' system / 'P' password), далее
    для S — DPAPI-конверт либо 0x01+nonce+ciphertext+tag,
    для P — nonce+ciphertext+tag.
    """

    def __init__(self, db, data_dir: Path):
        self.db = db
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.mode = "system"
        self._password_key: bytes | None = None
        self._device_key: bytes | None = None
        self._backend = self._detect_backend()

    # -- инициализация -----------------------------------------------------
    @property
    def backend(self) -> str:
        if self.mode == "password" or self.has_master_password:
            return "PBKDF2-SHA256 + ChaCha20-Poly1305"
        return self._backend

    def _detect_backend(self) -> str:
        if _dpapi_available():
            try:
                probe = _dpapi_protect(b"wpp-probe")
                if _dpapi_unprotect(probe) == b"wpp-probe":
                    return "Windows DPAPI"
            except Exception:
                pass
        if sys.platform == "darwin" and _which("security"):
            return "macOS Keychain"
        if sys.platform.startswith("linux") and _which("secret-tool"):
            return "Linux Secret Service"
        return "Локальный ключ устройства (0600)"

    def _system_key(self) -> bytes:
        if self._device_key is None:
            path = self.data_dir / ".device_key"
            if path.exists():
                raw = base64.b64decode(path.read_text(encoding="ascii").strip())
                if len(raw) != 32:
                    raise SecretStoreError("Файл ключа устройства повреждён")
                self._device_key = raw
            else:
                raw = os.urandom(32)
                path.write_text(base64.b64encode(raw).decode("ascii"), encoding="ascii")
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
                self._device_key = raw
        return self._device_key

    def _keychain_account(self) -> str:
        return f"wpp-desktop-{self.data_dir.name}"

    # -- мастер-пароль -----------------------------------------------------
    @property
    def has_master_password(self) -> bool:
        return self.db.setting("master_password", "0") == "1"

    @property
    def is_unlocked(self) -> bool:
        return (not self.has_master_password) or self._password_key is not None

    def set_master_password(self, new_password: str | None, current_password: str | None = None) -> None:
        """Включает/меняет/снимает мастер-пароль, перешифровывая все секреты.

        Для смены/снятия нужен текущий пароль. Операция атомарна настолько,
        насколько позволяет SQLite: при ошибке старые blob'ы не теряются.
        """
        if self.has_master_password:
            if not current_password or not self.verify_password(current_password):
                raise SecretStoreError("Неверный текущий мастер-пароль")
            if self._password_key is None:
                self._password_key = self._derive_for_existing(current_password)

        if new_password is not None and len(new_password) < 8:
            raise ValidationError("Мастер-пароль должен содержать не менее 8 символов")

        # Расшифровываем всё старым ключом до любых изменений.
        rows = self.db.query("SELECT name, owner_id, value FROM secrets")
        plain = []
        for row in rows:
            try:
                plain.append((row["name"], row["owner_id"], self.unseal(row["value"])))
            except Exception as exc:
                raise SecretStoreError(f"Не удалось перешифровать секрет {row['name']}: {exc}") from exc

        old_mode, old_key = self.mode, self._password_key
        try:
            # Настройки, режим и все blob'ы меняются одной транзакцией: при
            # ошибке не останется ни новых настроек без секретов, ни секретов
            # с ключом, который потерян.
            with self.db.transaction():
                if new_password is None:
                    self.mode = "system"
                    self._password_key = None
                    self.db.set_setting("master_password", "0")
                    self.db.execute("DELETE FROM settings WHERE key IN ('master_salt','master_verifier')")
                else:
                    salt = os.urandom(16)
                    key = _derive_password_key(new_password, salt)
                    self.mode = "password"
                    self._password_key = key
                    verifier = self._seal_with_password(b"wpp-master-verifier")
                    self.db.set_setting("master_salt", salt.hex())
                    self.db.set_setting("master_verifier", base64.b64encode(verifier).decode("ascii"))
                    self.db.set_setting("master_password", "1")
                for name, owner_id, value in plain:
                    self.db.execute(
                        "UPDATE secrets SET value = ?, updated_at = ? WHERE name = ? AND owner_id = ?",
                        (self.seal(value), utc_now(), name, owner_id),
                    )
        except Exception:
            self.mode, self._password_key = old_mode, old_key
            raise

    def _derive_for_existing(self, password: str) -> bytes:
        salt = bytes.fromhex(self.db.setting("master_salt", ""))
        key = _derive_password_key(password, salt)
        verifier = base64.b64decode(self.db.setting("master_verifier", ""))
        if not verifier:
            raise SecretStoreError("Проверочный код мастер-пароля отсутствует")
        if verifier[:1] == b"P":
            verifier = verifier[1:]
        try:
            plain = aead_decrypt(key, verifier[:12], verifier[12:], _AAD_PASSWORD)
        except Exception as exc:
            raise SecretStoreError("Неверный мастер-пароль") from exc
        if plain != b"wpp-master-verifier":
            raise SecretStoreError("Неверный мастер-пароль")
        return key

    def verify_password(self, password: str) -> bool:
        try:
            key = self._derive_for_existing(password)
        except Exception:
            return False
        self._password_key = key
        return True

    def unlock(self, password: str) -> bool:
        if not self.has_master_password:
            return True
        return self.verify_password(password)

    # -- шифрование --------------------------------------------------------
    def _seal_with_password(self, data: bytes) -> bytes:
        if self._password_key is None:
            raise SecretStoreError("Хранилище заблокировано мастер-паролем")
        nonce = random_nonce()
        return b"P" + nonce + aead_encrypt(self._password_key, nonce, data, _AAD_PASSWORD)

    def seal(self, value: str) -> bytes:
        raw = value.encode("utf-8")
        if self.has_master_password:
            return self._seal_with_password(raw)
        if self._backend == "Windows DPAPI":
            return b"S\x00" + _dpapi_protect(raw)
        if self._backend == "macOS Keychain":
            return b"S\x03" + self._seal_keychain(raw)
        if self._backend == "Linux Secret Service":
            return b"S\x04" + self._seal_keychain(raw)
        nonce = random_nonce()
        return b"S\x01" + nonce + aead_encrypt(self._system_key(), nonce, raw, _AAD_SYSTEM)

    def unseal(self, blob: bytes) -> str:
        if isinstance(blob, memoryview):
            blob = bytes(blob)
        if not blob:
            raise SecretStoreError("Пустой секрет")
        if blob[:1] == b"P":
            if self._password_key is None:
                raise SecretStoreError("Хранилище заблокировано мастер-паролем")
            return aead_decrypt(self._password_key, blob[1:13], blob[13:], _AAD_PASSWORD).decode("utf-8")
        if blob[:1] != b"S":
            raise SecretStoreError("Неизвестный формат секрета")
        kind = blob[1:2]
        body = blob[2:]
        if kind == b"\x00":
            return _dpapi_unprotect(body).decode("utf-8")
        if kind == b"\x01":
            nonce, sealed = body[:12], body[12:]
            return aead_decrypt(self._system_key(), nonce, sealed, _AAD_SYSTEM).decode("utf-8")
        if kind in (b"\x03", b"\x04"):
            return self._unseal_keychain(body).decode("utf-8")
        raise SecretStoreError("Неподдерживаемый формат системного секрета")

    def _keychain_name(self, token: str) -> str:
        return f"wpp-secret-{self._keychain_account()}-{re.sub(r'[^A-Za-z0-9_.-]', '_', token)[:80]}"

    def _seal_keychain(self, raw: bytes) -> bytes:
        token = secrets.token_hex(12)
        name = self._keychain_name(token)
        encoded = base64.b64encode(raw).decode("ascii")
        if sys.platform == "darwin":
            import subprocess
            result = subprocess.run(
                ["security", "add-generic-password", "-U", "-a", self._keychain_account(), "-s", name, "-w", encoded],
                capture_output=True, text=True, timeout=20,
            )
            if result.returncode:
                raise SecretStoreError("Не удалось сохранить секрет в macOS Keychain")
        else:
            import subprocess
            result = subprocess.run(
                ["secret-tool", "store", "--label", "WPP Desktop Manager", "service", "wpp-desktop", "account", name],
                input=encoded, capture_output=True, text=True, timeout=20,
            )
            if result.returncode:
                raise SecretStoreError("Не удалось сохранить секрет в Linux Secret Service")
        return token.encode("ascii")

    def _unseal_keychain(self, body: bytes) -> bytes:
        token = body.decode("ascii")
        name = self._keychain_name(token)
        import subprocess
        if sys.platform == "darwin":
            result = subprocess.run(
                ["security", "find-generic-password", "-a", self._keychain_account(), "-s", name, "-w"],
                capture_output=True, text=True, timeout=20,
            )
        else:
            result = subprocess.run(
                ["secret-tool", "lookup", "service", "wpp-desktop", "account", name],
                capture_output=True, text=True, timeout=20,
            )
        if result.returncode:
            raise SecretStoreError("Секрет не найден в keychain ОС")
        return base64.b64decode(result.stdout.strip())

    # -- CRUD --------------------------------------------------------------
    def set(self, name: str, owner_id: str, value: str | None) -> None:
        if value is None or value == "":
            self.delete(name, owner_id)
            return
        blob = self.seal(str(value))
        self.db.execute(
            """
            INSERT INTO secrets(name, owner_id, value, updated_at) VALUES(?,?,?,?)
            ON CONFLICT(name, owner_id) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
            """,
            (name, owner_id, blob, utc_now()),
        )

    def get(self, name: str, owner_id: str) -> str | None:
        row = self.db.one("SELECT value FROM secrets WHERE name=? AND owner_id=?", (name, owner_id))
        if not row:
            return None
        return self.unseal(bytes(row["value"]))

    def has(self, name: str, owner_id: str) -> bool:
        row = self.db.one("SELECT 1 AS x FROM secrets WHERE name=? AND owner_id=?", (name, owner_id))
        return row is not None

    def delete(self, name: str, owner_id: str) -> None:
        self.db.execute("DELETE FROM secrets WHERE name=? AND owner_id=?", (name, owner_id))

    def delete_owner(self, owner_id: str) -> None:
        self.db.execute("DELETE FROM secrets WHERE owner_id=?", (owner_id,))

    def rekey_if_needed(self) -> None:
        """Нормализует legacy-секреты, если сменился backend ОС."""
        if self.has_master_password and self._password_key is None:
            return
        for row in self.db.query("SELECT name, owner_id, value FROM secrets"):
            try:
                value = self.unseal(bytes(row["value"]))
                self.db.execute(
                    "UPDATE secrets SET value=? WHERE name=? AND owner_id=?",
                    (self.seal(value), row["name"], row["owner_id"]),
                )
            except Exception:
                continue


# ---------------------------------------------------------------------------
# Валидация пользовательского ввода
# ---------------------------------------------------------------------------

def validate_host(value: str) -> str:
    host = (value or "").strip().lower()
    if not host:
        raise ValidationError("Укажите IP-адрес или домен VPS")
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not HOST_RE.match(host) or ".." in host or host.startswith("-"):
        raise ValidationError("Некорректный IP-адрес или домен")
    return host


def validate_domain(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(value) or len(value) > 253:
        raise ValidationError("Укажите корректный домен, например panel.example.com")
    return value


def validate_email(value: str) -> str:
    value = (value or "").strip()
    if not EMAIL_RE.match(value) or len(value) > 254:
        raise ValidationError("Укажите корректный email для сертификата")
    return value


def validate_port(value: Any, *, min_port: int = 1, max_port: int = 65535) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValidationError("Порт должен быть числом")
    if not min_port <= port <= max_port:
        raise ValidationError(f"Порт должен быть в диапазоне {min_port}–{max_port}")
    return port


def validate_ssh_port(value: Any) -> int:
    return validate_port(value)


def validate_username(value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValidationError("Укажите SSH-пользователя")
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$", value):
        raise ValidationError("SSH-логин содержит недопустимые символы")
    return value


def validate_panel_login(value: str) -> str:
    value = (value or "").strip()
    if len(value) < 3 or len(value) > 64:
        raise ValidationError("Логин администратора панели: от 3 до 64 символов")
    if not re.match(r"^[A-Za-z0-9_.@-]+$", value):
        raise ValidationError("Логин может содержать латинские буквы, цифры и . _ @ -")
    return value


def validate_panel_password(value: str) -> str:
    value = value or ""
    if len(value) < 12:
        raise ValidationError("Пароль администратора панели должен быть не короче 12 символов")
    if len(value) > 128:
        raise ValidationError("Пароль слишком длинный")
    return value


def validate_tag(value: str) -> str:
    tag = normalize_tag(value)
    if not is_stable_tag(tag):
        raise ValidationError("Тег версии должен иметь вид vX.Y.Z, например v3.0.3")
    return tag


def validate_traffic_limit(value: Any) -> float:
    try:
        limit = float(value)
    except (TypeError, ValueError):
        raise ValidationError("Лимит трафика должен быть числом")
    if limit < 0 or limit > 100_000:
        raise ValidationError("Лимит трафика должен быть в диапазоне 0–100000 ГБ (0 — без лимита)")
    return limit


def safe_filename(value: str, fallback: str = "server") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", (value or "").strip()).strip("-.")
    return (cleaned or fallback)[:80]
