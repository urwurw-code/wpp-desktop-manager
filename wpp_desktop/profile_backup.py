"""Переносимая полная резервная копия профиля WPP Desktop Manager.

Один файл ``*.wppbackup`` содержит согласованный снимок SQLite, расшифрованные
доступы приложения, локальные архивы WPP и используемые SSH-ключи. Весь
внутренний ZIP зашифрован паролем копии (PBKDF2-HMAC-SHA256 +
ChaCha20-Poly1305). Машинные ключи (.device_key, askpass-помощники) и
мастер-пароль исходного профиля в копию не попадают.

При восстановлении доступы заново шифруются хранилищем целевого ПК. Поэтому
копию можно переносить между компьютерами и операционными системами.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import struct
import sys
import tempfile
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from . import __version__
from .config import utc_now
from .security import safe_filename

Progress = Callable[[Any], None] | None

BACKUP_EXTENSION = ".wppbackup"
BACKUP_FORMAT = "wpp-desktop-full-backup"
BACKUP_VERSION = 1
# Служебные каталоги профиля, которые попадают в копию или используются для
# сборки. Сохранять .wppbackup внутрь них нельзя.
WORK_DIR_NAME = ".tmp"
BACKUP_PROTECTED_DIRS = ("backups", "ssh_keys", WORK_DIR_NAME)

_MAGIC = b"WPP-DESKTOP-FULL-BACKUP\x01"
_AAD = b"wpp-desktop-full-backup-v1"
_KDF = "PBKDF2-HMAC-SHA256"
_CIPHER = "ChaCha20-Poly1305"
_KDF_ITERATIONS = 600_000
_MIN_KDF_ITERATIONS = 100_000
_MAX_KDF_ITERATIONS = 2_000_000
_SALT_SIZE = 16
_NONCE_PREFIX_SIZE = 8
_CHUNK_SIZE = 4 * 1024 * 1024
_MAX_HEADER_SIZE = 64 * 1024
_MAX_ARCHIVE_ENTRIES = 100_000
_MAX_TOTAL_UNCOMPRESSED = 32 * 1024 ** 3
_MAX_SINGLE_UNCOMPRESSED = 16 * 1024 ** 3
_MAX_MANIFEST_SIZE = 16 * 1024 * 1024
_MAX_SECRETS_SIZE = 64 * 1024 * 1024
_MAX_KNOWN_HOSTS_SIZE = 8 * 1024 * 1024
_MAX_SSH_KEY_SIZE = 1024 * 1024
_MAX_PASSWORD_SIZE = 1024
_MAX_SECRET_VALUE_SIZE = 4 * 1024 * 1024

_PAYLOAD_MANIFEST = "manifest.json"
_PAYLOAD_DB = "wpp-desktop.db"
_PAYLOAD_SECRETS = "secrets.json"
_PAYLOAD_KNOWN_HOSTS = "known_hosts"
_SECRETS_FORMAT = "wpp-desktop-full-backup-secrets"
_BACKUPS_PREFIX = "backups/"
_SSH_KEYS_PREFIX = "ssh_keys/"

_DATA_TABLES = (
    "settings", "servers", "protocols", "users", "subscriptions", "nodes",
    "cascades", "update_history", "backups", "logs", "assistant_messages",
)
_REQUIRED_TABLES = _DATA_TABLES + ("secrets",)
_INVENTORY_TABLES = ("protocols", "users", "subscriptions", "nodes", "cascades")
_MASTER_SETTINGS = ("master_password", "master_salt", "master_verifier")
_COUNT_KEYS = (
    "servers", "protocols", "users", "subscriptions", "nodes", "cascades",
    "logs", "assistant_messages", "secrets", "backup_records", "backup_files",
    "backup_bytes", "ssh_keys",
)


class ProfileBackupError(RuntimeError):
    """Ошибка создания или восстановления полной резервной копии."""

    def __init__(self, message: str, *, code: str = "backup_failed"):
        super().__init__(message)
        self.message = message
        self.code = code


@dataclass
class _Payload:
    manifest: dict
    secrets: list[tuple[str, str, str]]
    database: Path
    backup_files: dict[str, Path]
    ssh_key_files: dict[str, Path]
    known_hosts: bytes | None


# ---------------------------------------------------------------------------
# Общие помощники
# ---------------------------------------------------------------------------


def _emit(progress: Progress, text: str, percent: int | None = None) -> None:
    if not progress:
        return
    event: Any = {"text": text, "percent": int(percent)} if percent is not None else text
    try:
        progress(event)
    except Exception:
        pass


def _is_within(path: str | Path, root: str | Path) -> bool:
    try:
        Path(path).expanduser().resolve().relative_to(Path(root).expanduser().resolve())
        return True
    except ValueError:
        return False


def _safe_archive_name(name: Any) -> bool:
    if not isinstance(name, str) or not name or "\x00" in name:
        return False
    if "\\" in name or ":" in name or name.startswith("/") or name.endswith("/"):
        return False
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return PurePosixPath(name).as_posix() == name


def _allowed_payload_name(name: str) -> bool:
    if name in (_PAYLOAD_MANIFEST, _PAYLOAD_DB, _PAYLOAD_SECRETS, _PAYLOAD_KNOWN_HOSTS):
        return True
    if not _safe_archive_name(name):
        return False
    return name.startswith(_BACKUPS_PREFIX) or name.startswith(_SSH_KEYS_PREFIX)


def _validate_new_password(password: Any) -> str:
    if not isinstance(password, str) or not password:
        raise ProfileBackupError("Придумайте пароль для файла резервной копии.", code="validation")
    if len(password) < 8:
        raise ProfileBackupError("Пароль резервной копии должен содержать не менее 8 символов.", code="validation")
    if len(password) > _MAX_PASSWORD_SIZE:
        raise ProfileBackupError("Пароль резервной копии слишком длинный.", code="validation")
    return password


def _validate_restore_password(password: Any) -> str:
    if not isinstance(password, str) or not password:
        raise ProfileBackupError("Введите пароль резервной копии.", code="validation")
    if len(password) > _MAX_PASSWORD_SIZE:
        raise ProfileBackupError("Пароль резервной копии слишком длинный.", code="validation")
    return password


def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def _iter_chunks(path: Path, chunk_size: int = _CHUNK_SIZE):
    with open(path, "rb") as source:
        while True:
            chunk = source.read(chunk_size)
            if not chunk:
                yield b"", True
                return
            tail = source.read(1)
            final = not tail
            if tail:
                source.seek(-1, os.SEEK_CUR)
            yield chunk, final
            if final:
                return


def _file_size(path: Path) -> int:
    try:
        return int(path.stat().st_size)
    except OSError:
        return 0


def _unique_path(path: Path) -> Path:
    candidate = path
    counter = 2
    while candidate.exists():
        candidate = path.with_name(f"{path.stem}-restored-{counter}{path.suffix}")
        counter += 1
    return candidate


def _working_directory(data_dir: Path, prefix: str) -> tempfile.TemporaryDirectory:
    """Временный каталог внутри профиля, а не в системном %TEMP%."""
    root = data_dir / WORK_DIR_NAME
    root.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=str(root))


def _place_file(source: Path, desired: Path) -> Path:
    desired.parent.mkdir(parents=True, exist_ok=True)
    destination = _unique_path(desired)
    temporary = destination.with_name(destination.name + f".part-{uuid.uuid4().hex}")
    try:
        shutil.copy2(source, temporary)
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, destination)
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    return destination


def _cleanup_created_files(paths: list[Path], data_dir: Path) -> None:
    """Удаляет файлы неудачного восстановления и созданные ими пустые папки."""
    try:
        stop = data_dir.expanduser().resolve()
    except OSError:
        stop = data_dir
    for path in reversed(paths):
        try:
            path.unlink()
        except OSError:
            pass
        parent = path.parent
        while parent != stop and _is_within(parent, stop):
            try:
                parent.rmdir()
            except OSError:
                break
            parent = parent.parent


def _table_columns(connection: sqlite3.Connection, table: str) -> list[str]:
    cursor = connection.execute(f'SELECT * FROM "{table}" LIMIT 0')
    return [description[0] for description in (cursor.description or [])]


def _table_count(connection: sqlite3.Connection, table: str) -> int:
    return int(connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])


# ---------------------------------------------------------------------------
# Создание копии
# ---------------------------------------------------------------------------


def _read_snapshot(snapshot: Path) -> dict:
    connection = sqlite3.connect(str(snapshot))
    try:
        counts = {
            "servers": _table_count(connection, "servers"),
            "protocols": _table_count(connection, "protocols"),
            "users": _table_count(connection, "users"),
            "subscriptions": _table_count(connection, "subscriptions"),
            "nodes": _table_count(connection, "nodes"),
            "cascades": _table_count(connection, "cascades"),
            "logs": _table_count(connection, "logs"),
            "assistant_messages": _table_count(connection, "assistant_messages"),
        }
        secret_blobs = [
            (str(row[0]), str(row[1]), bytes(row[2]))
            for row in connection.execute(
                "SELECT name, owner_id, value FROM secrets ORDER BY name, owner_id"
            )
        ]
        backup_rows = [
            (str(row[0]), str(row[1] or ""))
            for row in connection.execute("SELECT id, path FROM backups ORDER BY created_at, id")
        ]
        servers = [
            {
                "id": str(row[0]), "name": str(row[1] or ""),
                "auth_type": str(row[2] or ""), "key_path": str(row[3] or ""),
            }
            for row in connection.execute(
                "SELECT id, name, auth_type, key_path FROM servers ORDER BY id"
            )
        ]
        return {
            "counts": counts, "secret_blobs": secret_blobs,
            "backup_rows": backup_rows, "servers": servers,
        }
    finally:
        connection.close()


def _clean_snapshot(snapshot: Path) -> None:
    """Удаляет из снимка машинные blob'ы и мастер-пароль, очищая свободные страницы."""
    connection = sqlite3.connect(str(snapshot), isolation_level=None)
    try:
        connection.execute("PRAGMA secure_delete=ON")
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DELETE FROM secrets")
        connection.execute(
            "DELETE FROM settings WHERE key IN (?,?,?)", _MASTER_SETTINGS
        )
        connection.execute("COMMIT")
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("VACUUM")
    except Exception:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        connection.close()


def _decrypt_secrets(core, secret_blobs: list[tuple[str, str, bytes]]) -> list[tuple[str, str, str]]:
    result: list[tuple[str, str, str]] = []
    for name, owner_id, blob in secret_blobs:
        try:
            value = core.secrets.unseal(blob)
        except Exception as exc:
            raise ProfileBackupError(
                f"Не удалось расшифровать сохранённый секрет «{name}». "
                "Проверьте хранилище и повторите создание копии.",
                code="secret_error",
            ) from exc
        if not isinstance(value, str) or not value:
            raise ProfileBackupError(
                f"Сохранённый секрет «{name}» пуст или повреждён; копия не создана.",
                code="secret_error",
            )
        result.append((name, owner_id, value))
    return result


def _collect_local_files(backup_rows: list[tuple[str, str]], data_dir: Path) -> tuple[dict[str, Path], list[dict]]:
    files: dict[str, Path] = {}
    backups_root = data_dir / "backups"
    if backups_root.is_dir():
        for root, dirs, names in os.walk(backups_root, followlinks=False):
            dirs[:] = [
                name for name in sorted(dirs)
                if not (Path(root) / name).is_symlink()
            ]
            for name in sorted(names):
                source = Path(root) / name
                if source.is_symlink() or not source.is_file():
                    continue
                relative = source.relative_to(data_dir).as_posix()
                if not _safe_archive_name(relative) or not relative.startswith(_BACKUPS_PREFIX):
                    raise ProfileBackupError(
                        "В папке локальных резервных копий есть файл с недопустимым именем; "
                        "переименуйте его и повторите создание копии.",
                        code="backup_failed",
                    )
                files[relative] = source

    records: list[dict] = []
    source_to_archive: dict[str, str] = {}
    for backup_id, raw_path in backup_rows:
        archive = ""
        raw_path = raw_path.strip()
        if raw_path:
            source = Path(raw_path).expanduser()
            if not source.is_absolute():
                source = data_dir / source
            try:
                source = source.resolve()
            except OSError:
                pass
            if source.is_file() and not source.is_symlink():
                try:
                    relative = source.relative_to(data_dir).as_posix()
                except ValueError:
                    relative = ""
                if relative.startswith(_BACKUPS_PREFIX) and relative in files:
                    archive = relative
                else:
                    key = str(source)
                    archive = source_to_archive.get(key, "")
                    if not archive:
                        safe_id = safe_filename(backup_id, "backup")
                        base = safe_filename(source.name, "backup.bin")
                        archive = f"{_BACKUPS_PREFIX}_from_records/{safe_id}/{base}"
                        counter = 2
                        while archive in files and files[archive] != source:
                            stem, suffix = Path(base).stem, Path(base).suffix
                            archive = (
                                f"{_BACKUPS_PREFIX}_from_records/{safe_id}/"
                                f"{stem}-{counter}{suffix}"
                            )
                            counter += 1
                        files[archive] = source
                        source_to_archive[key] = archive
        records.append({"id": backup_id, "archive": archive})
    return files, records


def _collect_ssh_keys(servers: list[dict], data_dir: Path) -> tuple[list[dict], dict[str, Path]]:
    records: list[dict] = []
    sources: dict[str, Path] = {}
    for server in servers:
        if server.get("auth_type") != "key":
            continue
        raw_path = (server.get("key_path") or "").strip()
        name = server.get("name") or server.get("id") or "VPS"
        if not raw_path:
            raise ProfileBackupError(
                f"У VPS «{name}» не указан путь к SSH-ключу. "
                "Исправьте доступы или переключите сервер на пароль и повторите создание копии.",
                code="missing_ssh_key",
            )
        key_path = Path(raw_path).expanduser()
        if not key_path.is_absolute():
            key_path = data_dir / key_path
        try:
            if not key_path.is_file():
                raise OSError("not a file")
            size = key_path.stat().st_size
            if size <= 0 or size > _MAX_SSH_KEY_SIZE:
                raise OSError("unexpected size")
            with open(key_path, "rb"):
                pass
        except OSError as exc:
            raise ProfileBackupError(
                f"Не удалось прочитать SSH-ключ для VPS «{name}» ({key_path}). "
                "Восстановите файл ключа или переключите сервер на пароль.",
                code="missing_ssh_key",
            ) from exc
        archive = (
            f"{_SSH_KEYS_PREFIX}{safe_filename(server['id'], 'server')}/"
            f"{safe_filename(key_path.name, 'id_key')}"
        )
        counter = 2
        while archive in sources and sources[archive] != key_path:
            stem, suffix = key_path.stem, key_path.suffix
            archive = (
                f"{_SSH_KEYS_PREFIX}{safe_filename(server['id'], 'server')}/"
                f"{stem}-{counter}{suffix}"
            )
            counter += 1
        sources[archive] = key_path
        records.append({"server_id": server["id"], "archive": archive})
    return records, sources


def _read_known_hosts(data_dir: Path) -> bytes | None:
    path = data_dir / "known_hosts"
    if not path.is_file() or path.is_symlink():
        return None
    try:
        with open(path, "rb") as source:
            data = source.read(_MAX_KNOWN_HOSTS_SIZE + 1)
    except OSError:
        return None
    if len(data) > _MAX_KNOWN_HOSTS_SIZE:
        raise ProfileBackupError(
            "Файл known_hosts слишком большой для полной резервной копии.",
            code="backup_failed",
        )
    return data


def _build_payload(
    payload_path: Path,
    snapshot: Path,
    secrets: list[tuple[str, str, str]],
    local_files: dict[str, Path],
    ssh_key_files: dict[str, Path],
    known_hosts: bytes | None,
    manifest: dict,
) -> None:
    secrets_document = {
        "format": _SECRETS_FORMAT,
        "version": 1,
        "items": [
            {"name": name, "owner_id": owner_id, "value": value}
            for name, owner_id, value in secrets
        ],
    }
    try:
        with zipfile.ZipFile(
            payload_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True
        ) as archive:
            archive.writestr(
                _PAYLOAD_MANIFEST,
                json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"),
            )
            archive.write(
                snapshot, _PAYLOAD_DB, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6
            )
            archive.writestr(
                _PAYLOAD_SECRETS,
                json.dumps(secrets_document, ensure_ascii=False).encode("utf-8"),
            )
            if known_hosts is not None:
                archive.writestr(_PAYLOAD_KNOWN_HOSTS, known_hosts)
            for name, source in sorted(local_files.items()):
                archive.write(source, name, compress_type=zipfile.ZIP_STORED)
            for name, source in sorted(ssh_key_files.items()):
                archive.write(source, name, compress_type=zipfile.ZIP_DEFLATED)
    except OSError as exc:
        raise ProfileBackupError(
            "Не удалось прочитать один из файлов профиля при упаковке копии.",
            code="backup_failed",
        ) from exc


def _encrypt_payload(
    payload_path: Path, destination: Path, password: str, created_at: str
) -> dict:
    salt = os.urandom(_SALT_SIZE)
    nonce_prefix = os.urandom(_NONCE_PREFIX_SIZE)
    header = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "cipher": _CIPHER,
        "kdf": _KDF,
        "iterations": _KDF_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce_prefix": base64.b64encode(nonce_prefix).decode("ascii"),
        "chunk_size": _CHUNK_SIZE,
        "created_at": created_at,
        "app_version": __version__,
    }
    header_bytes = json.dumps(
        header, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    if len(header_bytes) > _MAX_HEADER_SIZE:
        raise ProfileBackupError("Не удалось сформировать заголовок копии.", code="backup_failed")
    aead = ChaCha20Poly1305(_derive_key(password, salt, _KDF_ITERATIONS))
    temporary = destination.with_name(destination.name + f".tmp-{uuid.uuid4().hex}")
    digest = hashlib.sha256()
    try:
        with open(temporary, "wb") as out:
            def write(data: bytes) -> None:
                out.write(data)
                digest.update(data)

            write(_MAGIC)
            write(struct.pack(">I", len(header_bytes)))
            write(header_bytes)
            sequence = 0
            for chunk, final in _iter_chunks(payload_path):
                if sequence >= 2 ** 32:
                    raise ProfileBackupError("Слишком большой объём резервной копии.", code="backup_failed")
                nonce = nonce_prefix + sequence.to_bytes(4, "big")
                flags = 1 if final else 0
                aad = _AAD + header_bytes + sequence.to_bytes(4, "big") + bytes([flags])
                sealed = aead.encrypt(nonce, chunk, aad)
                write(bytes([flags]))
                write(struct.pack(">I", len(sealed)))
                write(sealed)
                sequence += 1
                if final:
                    break
            out.flush()
            os.fsync(out.fileno())
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, destination)
        try:
            os.chmod(destination, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    return {"size": int(destination.stat().st_size), "sha256": digest.hexdigest()}


def create_profile_backup(
    core, destination: str | Path, password: str, *, progress: Progress = None
) -> dict:
    """Создаёт один зашифрованный файл со всем профилем приложения."""
    password = _validate_new_password(password)
    if core.secrets.has_master_password and not core.secrets.is_unlocked:
        raise ProfileBackupError(
            "Хранилище заблокировано мастер-паролем. Разблокируйте его и повторите.",
            code="locked",
        )
    data_dir = Path(core.data_dir).expanduser().resolve()
    destination = Path(destination).expanduser()
    destination = destination.resolve(strict=False)
    if any(_is_within(destination, data_dir / name) for name in BACKUP_PROTECTED_DIRS):
        raise ProfileBackupError(
            "Файл полной копии нельзя сохранять в служебные папки backups, ssh_keys или .tmp — "
            "он попадёт внутрь себя. Выберите корневую папку профиля (рядом с exe) или другое место.",
            code="validation",
        )
    if destination.exists() and destination.is_dir():
        raise ProfileBackupError("Укажите имя файла, а не папку.", code="validation")
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ProfileBackupError(
            "Не удалось создать папку для файла полной резервной копии.", code="backup_failed"
        ) from exc

    created_at = utc_now()
    source_had_master = bool(core.secrets.has_master_password)
    with _working_directory(data_dir, "full-backup-") as temporary_name:
        temporary = Path(temporary_name)
        snapshot = temporary / "profile.sqlite"

        _emit(progress, "Снимок базы данных профиля…")
        core.db.snapshot_to(snapshot)
        _emit(progress, "Чтение доступов и метаданных…")
        snapshot_info = _read_snapshot(snapshot)
        _clean_snapshot(snapshot)
        secrets = _decrypt_secrets(core, snapshot_info["secret_blobs"])

        _emit(progress, "Подготовка локальных резервных копий…")
        local_files, backup_records = _collect_local_files(
            snapshot_info["backup_rows"], data_dir
        )
        _emit(progress, "Подготовка SSH-ключей…")
        ssh_keys, ssh_key_files = _collect_ssh_keys(snapshot_info["servers"], data_dir)
        known_hosts = _read_known_hosts(data_dir)

        counts = dict(snapshot_info["counts"])
        counts.update({
            "secrets": len(secrets),
            "backup_records": len(backup_records),
            "backup_files": len(local_files),
            "backup_bytes": sum(_file_size(path) for path in local_files.values()),
            "ssh_keys": len(ssh_keys),
        })
        manifest = {
            "format": BACKUP_FORMAT,
            "version": BACKUP_VERSION,
            "created_at": created_at,
            "app_version": __version__,
            "source_platform": sys.platform,
            "source_had_master_password": source_had_master,
            "includes": [
                "servers", "inventory", "settings", "secrets", "ssh_keys",
                "local_backups", "logs", "assistant_messages", "known_hosts",
            ],
            "counts": counts,
            "backup_records": backup_records,
            "ssh_keys": ssh_keys,
        }

        _emit(
            progress,
            f"Упаковка: серверов {counts['servers']}, секретов {counts['secrets']}, "
            f"локальных бэкапов {counts['backup_files']}…",
        )
        payload = temporary / "payload.zip"
        _build_payload(
            payload, snapshot, secrets, local_files, ssh_key_files, known_hosts, manifest
        )
        _emit(progress, "Шифрование и сохранение файла…")
        created = _encrypt_payload(payload, destination, password, created_at)

    result = {
        "path": str(destination),
        "size": created["size"],
        "sha256": created["sha256"],
        "created_at": created_at,
        "app_version": __version__,
        "source_had_master_password": source_had_master,
        "servers": counts["servers"],
        "secrets": counts["secrets"],
        "backup_files": counts["backup_files"],
        "backup_bytes": counts["backup_bytes"],
        "ssh_keys": counts["ssh_keys"],
        "protocols": counts["protocols"],
        "users": counts["users"],
        "subscriptions": counts["subscriptions"],
        "nodes": counts["nodes"],
        "cascades": counts["cascades"],
    }
    try:
        core.log(
            "Создана полная резервная копия профиля",
            details=(
                f"{destination.name} · серверов: {counts['servers']} · "
                f"секретов: {counts['secrets']} · локальных бэкапов: {counts['backup_files']} · "
                f"SSH-ключей: {counts['ssh_keys']}"
            ),
            silent=True,
        )
    except Exception:
        pass
    _emit(progress, "Полная резервная копия создана.")
    return result


# ---------------------------------------------------------------------------
# Расшифровка и чтение копии
# ---------------------------------------------------------------------------


def _decrypt_payload(source: Path, password: str, destination: Path) -> dict:
    if not _validate_restore_password(password):
        raise ProfileBackupError("Введите пароль резервной копии.", code="validation")
    try:
        with open(source, "rb") as stream:
            magic = stream.read(len(_MAGIC))
            if magic != _MAGIC:
                raise ProfileBackupError(
                    "Файл не является полной резервной копией WPP Desktop Manager.",
                    code="invalid_format",
                )
            raw_length = stream.read(4)
            if len(raw_length) != 4:
                raise ProfileBackupError(
                    "Файл не является полной резервной копией WPP Desktop Manager или повреждён.",
                    code="invalid_format",
                )
            header_length = struct.unpack(">I", raw_length)[0]
            if header_length < 2 or header_length > _MAX_HEADER_SIZE:
                raise ProfileBackupError(
                    "Заголовок полной резервной копии повреждён.", code="invalid_format"
                )
            header_bytes = stream.read(header_length)
            if len(header_bytes) != header_length:
                raise ProfileBackupError(
                    "Заголовок полной резервной копии повреждён.", code="invalid_format"
                )
            try:
                header = json.loads(header_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProfileBackupError(
                    "Заголовок полной резервной копии повреждён.", code="invalid_format"
                ) from exc
            if not isinstance(header, dict) or header.get("format") != BACKUP_FORMAT:
                raise ProfileBackupError(
                    "Файл не является полной резервной копией WPP Desktop Manager.",
                    code="invalid_format",
                )
            version = header.get("version")
            if version != BACKUP_VERSION:
                raise ProfileBackupError(
                    "Резервная копия создана несовместимой версией приложения.",
                    code="unsupported",
                )
            if header.get("cipher") != _CIPHER or header.get("kdf") != _KDF:
                raise ProfileBackupError(
                    "Резервная копия использует неподдерживаемый способ шифрования.",
                    code="unsupported",
                )
            iterations = header.get("iterations")
            if (
                type(iterations) is not int
                or not _MIN_KDF_ITERATIONS <= iterations <= _MAX_KDF_ITERATIONS
            ):
                raise ProfileBackupError(
                    "Параметры шифрования резервной копии повреждены.", code="invalid_format"
                )
            chunk_size = header.get("chunk_size")
            if (
                type(chunk_size) is not int
                or not 64 * 1024 <= chunk_size <= 16 * 1024 * 1024
            ):
                raise ProfileBackupError(
                    "Параметры шифрования резервной копии повреждены.", code="invalid_format"
                )
            try:
                salt = base64.b64decode(header.get("salt", ""), validate=True)
                nonce_prefix = base64.b64decode(header.get("nonce_prefix", ""), validate=True)
            except (ValueError, TypeError) as exc:
                raise ProfileBackupError(
                    "Параметры шифрования резервной копии повреждены.", code="invalid_format"
                ) from exc
            if len(salt) != _SALT_SIZE or len(nonce_prefix) != _NONCE_PREFIX_SIZE:
                raise ProfileBackupError(
                    "Параметры шифрования резервной копии повреждены.", code="invalid_format"
                )
            aead = ChaCha20Poly1305(_derive_key(password, salt, iterations))
            sequence = 0
            with open(destination, "wb") as out:
                while True:
                    record_header = stream.read(5)
                    if len(record_header) != 5:
                        raise ProfileBackupError(
                            "Не удалось расшифровать резервную копию: неверный пароль или файл повреждён.",
                            code="decrypt_failed",
                        )
                    flags = record_header[0]
                    sealed_size = struct.unpack(">I", record_header[1:])[0]
                    if (
                        flags not in (0, 1)
                        or sealed_size < 16
                        or sealed_size > chunk_size + 16
                    ):
                        raise ProfileBackupError(
                            "Не удалось расшифровать резервную копию: неверный пароль или файл повреждён.",
                            code="decrypt_failed",
                        )
                    sealed = stream.read(sealed_size)
                    if len(sealed) != sealed_size:
                        raise ProfileBackupError(
                            "Не удалось расшифровать резервную копию: неверный пароль или файл повреждён.",
                            code="decrypt_failed",
                        )
                    nonce = nonce_prefix + sequence.to_bytes(4, "big")
                    final = bool(flags & 1)
                    aad = _AAD + header_bytes + sequence.to_bytes(4, "big") + bytes([flags])
                    try:
                        chunk = aead.decrypt(nonce, sealed, aad)
                    except InvalidTag as exc:
                        raise ProfileBackupError(
                            "Не удалось расшифровать резервную копию: неверный пароль или файл повреждён.",
                            code="decrypt_failed",
                        ) from exc
                    if (not final and len(chunk) != chunk_size) or (final and len(chunk) > chunk_size):
                        raise ProfileBackupError(
                            "Не удалось расшифровать резервную копию: неверный пароль или файл повреждён.",
                            code="decrypt_failed",
                        )
                    out.write(chunk)
                    sequence += 1
                    if final:
                        if stream.read(1):
                            raise ProfileBackupError(
                                "Файл резервной копии содержит лишние данные и повреждён.",
                                code="decrypt_failed",
                            )
                        break
                    if sequence >= 2 ** 32:
                        raise ProfileBackupError(
                            "Файл резервной копии слишком большой.", code="invalid_data"
                        )
    except ProfileBackupError:
        raise
    except OSError as exc:
        raise ProfileBackupError(
            "Не удалось прочитать файл резервной копии.", code="restore_failed"
        ) from exc
    return header


def _read_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    if info.file_size > limit:
        raise ProfileBackupError(
            "Содержимое резервной копии превышает допустимый размер.",
            code="invalid_data",
        )
    with archive.open(info) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or len(data) != info.file_size:
        raise ProfileBackupError(
            "Содержимое резервной копии повреждено или имеет неверный размер.",
            code="invalid_data",
        )
    return data


def _load_manifest(archive: zipfile.ZipFile, names: dict[str, zipfile.ZipInfo]) -> dict:
    try:
        manifest = json.loads(
            _read_member(archive, names[_PAYLOAD_MANIFEST], _MAX_MANIFEST_SIZE).decode("utf-8")
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProfileBackupError(
            "Описание содержимого резервной копии повреждено.", code="invalid_data"
        ) from exc
    if (
        not isinstance(manifest, dict)
        or manifest.get("format") != BACKUP_FORMAT
        or manifest.get("version") != BACKUP_VERSION
    ):
        raise ProfileBackupError(
            "Содержимое резервной копии имеет несовместимый формат.", code="unsupported"
        )
    counts = manifest.get("counts")
    if not isinstance(counts, dict):
        raise ProfileBackupError(
            "Описание содержимого резервной копии повреждено.", code="invalid_data"
        )
    for key in _COUNT_KEYS:
        value = counts.get(key)
        if type(value) is not int or value < 0:
            raise ProfileBackupError(
                "Описание содержимого резервной копии повреждено.", code="invalid_data"
            )
    records = manifest.get("backup_records")
    if not isinstance(records, list) or len(records) != counts["backup_records"]:
        raise ProfileBackupError(
            "Список локальных резервных копий в файле повреждён.", code="invalid_data"
        )
    record_ids: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            raise ProfileBackupError(
                "Список локальных резервных копий в файле повреждён.", code="invalid_data"
            )
        backup_id = record.get("id")
        archive_name = record.get("archive")
        if not isinstance(backup_id, str) or not backup_id or backup_id in record_ids:
            raise ProfileBackupError(
                "Список локальных резервных копий в файле повреждён.", code="invalid_data"
            )
        if not isinstance(archive_name, str):
            raise ProfileBackupError(
                "Список локальных резервных копий в файле повреждён.", code="invalid_data"
            )
        if archive_name and (
            not _safe_archive_name(archive_name)
            or not archive_name.startswith(_BACKUPS_PREFIX)
            or archive_name not in names
        ):
            raise ProfileBackupError(
                "Ссылка на локальную резервную копию внутри файла повреждена.",
                code="invalid_data",
            )
        record_ids.add(backup_id)
    ssh_keys = manifest.get("ssh_keys")
    if not isinstance(ssh_keys, list) or len(ssh_keys) != counts["ssh_keys"]:
        raise ProfileBackupError(
            "Список SSH-ключей в файле повреждён.", code="invalid_data"
        )
    key_servers: set[str] = set()
    for record in ssh_keys:
        if not isinstance(record, dict):
            raise ProfileBackupError("Список SSH-ключей в файле повреждён.", code="invalid_data")
        server_id = record.get("server_id")
        archive_name = record.get("archive")
        if (
            not isinstance(server_id, str) or not server_id or server_id in key_servers
            or not isinstance(archive_name, str) or not _safe_archive_name(archive_name)
            or not archive_name.startswith(_SSH_KEYS_PREFIX) or archive_name not in names
        ):
            raise ProfileBackupError("Список SSH-ключей в файле повреждён.", code="invalid_data")
        key_servers.add(server_id)
    if not isinstance(manifest.get("source_had_master_password", False), bool):
        raise ProfileBackupError(
            "Описание содержимого резервной копии повреждено.", code="invalid_data"
        )
    backup_entries = [name for name in names if name.startswith(_BACKUPS_PREFIX)]
    if len(backup_entries) != counts["backup_files"]:
        raise ProfileBackupError(
            "Количество локальных резервных копий внутри файла не совпадает с описанием.",
            code="invalid_data",
        )
    return manifest


def _load_secrets(archive: zipfile.ZipFile, names: dict[str, zipfile.ZipInfo]) -> list[tuple[str, str, str]]:
    try:
        document = json.loads(
            _read_member(archive, names[_PAYLOAD_SECRETS], _MAX_SECRETS_SIZE).decode("utf-8")
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProfileBackupError(
            "Список доступов внутри резервной копии повреждён.", code="invalid_data"
        ) from exc
    if (
        not isinstance(document, dict)
        or document.get("format") != _SECRETS_FORMAT
        or document.get("version") != 1
        or not isinstance(document.get("items"), list)
    ):
        raise ProfileBackupError(
            "Список доступов внутри резервной копии повреждён.", code="invalid_data"
        )
    items: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in document["items"]:
        if not isinstance(raw, dict):
            raise ProfileBackupError(
                "Список доступов внутри резервной копии повреждён.", code="invalid_data"
            )
        name, owner_id, value = raw.get("name"), raw.get("owner_id"), raw.get("value")
        if (
            not isinstance(name, str) or not name
            or not isinstance(owner_id, str) or not owner_id
            or not isinstance(value, str) or not value
            or len(name) > 256 or len(owner_id) > 512
            or len(value.encode("utf-8")) > _MAX_SECRET_VALUE_SIZE
            or (name, owner_id) in seen
        ):
            raise ProfileBackupError(
                "Список доступов внутри резервной копии повреждён.", code="invalid_data"
            )
        seen.add((name, owner_id))
        items.append((name, owner_id, value))
    return items


def _read_payload(payload_path: Path, temporary: Path, core) -> _Payload:
    try:
        with zipfile.ZipFile(payload_path) as archive:
            infos = archive.infolist()
            if len(infos) > _MAX_ARCHIVE_ENTRIES:
                raise ProfileBackupError(
                    "В резервной копии слишком много файлов.", code="invalid_data"
                )
            names: dict[str, zipfile.ZipInfo] = {}
            total_size = 0
            for info in infos:
                name = info.filename
                if (
                    info.is_dir() or not _allowed_payload_name(name) or name in names
                    or (info.flag_bits & 0x1)
                ):
                    raise ProfileBackupError(
                        "Внутренний архив резервной копии имеет недопустимую структуру.",
                        code="invalid_data",
                    )
                if info.file_size < 0 or info.file_size > _MAX_SINGLE_UNCOMPRESSED:
                    raise ProfileBackupError(
                        "Файл внутри резервной копии слишком большой.", code="invalid_data"
                    )
                total_size += info.file_size
                if total_size > _MAX_TOTAL_UNCOMPRESSED:
                    raise ProfileBackupError(
                        "Резервная копия слишком большая для безопасного восстановления.",
                        code="invalid_data",
                    )
                names[name] = info
            for required in (_PAYLOAD_MANIFEST, _PAYLOAD_DB, _PAYLOAD_SECRETS):
                if required not in names:
                    raise ProfileBackupError(
                        "В резервной копии отсутствуют обязательные данные.",
                        code="invalid_data",
                    )
            manifest = _load_manifest(archive, names)
            secrets = _load_secrets(archive, names)
            if len(secrets) != manifest["counts"]["secrets"]:
                raise ProfileBackupError(
                    "Количество доступов внутри копии не совпадает с описанием.",
                    code="invalid_data",
                )
            known_hosts = None
            if _PAYLOAD_KNOWN_HOSTS in names:
                known_hosts = _read_member(
                    archive, names[_PAYLOAD_KNOWN_HOSTS], _MAX_KNOWN_HOSTS_SIZE
                )

            database = temporary / "profile.sqlite"
            with archive.open(names[_PAYLOAD_DB]) as source, open(database, "wb") as target:
                shutil.copyfileobj(source, target, length=1024 * 1024)

            extracted_root = temporary / "extracted"
            backup_files: dict[str, Path] = {}
            ssh_key_files: dict[str, Path] = {}
            for name, info in names.items():
                if name in (_PAYLOAD_MANIFEST, _PAYLOAD_DB, _PAYLOAD_SECRETS, _PAYLOAD_KNOWN_HOSTS):
                    continue
                target = extracted_root.joinpath(*PurePosixPath(name).parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as source, open(target, "wb") as handle:
                    shutil.copyfileobj(source, handle, length=1024 * 1024)
                try:
                    os.chmod(target, 0o600)
                except OSError:
                    pass
                if name.startswith(_BACKUPS_PREFIX):
                    backup_files[name] = target
                elif name.startswith(_SSH_KEYS_PREFIX):
                    ssh_key_files[name] = target
            for record in manifest["backup_records"]:
                archive_name = record["archive"]
                if archive_name and archive_name not in backup_files:
                    raise ProfileBackupError(
                        "Не найден локальный архив, указанный в описании копии.",
                        code="invalid_data",
                    )
            for record in manifest["ssh_keys"]:
                if record["archive"] not in ssh_key_files:
                    raise ProfileBackupError(
                        "Не найден SSH-ключ, указанный в описании копии.",
                        code="invalid_data",
                    )
            return _Payload(
                manifest=manifest, secrets=secrets, database=database,
                backup_files=backup_files, ssh_key_files=ssh_key_files,
                known_hosts=known_hosts,
            )
    except ProfileBackupError:
        raise
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ProfileBackupError(
            "Внутренний архив резервной копии повреждён.", code="invalid_data"
        ) from exc


# ---------------------------------------------------------------------------
# Проверка и восстановление
# ---------------------------------------------------------------------------


def _validate_snapshot(database: Path, core, manifest: dict) -> None:
    connection = sqlite3.connect(str(database))
    try:
        check = connection.execute("PRAGMA quick_check").fetchall()
        if len(check) != 1 or str(check[0][0]).lower() != "ok":
            raise ProfileBackupError(
                "База данных внутри резервной копии повреждена.", code="invalid_data"
            )
        tables = {
            str(row[0]): str(row[1])
            for row in connection.execute(
                "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view')"
            )
        }
        for table in _REQUIRED_TABLES:
            if tables.get(table) != "table":
                raise ProfileBackupError(
                    "В базе данных резервной копии отсутствуют обязательные таблицы.",
                    code="invalid_data",
                )
        for table in _DATA_TABLES:
            source_columns = set(_table_columns(connection, table))
            target_info = core.db.query(f'PRAGMA table_info("{table}")')
            target_columns = {str(row["name"]) for row in target_info}
            if source_columns - target_columns:
                raise ProfileBackupError(
                    "Резервная копия создана более новой версией приложения. "
                    "Обновите WPP Desktop Manager и повторите восстановление.",
                    code="unsupported",
                )
            for row in target_info:
                if (
                    str(row["name"]) not in source_columns
                    and int(row["notnull"]) and row["dflt_value"] is None
                    and not int(row["pk"])
                ):
                    raise ProfileBackupError(
                        "Резервная копия несовместима с текущей схемой профиля.",
                        code="unsupported",
                    )
        counts = manifest["counts"]
        for table in ("servers", "logs", "assistant_messages", *_INVENTORY_TABLES):
            if _table_count(connection, table) != int(counts[table]):
                raise ProfileBackupError(
                    "Количество записей внутри резервной копии не совпадает с описанием.",
                    code="invalid_data",
                )
        if _table_count(connection, "backups") != int(counts["backup_records"]):
            raise ProfileBackupError(
                "Количество локальных резервных копий не совпадает с описанием.",
                code="invalid_data",
            )
        if _table_count(connection, "secrets") != 0:
            raise ProfileBackupError(
                "Внутренний снимок базы содержит неожиданные blob'ы секретов.",
                code="invalid_data",
            )
        backup_ids = {str(row[0]) for row in connection.execute('SELECT id FROM "backups"')}
        record_ids = {str(record["id"]) for record in manifest["backup_records"]}
        if backup_ids != record_ids:
            raise ProfileBackupError(
                "Список локальных резервных копий не совпадает с базой данных.",
                code="invalid_data",
            )
        server_auth = {
            str(row[0]): str(row[1])
            for row in connection.execute('SELECT id, auth_type FROM "servers"')
        }
        for record in manifest["ssh_keys"]:
            server_id = str(record["server_id"])
            if server_auth.get(server_id) != "key":
                raise ProfileBackupError(
                    "SSH-ключи в резервной копии не соответствуют серверам профиля.",
                    code="invalid_data",
                )
    except ProfileBackupError:
        raise
    except sqlite3.DatabaseError as exc:
        raise ProfileBackupError(
            "База данных внутри резервной копии повреждена.", code="invalid_data"
        ) from exc
    finally:
        connection.close()


def _apply_profile(
    core,
    payload: _Payload,
    backup_paths: dict[str, str],
    key_paths: dict[str, str],
    source_name: str,
) -> None:
    manifest = payload.manifest
    counts = manifest["counts"]
    with core.db._lock:
        core.db.conn.execute(
            "ATTACH DATABASE ? AS wpp_restore_src", (str(payload.database),)
        )
        try:
            with core.db.transaction():
                if int(core.db.scalar("SELECT COUNT(*) FROM servers", default=0) or 0):
                    raise ProfileBackupError(
                        "Восстановление возможно только в профиль без серверов. "
                        "Отвязка серверов не подходит — удалите записи из списка и повторите.",
                        code="not_empty",
                    )
                if core.secrets.has_master_password:
                    raise ProfileBackupError(
                        "Сначала снимите мастер-пароль в текущем профиле — "
                        "полная копия восстанавливается без мастер-пароля.",
                        code="master_password_set",
                    )
                for table in _DATA_TABLES:
                    core.db.execute(f'DELETE FROM "{table}"')
                for table in _DATA_TABLES:
                    cursor = core.db.conn.execute(
                        f'SELECT * FROM wpp_restore_src."{table}" LIMIT 0'
                    )
                    source_columns = [description[0] for description in (cursor.description or [])]
                    columns = ", ".join(f'"{name}"' for name in source_columns)
                    core.db.execute(
                        f'INSERT INTO "{table}" ({columns}) '
                        f'SELECT {columns} FROM wpp_restore_src."{table}"'
                    )
                core.db.execute(
                    "DELETE FROM settings WHERE key IN (?,?,?)", _MASTER_SETTINGS
                )
                core.db.execute("DELETE FROM secrets")
                for name, owner_id, value in payload.secrets:
                    core.secrets.set(name, owner_id, value)
                for record in manifest["backup_records"]:
                    archive_name = record["archive"]
                    path = backup_paths.get(archive_name, "") if archive_name else ""
                    core.db.execute(
                        "UPDATE backups SET path=? WHERE id=?", (path, record["id"])
                    )
                for record in manifest["ssh_keys"]:
                    key_path = key_paths.get(record["archive"])
                    if not key_path:
                        raise ProfileBackupError(
                            "Не удалось определить путь для восстановленного SSH-ключа.",
                            code="invalid_data",
                        )
                    core.db.execute(
                        "UPDATE servers SET key_path=? WHERE id=?",
                        (key_path, record["server_id"]),
                    )
                expected_counts = {
                    table: int(counts[table])
                    for table in ("servers", "logs", "assistant_messages", *_INVENTORY_TABLES)
                }
                expected_counts["backups"] = int(counts["backup_records"])
                for table, expected in expected_counts.items():
                    restored = _table_count(core.db.conn, table)
                    if restored != expected:
                        raise ProfileBackupError(
                            "После восстановления количество записей не совпало с описанием копии.",
                            code="invalid_data",
                        )
                if _table_count(core.db.conn, "secrets") != int(counts["secrets"]):
                    raise ProfileBackupError(
                        "После восстановления количество доступов не совпало с описанием копии.",
                        code="invalid_data",
                    )
                core.db.add_log(
                    "Профиль восстановлен из полной копии", "ok",
                    f"Файл: {source_name} · серверов: {counts['servers']} · "
                    f"секретов: {counts['secrets']} · локальных бэкапов: {counts['backup_files']}",
                )
        except ProfileBackupError:
            raise
        except sqlite3.Error as exc:
            raise ProfileBackupError(
                "Не удалось восстановить базу данных из резервной копии: "
                "она повреждена или несовместима.",
                code="invalid_data",
            ) from exc
        finally:
            try:
                core.db.conn.execute("DETACH DATABASE wpp_restore_src")
            except sqlite3.Error:
                pass


def _merge_known_hosts(path: Path, source_bytes: bytes) -> None:
    if not source_bytes:
        return
    if path.is_file():
        try:
            existing = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise OSError("не удалось прочитать существующий known_hosts") from exc
    else:
        existing = ""
    try:
        incoming = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OSError("known_hosts в копии имеет неверную кодировку") from exc
    known = set(existing.splitlines())
    lines = existing.splitlines()
    for line in incoming.splitlines():
        if line and line not in known:
            known.add(line)
            lines.append(line)
    if not lines:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".tmp-{uuid.uuid4().hex}")
    try:
        temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, path)
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def restore_profile_backup(
    core, source: str | Path, password: str, *, progress: Progress = None
) -> dict:
    """Восстанавливает полный профиль из копии в профиль без серверов."""
    password = _validate_restore_password(password)
    source = Path(source).expanduser()
    if not source.is_file():
        raise ProfileBackupError("Файл полной резервной копии не найден.", code="not_found")
    target_servers = int(core.db.scalar("SELECT COUNT(*) FROM servers", default=0) or 0)
    if target_servers:
        raise ProfileBackupError(
            "Восстановление возможно только в профиль без серверов. "
            f"В текущем профиле сохранено серверов: {target_servers}. "
            "Отвязка серверов не подходит — удалите записи из списка "
            "или используйте чистый профиль на другом ПК.",
            code="not_empty",
        )
    if core.secrets.has_master_password:
        raise ProfileBackupError(
            "В текущем профиле включён мастер-пароль. Сначала снимите его в настройках — "
            "полная копия восстанавливается без мастер-пароля.",
            code="master_password_set",
        )
    data_dir = Path(core.data_dir).expanduser().resolve()
    created_files: list[Path] = []
    committed = False
    warnings: list[str] = []
    with _working_directory(data_dir, "restore-") as temporary_name:
        temporary = Path(temporary_name)
        decrypted = temporary / "payload.zip"
        _emit(progress, "Расшифровка резервной копии…")
        _decrypt_payload(source, password, decrypted)
        _emit(progress, "Проверка и распаковка данных…")
        payload = _read_payload(decrypted, temporary, core)
        _validate_snapshot(payload.database, core, payload.manifest)
        manifest = payload.manifest
        counts = manifest["counts"]
        try:
            _emit(progress, "Восстановление локальных файлов профиля…")
            backup_paths: dict[str, str] = {}
            for archive_name, extracted in sorted(payload.backup_files.items()):
                destination = _place_file(extracted, data_dir / archive_name)
                created_files.append(destination)
                backup_paths[archive_name] = str(destination)
            key_paths: dict[str, str] = {}
            for archive_name, extracted in sorted(payload.ssh_key_files.items()):
                destination = _place_file(extracted, data_dir / archive_name)
                created_files.append(destination)
                key_paths[archive_name] = str(destination)
            for record in manifest["backup_records"]:
                if record["archive"] and record["archive"] not in backup_paths:
                    raise ProfileBackupError(
                        "Не найден восстановленный локальный архив.", code="invalid_data"
                    )
            for record in manifest["ssh_keys"]:
                if record["archive"] not in key_paths:
                    raise ProfileBackupError(
                        "Не найден восстановленный SSH-ключ.", code="invalid_data"
                    )
            _emit(progress, "Замена данных профиля…")
            _apply_profile(core, payload, backup_paths, key_paths, source.name)
            committed = True
        except Exception:
            if not committed:
                _cleanup_created_files(created_files, data_dir)
            raise
        if payload.known_hosts:
            try:
                _merge_known_hosts(data_dir / "known_hosts", payload.known_hosts)
            except OSError as exc:
                warnings.append(f"known_hosts не перенесён: {exc}")
        if manifest.get("source_had_master_password"):
            _emit(
                progress,
                "Мастер-пароль исходного профиля не переносится. Доступы заново "
                "зашифрованы средствами этого ПК; при необходимости задайте новый мастер-пароль.",
            )
        _emit(
            progress,
            f"Профиль восстановлен: серверов {counts['servers']}, секретов {counts['secrets']}, "
            f"локальных бэкапов {counts['backup_files']}.",
        )
    return {
        "restored": True,
        "servers": counts["servers"],
        "secrets": counts["secrets"],
        "backup_files": counts["backup_files"],
        "backup_records": counts["backup_records"],
        "ssh_keys": counts["ssh_keys"],
        "protocols": counts["protocols"],
        "users": counts["users"],
        "subscriptions": counts["subscriptions"],
        "nodes": counts["nodes"],
        "cascades": counts["cascades"],
        "source_had_master_password": bool(manifest.get("source_had_master_password", False)),
        "warnings": warnings,
    }
