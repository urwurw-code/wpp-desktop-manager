"""SSH-транспорт поверх системного OpenSSH (ssh.exe / ssh).

Пароль не попадает в командную строку: он передаётся через окружение
временному askpass-помощнику. Хост-ключи запоминаются в отдельном
known_hosts приложения (TOFU, StrictHostKeyChecking=accept-new), а не в
пользовательском ~/.ssh/known_hosts.
"""

from __future__ import annotations

import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .security import validate_host, validate_port, validate_username, redact


class SSHError(RuntimeError):
    """Ошибка SSH-соединения или удалённой команды."""

    def __init__(self, message: str, *, code: int | None = None, output: str = ""):
        super().__init__(message)
        self.code = code
        self.output = output


@dataclass
class SSHConfig:
    host: str
    port: int = 22
    user: str = "root"
    auth_type: str = "password"  # password | key
    password: str = ""
    key_path: str = ""
    key_passphrase: str = ""
    timeout: int = 15
    extra: dict = field(default_factory=dict)

    def validate(self) -> "SSHConfig":
        self.host = validate_host(self.host)
        self.port = validate_port(self.port)
        self.user = validate_username(self.user)
        self.auth_type = "key" if self.auth_type == "key" else "password"
        if self.auth_type == "password" and not self.password:
            raise SSHError("Не указан пароль SSH")
        if self.auth_type == "key":
            if not self.key_path:
                raise SSHError("Не указан путь к приватному SSH-ключу")
            key = Path(self.key_path).expanduser()
            if not key.is_file():
                raise SSHError(f"SSH-ключ не найден: {key}")
            self.key_path = str(key)
        return self

    @classmethod
    def from_server(cls, server: dict, secrets=None) -> "SSHConfig":
        password = ""
        passphrase = ""
        if secrets is not None:
            password = secrets.get("ssh_password", server["id"]) or ""
            passphrase = secrets.get("ssh_key_passphrase", server["id"]) or ""
        return cls(
            host=server["host"], port=int(server.get("ssh_port", 22)), user=server.get("ssh_user", "root"),
            auth_type=server.get("auth_type", "password"), password=password,
            key_path=server.get("key_path", ""), key_passphrase=passphrase,
        )


def quote_remote(command: str) -> str:
    """Не используется для склейки через локальный shell, но полезен для логов."""
    return shlex.quote(command)


def which_ssh() -> str:
    found = shutil.which("ssh")
    if not found:
        raise SSHError("OpenSSH не найден. Установите клиент ssh (Windows: OpenSSH Client).")
    return found


class SSHClient:
    def __init__(self, config: SSHConfig, app_dir: str | Path):
        self.config = config.validate()
        self.app_dir = Path(app_dir)
        self.app_dir.mkdir(parents=True, exist_ok=True)
        self._askpass: Path | None = None
        self._known_hosts = self.app_dir / "known_hosts"
        self._ensure_known_hosts()

    def _ensure_known_hosts(self) -> None:
        if not self._known_hosts.exists():
            self._known_hosts.write_text("", encoding="utf-8")
            try:
                os.chmod(self._known_hosts, 0o600)
            except OSError:
                pass

    # -- askpass -----------------------------------------------------------
    def _prepare_askpass(self) -> Path:
        if self._askpass and self._askpass.exists():
            return self._askpass
        helper_dir = self.app_dir / "helpers"
        helper_dir.mkdir(parents=True, exist_ok=True)
        # ВАЖНО: в PyInstaller-сборке sys.executable — это сам exe приложения,
        # а не интерпретатор Python. Запускать его как помощник нельзя: в
        # windowed-сборке это приводит к диалогу «Failed to start embedded
        # python interpreter!». Поэтому frozen-режим использует только
        # системные средства: PowerShell на Windows и /bin/sh на POSIX.
        frozen = bool(getattr(sys, "frozen", False))
        if sys.platform.startswith("win"):
            bat = helper_dir / "wpp_ssh_askpass.cmd"
            if frozen:
                ps = (
                    "$b=[Text.Encoding]::UTF8.GetBytes($env:WPP_SSH_PASSWORD+[char]10);"
                    "$s=[Console]::OpenStandardOutput();$s.Write($b,0,$b.Length);$s.Flush()"
                )
                bat.write_text(
                    "@echo off\r\n"
                    f'powershell.exe -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command "{ps}"\r\n',
                    encoding="ascii",
                )
            else:
                py_script = helper_dir / "wpp_ssh_askpass.py"
                py_script.write_text(
                    "import os, sys\n"
                    "sys.stdout.buffer.write(os.environ.get('WPP_SSH_PASSWORD', '').encode('utf-8') + b'\\n')\n"
                    "sys.stdout.buffer.flush()\n",
                    encoding="utf-8",
                )
                bat.write_text(f'@echo off\r\n"{sys.executable}" "{py_script}"\r\n', encoding="utf-8")
            self._askpass = bat
        else:
            sh = helper_dir / "wpp_ssh_askpass.sh"
            if frozen:
                sh.write_text("#!/bin/sh\nprintf '%s\\n' \"$WPP_SSH_PASSWORD\"\n", encoding="utf-8")
            else:
                py_script = helper_dir / "wpp_ssh_askpass.py"
                py_script.write_text(
                    "import os, sys\n"
                    "sys.stdout.buffer.write(os.environ.get('WPP_SSH_PASSWORD', '').encode('utf-8') + b'\\n')\n"
                    "sys.stdout.buffer.flush()\n",
                    encoding="utf-8",
                )
                sh.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_script}"\n', encoding="utf-8")
            try:
                os.chmod(sh, 0o700)
            except OSError:
                pass
            self._askpass = sh
        return self._askpass

    # -- аргументы ---------------------------------------------------------
    def build_args(self, command: str, *, pty: bool = False) -> list[str]:
        cfg = self.config
        args = [which_ssh(), "-F", "NUL" if sys.platform.startswith("win") else "/dev/null"]
        args += ["-o", "StrictHostKeyChecking=accept-new"]
        args += ["-o", f"UserKnownHostsFile={self._known_hosts}"]
        args += ["-o", "GlobalKnownHostsFile=/dev/null" if not sys.platform.startswith("win") else "GlobalKnownHostsFile=NUL"]
        args += ["-o", f"ConnectTimeout={cfg.timeout}"]
        args += ["-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"]
        # LogLevel намеренно не занижен: OpenSSH относит ошибки подключения
        # (отказ, таймаут, закрытие соединения) к уровню INFO, и LogLevel=ERROR
        # скрыл бы их полностью, оставив только код возврата 255.
        args += ["-o", "PasswordAuthentication=no"] if cfg.auth_type == "key" else [
            "-o", "PasswordAuthentication=yes", "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "NumberOfPasswordPrompts=1",
        ]
        if cfg.auth_type == "key":
            args += ["-o", "IdentitiesOnly=yes", "-i", cfg.key_path]
            if not cfg.key_passphrase:
                args += ["-o", "BatchMode=yes"]
        if cfg.auth_type == "password":
            args += ["-o", "BatchMode=no"]
        if pty:
            args.append("-tt")
        args += ["-p", str(cfg.port), "-l", cfg.user, "--", cfg.host, command]
        return args

    def _env(self) -> dict:
        env = os.environ.copy()
        if self.config.auth_type == "password" and self.config.password:
            env["SSH_ASKPASS"] = str(self._prepare_askpass())
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env.setdefault("DISPLAY", "wpp-desktop:0")
            env["WPP_SSH_PASSWORD"] = self.config.password
        if self.config.auth_type == "key" and self.config.key_passphrase:
            env["SSH_ASKPASS"] = str(self._prepare_askpass())
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["WPP_SSH_PASSWORD"] = self.config.key_passphrase
            # Для ключа с парольной фразой OpenSSH вызывает askpass только при необходимости.
            env.pop("SSH_ASKPASS_REQUIRE", None)
        return env

    # -- запуск ------------------------------------------------------------
    def run(
        self,
        command: str,
        *,
        timeout: int = 60,
        retries: int = 3,
        on_line: Callable[[str], None] | None = None,
        stdin_data: str | None = None,
        pty: bool = False,
        redact_output: bool = True,
    ) -> str:
        """Выполняет команду, возвращает stdout+stderr.

        По умолчанию вывод редактируется. ``redact_output=False`` нужен только
        для осознанной выдачи секретов в GUI (например, ссылок подписки):
        такие строки не журналируются, ошибки/колбэки всё равно редактируются.
        """
        last_error: Exception | None = None
        for attempt in range(max(1, retries)):
            try:
                return self._run_once(
                    command, timeout=timeout, on_line=on_line, stdin_data=stdin_data, pty=pty,
                    redact_output=redact_output,
                )
            except SSHError as exc:
                last_error = exc
                if attempt + 1 >= retries or not self._is_transient(exc):
                    raise
                time.sleep(1.0 * (2 ** attempt))
        raise SSHError(f"SSH: {last_error}")

    @staticmethod
    def _is_transient(exc: SSHError) -> bool:
        text = (str(exc) + " " + getattr(exc, "output", "")).lower()
        needles = (
            "connection timed out", "connection reset", "connection closed", "broken pipe",
            "network is unreachable", "temporarily unavailable", "operation timed out",
            "kex_exchange_identification", "banner exchange", "software caused connection abort",
        )
        return any(n in text for n in needles)

    def _run_once(self, command: str, *, timeout: int, on_line, stdin_data, pty, redact_output: bool = True) -> str:
        args = self.build_args(command, pty=pty)
        creationflags = 0
        if sys.platform.startswith("win"):
            creationflags = 0x08000000  # CREATE_NO_WINDOW
        proc = None
        lines: list[str] = []
        try:
            proc = subprocess.Popen(
                args,
                stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=self._env(),
                creationflags=creationflags,
            )
        except FileNotFoundError as exc:
            raise SSHError("OpenSSH не найден") from exc
        except OSError as exc:
            raise SSHError(f"Не удалось запустить ssh: {exc}") from exc

        q: queue.Queue[str | None] = queue.Queue()

        def reader() -> None:
            stream = proc.stdout
            if stream is None:
                q.put(None)
                return
            try:
                for raw_line in iter(stream.readline, ""):
                    q.put(raw_line.rstrip("\r\n"))
            finally:
                q.put(None)
                try:
                    stream.close()
                except Exception:
                    pass

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        if stdin_data is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_data)
                proc.stdin.flush()
                proc.stdin.close()
            except OSError:
                pass

        deadline = time.monotonic() + max(1, timeout)
        timed_out = False
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                item = q.get(timeout=min(0.25, remaining))
            except queue.Empty:
                if proc.poll() is not None and not thread.is_alive():
                    # Дочитываем очередь и завершаемся.
                    continue
                continue
            if item is None:
                break
            safe = redact(item) if redact_output else item
            lines.append(safe)
            if on_line:
                try:
                    on_line(safe if redact_output else redact(safe))
                except Exception:
                    pass
        if timed_out:
            try:
                proc.kill()
            except OSError:
                pass
            thread.join(timeout=2)
            error_output = "\n".join(
                lines[-30:] if redact_output else [redact(line) for line in lines[-30:]]
            )
            raise SSHError(f"SSH-команда не завершилась за {timeout} с", output=error_output)
        try:
            code = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            code = proc.wait(timeout=5)
        # Небольшая догонка очереди после завершения процесса.
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                item = q.get_nowait()
            except queue.Empty:
                break
            if item is None:
                break
            safe = redact(item) if redact_output else item
            lines.append(safe)
            if on_line:
                try:
                    on_line(safe if redact_output else redact(safe))
                except Exception:
                    pass
        output = "\n".join(lines)
        if code != 0:
            error_output = output if redact_output else "\n".join(redact(line) for line in lines)
            msg = self._friendly_error(code, error_output)
            raise SSHError(msg, code=code, output=error_output)
        return output

    def _friendly_error(self, code: int, output: str) -> str:
        text = output.lower()
        if "permission denied" in text or "no supported authentication" in text:
            return "SSH: неверный логин, пароль или ключ (Permission denied)"
        if "host key verification failed" in text or "remote host identification has changed" in text:
            return "SSH: отпечаток host key изменился. Проверьте сервер; при необходимости удалите запись из known_hosts приложения."
        if "connection refused" in text:
            return "SSH: соединение отклонено. Проверьте адрес и SSH-порт"
        if "timed out" in text:
            return "SSH: превышено время ожидания. Сервер недоступен или порт закрыт"
        if "could not resolve hostname" in text:
            return "SSH: не удалось разрешить имя хоста"
        return f"SSH-команда завершилась с кодом {code}"

    # -- удобные операции --------------------------------------------------
    def test(self) -> str:
        return self.run("printf 'WPP_SSH_OK\\n'; whoami; uname -m; id -u", timeout=20, retries=1)

    def read_file(self, path: str, *, max_bytes: int = 2_000_000) -> str | None:
        """Читает небольшой файл с ограничением размера, не раскрывая его в логах."""
        if not re.match(r"^/[A-Za-z0-9_./@+-]+$", path) or ".." in path:
            raise ValueError("Недопустимый путь")
        cmd = (
            f"if [ -f {shlex.quote(path)} ]; then "
            f"head -c {int(max_bytes)} {shlex.quote(path)}; fi"
        )
        return self.run(cmd, timeout=30, retries=2)

    def close(self) -> None:
        # Каждая команда — отдельный процесс OpenSSH; постоянных ресурсов нет.
        return None


def remote_tar_backup_script() -> str:
    """Создаёт tar.gz только из известных каталогов WPP и печатает его base64.

    Содержит секреты панели — результат нельзя писать в логи. Используется
    только по явному действию «Создать резервную копию» и сохраняется локально.
    """
    return (
        'set --; for p in etc/web-proxy-panel var/lib/tproxy-panel srv/tproxy-site; do '
        '[ -e "/$p" ] && set -- "$@" "$p"; done; '
        'if [ "$#" -eq 0 ]; then echo "NO_WPP_DATA" >&2; exit 2; fi; '
        'd=$(mktemp -d /var/tmp/wpp-desktop-backup.XXXXXX) || exit 1; '
        'trap \'rm -rf "$d"\' EXIT; '
        'tar -C / -czf "$d/backup.tgz" "$@" 2>/dev/null || exit 1; '
        'base64 -w0 "$d/backup.tgz"'
    )
