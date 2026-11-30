"""Account-scoped MESH connections and their isolated parser processes.

The application never handles provider tokens. QR login and synchronisation run
in child processes which share one encrypted session file and its process lock.
Existing owner data can be registered read-only without touching its daemon.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class MeshError(ValueError):
    def __init__(self, message: str, code: str = "invalid_request", status: int = 400):
        super().__init__(message)
        self.code = code
        self.status = status


@dataclass
class _Login:
    id: str
    account: str
    folder: Path
    process: Any
    log: Any
    state: str = "starting"
    url: str | None = None
    qr_image: str | None = None
    expires_at: float = 0
    students: list[dict] = field(default_factory=list)
    student: dict | None = None
    error: str | None = None
    code_attempts: int = 0


@dataclass
class _Worker:
    process: Any
    log: Any


_STATES = {"syncing", "active", "needs_reauth", "error", "disabled"}
_LOGIN_STATES = {"starting", "waiting", "needs_code", "select_student", "selecting"}
_META_KEYS = ("homework", "lessons", "marks", "date_marks")
_PUBLIC_ERROR = {
    "auth_rejected": "МЭШ просит войти заново.",
    "session_unreadable": "Не удалось открыть сохранённую сессию МЭШ.",
    "sync_failed": "Не удалось обновить МЭШ. Сохранённые данные доступны.",
    "worker_exited": "Процесс МЭШ остановился; сервер повторит запуск.",
    "worker_start_failed": "Не удалось запустить процесс МЭШ.",
    "key_not_configured": "Не удалось открыть ключ личных сессий МЭШ на сервере. Проверьте сохранённый ключ и права доступа.",
    "parser_unavailable": "Компонент МЭШ пока недоступен.",
    "login_failed": "Не удалось подтвердить вход в МЭШ. Попробуйте ещё раз.",
    "no_students": "В подтверждённом профиле МЭШ не найден ученик.",
    "expired": "Время подтверждения истекло. Начните вход заново.",
    "proxy_unreadable": "Не удалось открыть закреплённый прокси МЭШ. Проверьте сохранённый ключ или получите новую ссылку подключения.",
}


def _json_file(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _stored_key_id(path: Path) -> str | None:
    """Read only the nonsecret envelope header, never decrypt provider tokens."""
    try:
        with path.open("rb") as source:
            magic = source.readline(64)
            identifier = source.readline(64).strip()
        if magic == b"MESH-SESSION-FERNET-2\n" and re.fullmatch(rb"[0-9a-f]{12}", identifier):
            return identifier.decode("ascii")
    except OSError:
        pass
    return None


def _student(value: Any) -> dict | None:
    if not isinstance(value, dict):
        return None
    try:
        sid = int(value["id"])
    except (ValueError, TypeError, KeyError):
        return None
    if sid <= 0:
        return None
    return {"id": sid, "name": str(value.get("name") or "Ученик")[:200],
            "class_name": str(value.get("class_name") or "")[:50],
            "role": "student"}


class MeshManager:
    def __init__(self, state_dir: str | Path, parser_dir: str | Path, *,
                 key: str | bytes | None = None, previous_keys: str | list[str] | tuple[str, ...] | None = None,
                 poll_interval: float = 5.0):
        self.state_dir = Path(state_dir).resolve()
        self.parser_dir = Path(parser_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.state_dir, 0o700)
        self.connections_dir = self.state_dir / "connections"
        self.connections_dir.mkdir(exist_ok=True, mode=0o700)
        self._key = key if key is not None else os.environ.get("ACCOUNTS_KEY", "")
        if key is None and not self._key:
            self._key = self._local_key()
        if isinstance(self._key, bytes):
            self._key = self._key.decode("ascii")
        previous_keys = previous_keys if previous_keys is not None else os.environ.get("ACCOUNTS_PREVIOUS_KEYS", "")
        self._previous_keys = ([part.strip() for part in previous_keys.split(",") if part.strip()]
                               if isinstance(previous_keys, str) else list(previous_keys))
        self._key_ready = False
        if self._key:
            try:
                from cryptography.fernet import Fernet
                Fernet(self._key.encode("ascii"))
                for previous in self._previous_keys:
                    Fernet(previous.encode("ascii"))
                self._key_ready = True
            except (ImportError, ValueError, UnicodeError):
                pass
        self._db_path = self.state_dir / "mesh.sqlite3"
        self._guard = threading.RLock()
        self._workers: dict[str, _Worker] = {}
        self._logins: dict[str, _Login] = {}
        self._retry: dict[str, tuple[int, float]] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._instance_lock = None
        self._poll_interval = max(0.1, poll_interval)
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS connections (
                    id TEXT PRIMARY KEY, account_id TEXT UNIQUE,
                    owner_account_id TEXT NOT NULL, legacy INTEGER NOT NULL DEFAULT 0,
                    school_dir TEXT NOT NULL, student_id INTEGER, student_json TEXT,
                    desired INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL,
                    error TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS mesh_owner ON connections(owner_account_id);
                CREATE TABLE IF NOT EXISTS connection_routes (
                    connection_id TEXT PRIMARY KEY,
                    proxy_ciphertext TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mesh_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            """)
        os.chmod(self._db_path, 0o600)

    def _local_key(self):
        """Keep personal-session encryption internal, without new setup forms.

        Existing explicit keys still take precedence. A missing old key is
        never silently replaced when encrypted sessions already exist.
        """
        import fcntl
        try:
            from cryptography.fernet import Fernet
            with (self.state_dir / "session-key.lock").open("a") as lock:
                os.chmod(self.state_dir / "session-key.lock", 0o600)
                fcntl.flock(lock, fcntl.LOCK_EX)
                path = self.state_dir / ".session-key"
                if path.exists():
                    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                    with os.fdopen(descriptor, "r", encoding="ascii") as source:
                        return source.read(256).strip()
                if (self.state_dir / "secret-key-used").exists() or any(self.connections_dir.glob("*/session.enc")):
                    return ""
                value = Fernet.generate_key().decode("ascii")
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(descriptor, "w", encoding="ascii") as target:
                    target.write(value + "\n")
                    target.flush()
                    os.fsync(target.fileno())
                return value
        except (ImportError, OSError, UnicodeError):
            return ""

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self._db_path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=15000")
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _account(account_id: str) -> str:
        if not isinstance(account_id, str) or not account_id or len(account_id) > 200:
            raise MeshError("Некорректный аккаунт.")
        return account_id

    def _connection(self, account: str):
        with self._db() as db:
            return db.execute("SELECT * FROM connections WHERE account_id=?", (account,)).fetchone()

    def encrypt_secret(self, value: str, purpose: str) -> str:
        """Encrypt an invitation/share secret without exposing provider tokens."""
        if not self._key_ready:
            raise MeshError(_PUBLIC_ERROR["key_not_configured"], "key_not_configured", 503)
        if not isinstance(value, str) or len(value) > 16384 or not isinstance(purpose, str) or not 1 <= len(purpose) <= 100:
            raise MeshError("Некорректный защищённый параметр.")
        from cryptography.fernet import Fernet
        payload = json.dumps({"version": 1, "purpose": purpose, "value": value}, ensure_ascii=False).encode("utf-8")
        # The key may already protect codes/invitations before session.enc exists.
        # Losing it must not silently mint a different key on the next startup.
        descriptor = os.open(self.state_dir / "secret-key-used", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        return Fernet(self._key.encode("ascii")).encrypt(payload).decode("ascii")

    def decrypt_secret(self, ciphertext: str, purpose: str) -> str:
        if not self._key_ready:
            raise MeshError(_PUBLIC_ERROR["key_not_configured"], "key_not_configured", 503)
        try:
            from cryptography.fernet import Fernet, MultiFernet
            if not isinstance(ciphertext, str) or len(ciphertext) > 32768:
                raise ValueError
            keys = [self._key, *self._previous_keys]
            payload = MultiFernet([Fernet(key.encode("ascii")) for key in keys]).decrypt(ciphertext.encode("ascii"))
            envelope = json.loads(payload)
            if (not isinstance(envelope, dict) or envelope.get("version") != 1
                    or envelope.get("purpose") != purpose or not isinstance(envelope.get("value"), str)):
                raise ValueError
            return envelope["value"]
        except Exception:
            raise MeshError("Не удалось открыть защищённый параметр.", "secret_unreadable", 503) from None

    @staticmethod
    def _validate_proxy(raw: str) -> str:
        try:
            if (not isinstance(raw, str) or not 1 <= len(raw) <= 4096
                    or any(char.isspace() or ord(char) < 32 or 127 <= ord(char) <= 159 for char in raw)
                    or re.search(r"%(?![0-9a-fA-F]{2})", raw)):
                raise ValueError
            parts = urlsplit(raw)
            if (parts.scheme.lower() not in {"http", "https", "socks4", "socks5", "socks5h"}
                    or not parts.hostname or parts.port is None or not 1 <= parts.port <= 65535
                    or parts.path not in {"", "/"} or parts.query or parts.fragment):
                raise ValueError
            host = parts.hostname.encode("idna").decode("ascii")
            if ":" not in host and any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                                       for label in host.rstrip(".").split(".")):
                raise ValueError
            return raw
        except (ValueError, UnicodeError):
            raise MeshError("Укажите полный адрес прокси: http://логин:пароль@хост:порт или socks5://логин:пароль@хост:порт.",
                            "invalid_proxy", 400) from None

    def seal_proxy(self, raw: str) -> str:
        return self.encrypt_secret(self._validate_proxy(raw), "mesh-proxy")

    def _route(self, connection_id: str) -> str | None:
        with self._db() as db:
            row = db.execute("SELECT proxy_ciphertext FROM connection_routes WHERE connection_id=?", (connection_id,)).fetchone()
            return row[0] if row else None

    def _proxy_from_ciphertext(self, ciphertext: str) -> str:
        try:
            return self._validate_proxy(self.decrypt_secret(ciphertext, "mesh-proxy"))
        except MeshError:
            raise MeshError(_PUBLIC_ERROR["proxy_unreadable"], "proxy_unreadable", 503) from None

    def _folder(self, connection_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", connection_id):
            raise MeshError("Некорректное подключение.")
        folder = self.connections_dir / connection_id
        # A state directory cannot redirect a child into another connection.
        if folder.is_symlink() or folder.resolve().parent != self.connections_dir.resolve():
            raise MeshError("Недоступный каталог подключения.")
        return folder

    def _prepare(self, connection_id: str) -> Path:
        folder = self._folder(connection_id)
        for path in (folder, folder / "cache", folder / "school", folder / "school" / "attachments", folder / "logs"):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(path, 0o700)
        return folder

    def _environment(self, connection_id: str, student_id: int | None = None) -> dict[str, str]:
        folder = self._prepare(connection_id)
        # Deliberately do not copy os.environ. No owner auth aliases, .env,
        # PYTHONPATH, device identity or shared output paths reach a new worker.
        allow = {"PATH", "LANG", "LC_ALL", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR",
                 "REQUESTS_CA_BUNDLE", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
                 "http_proxy", "https_proxy", "no_proxy", "all_proxy", "MESH_PROXY", "MESH_TRUST_ENV", "MESH_REQUIRE_PROXY",
                 "MESH_HOMEWORK_INTERVAL_MIN", "MESH_LESSONS_HOUR", "MESH_MARKS_HOUR",
                 "MESH_ACTIVE_START", "MESH_ACTIVE_END", "MESH_JITTER_MIN", "MESH_HOMEWORK_DAYS",
                 "MESH_LESSONS_DAYS", "MESH_MARKS_DAYS", "MESH_RETRY_DELAY_SEC", "MESH_REQUEST_TIMEOUT",
                 "MESH_AUTH_RETRY_MIN", "MESH_TOKEN_WARN_DAYS", "MESH_ATTACH_DELAY_MIN",
                 "MESH_ATTACH_DELAY_MAX", "MESH_ATTACH_MAX_PER_RUN", "MESH_ATTACH_MAX_PER_DAY",
                 "MESH_ATTACH_MAX_MB", "MESH_ATTACH_RUN_LIMIT_SEC"}
        env = {name: value for name, value in os.environ.items() if name in allow}
        env.update({"MESH_ISOLATED": "1", "MESH_SESSION_ENCRYPTED": "1",
                    "ACCOUNTS_KEY": self._key, "MESH_HTTP": "0", "MESH_TZ": "Europe/Moscow",
                    "ACCOUNTS_PREVIOUS_KEYS": ",".join(self._previous_keys),
                    "MESH_SESSION_FILE": str(folder / "session.enc"),
                    "MESH_CACHE_DIR": str(folder / "cache"), "MESH_BOT_DIR": str(folder / "school"),
                    "MESH_ATTACH_DIR": str(folder / "school" / "attachments"),
                    "MESH_LOG_FILE": str(folder / "logs" / "mesh.log"),
                    "MESH_AUPD_TOKEN": "", "MESH_AUPD_REFRESH_TOKEN": "",
                    "MESH_PARENT_PID": str(os.getpid()),
                    "MESH_STUDENT_ID": str(student_id) if student_id is not None else "",
                    "PYTHONUNBUFFERED": "1"})
        route = self._route(connection_id)
        if route is not None:
            env.update(MESH_PROXY=self._proxy_from_ciphertext(route), MESH_REQUIRE_PROXY="1", MESH_TRUST_ENV="0")
        return env

    def start(self) -> None:
        with self._guard:
            if self._thread and self._thread.is_alive():
                return
            import fcntl
            handle = open(self.state_dir / "manager.lock", "a+", encoding="utf-8")
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                handle.close()
                raise MeshError("Управление МЭШ уже запущено другим процессом.", "manager_busy", 409) from None
            self._instance_lock = handle
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="mesh-supervisor", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=5)
        with self._guard:
            for attempt in self._logins.values():
                self._end_login(attempt, "cancelled")
            for connection in list(self._workers):
                self._stop_worker(connection)
            if self._instance_lock:
                self._instance_lock.close()
                self._instance_lock = None
            self._thread = None

    def _run(self):
        while not self._stop.is_set():
            try:
                self._reconcile()
            except Exception:
                # Never log subprocess environment or provider exception text.
                pass
            self._stop.wait(self._poll_interval)

    @staticmethod
    def _terminate(process):
        if process.poll() is None:
            try:
                process.terminate()
            except ProcessLookupError:
                return
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                process.wait(timeout=3)

    def _stop_worker(self, connection_id: str):
        worker = self._workers.pop(connection_id, None)
        if worker:
            self._terminate(worker.process)
            worker.log.close()

    def _update(self, connection_id: str, *, state: str, error: str | None = None):
        with self._db() as db:
            db.execute("UPDATE connections SET state=?,error=?,updated_at=? WHERE id=?",
                       (state, error, time.time(), connection_id))

    def _reconcile(self):
        with self._guard:
            if self._stop.is_set():
                return
            for attempt in self._logins.values():
                if attempt.state in _LOGIN_STATES and time.time() >= attempt.expires_at:
                    self._end_login(attempt, "expired", "expired")
            with self._db() as db:
                rows = db.execute("SELECT * FROM connections WHERE desired=1 AND legacy=0 AND account_id IS NOT NULL").fetchall()
            desired = {row["id"] for row in rows}
            for cid in list(self._workers):
                if cid not in desired:
                    self._stop_worker(cid)
            for row in rows:
                cid = row["id"]
                worker = self._workers.get(cid)
                if worker and worker.process.poll() is None:
                    observed = _json_file(Path(row["school_dir"]) / "worker_status.json")
                    if observed.get("state") == "active":
                        self._retry.pop(cid, None)
                    continue
                if worker:
                    worker.log.close()
                    self._workers.pop(cid, None)
                    observed = _json_file(Path(row["school_dir"]) / "worker_status.json")
                    if (observed.get("state") == "needs_reauth"
                            and isinstance(observed.get("at"), (int, float))
                            and observed["at"] >= row["updated_at"]):
                        reason = observed.get("error")
                        if reason not in {"auth_rejected", "session_unreadable"}:
                            reason = "auth_rejected"
                        with self._db() as db:
                            db.execute("UPDATE connections SET desired=0,state='needs_reauth',error=?,updated_at=? WHERE id=?",
                                       (reason, time.time(), cid))
                        self._retry.pop(cid, None)
                        continue
                    attempts = self._retry.get(cid, (0, 0))[0] + 1
                    self._retry[cid] = (attempts, time.time() + min(300, 5 * (2 ** min(attempts - 1, 6))))
                    self._update(cid, state="error", error="worker_exited")
                if time.time() < self._retry.get(cid, (0, 0))[1]:
                    continue
                if not self._key_ready:
                    self._update(cid, state="needs_reauth", error="key_not_configured")
                    continue
                script = self.parser_dir / "mesh_daemon.py"
                if not script.is_file():
                    self._update(cid, state="error", error="parser_unavailable")
                    continue
                try:
                    environment = self._environment(cid, row["student_id"])
                except MeshError:
                    # A bad/lost route must never send an existing session via
                    # the global proxy (or directly) on a supervisor restart.
                    with self._db() as db:
                        db.execute("UPDATE connections SET desired=0,state='error',error='proxy_unreadable',updated_at=? WHERE id=?",
                                   (time.time(), cid))
                    continue
                folder = self._prepare(cid)
                log = open(folder / "logs" / "worker.log", "ab", buffering=0)
                try:
                    process = subprocess.Popen([sys.executable, "-u", str(script)], cwd=folder,
                                               env=environment, stdin=subprocess.DEVNULL,
                                               stdout=log, stderr=subprocess.STDOUT, close_fds=True)
                except OSError:
                    log.close()
                    self._retry[cid] = (1, time.time() + 30)
                    self._update(cid, state="error", error="worker_start_failed")
                    continue
                self._workers[cid] = _Worker(process, log)
                self._update(cid, state="syncing")

    def register_legacy_owner(self, account_id: str, school_dir: str | Path) -> dict:
        account = self._account(account_id)
        school = Path(school_dir).resolve()
        if not school.is_dir():
            raise MeshError("Каталог школы владельца не найден.")
        with self._guard:
            existing = self._connection(account)
            if existing:
                return self.status(account)
            cid, now = uuid.uuid4().hex, time.time()
            with self._db() as db:
                db.execute("""INSERT INTO connections(id,account_id,owner_account_id,legacy,school_dir,
                    desired,state,created_at,updated_at) VALUES(?,?,?,1,?,0,'active',?,?)""",
                           (cid, account, account, str(school), now, now))
        return self.status(account)

    @staticmethod
    def _main_key(group: int) -> str:
        # Keep the old assignment as the first group's source on upgrade.
        if group == 1:
            return "main_connection_account"
        if group == 2:
            return "main_connection_account_2"
        raise ValueError("Неизвестная учебная группа")

    def main_connection(self, group: int = 1):
        key = self._main_key(group)
        with self._guard:
            with self._db() as db:
                row = db.execute("SELECT value FROM mesh_settings WHERE key=?", (key,)).fetchone()
            if row and row["value"]:
                # The external daemon has no personal account or managed connection.
                # Runtime resolves its actual output folder, not the group's other source.
                if row["value"] == "main":
                    return "main", "main", None
                account = self._connection(row["value"])
                if account and not account["legacy"] and account["state"] != "disabled":
                    return row["value"], account["id"], Path(account["school_dir"])
            return None

    def main_connection_account(self, group: int = 1) -> str | None:
        source = self.main_connection(group)
        return source[0] if source else None

    def set_main_connection(self, account_id: str | None, group: int = 1, *, expected_account: str | None = None) -> None:
        key = self._main_key(group)
        with self._guard:
            if account_id and account_id != "main":
                row = self._connection(self._account(account_id))
                if not row or row["legacy"] or row["state"] == "disabled":
                    raise MeshError("У этого аккаунта нет активной связи МЭШ. Сначала завершите вход")
            with self._db() as db:
                if account_id:
                    db.execute("INSERT INTO mesh_settings(key,value) VALUES(?,?) "
                               "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, account_id))
                elif expected_account:
                    db.execute("DELETE FROM mesh_settings WHERE key=? AND value=?", (key, expected_account))
                else:
                    db.execute("DELETE FROM mesh_settings WHERE key=?", (key,))

    def school_dir(self, account_id: str) -> Path | None:
        return self.connection_snapshot(account_id)[1]

    def connection_snapshot(self, account_id: str) -> tuple[str | None, Path | None]:
        """One immutable binding read for an entire request or queued job."""
        with self._guard:
            row = self._connection(self._account(account_id))
            if not row:
                return None, None
            return row["id"], None if row["state"] == "disabled" else Path(row["school_dir"])

    def connections_overview(self) -> list[dict]:
        """10.11: все когда-либо подключённые МЭШ — для панели разработчика.

        По каждой связи: ученик, состояние, жив ли воркер-демон парсера и когда
        последний раз обновлялись данные школьного каталога (мета демона).
        """
        with self._guard:
            with self._db() as db:
                rows = db.execute(
                    "SELECT * FROM connections ORDER BY COALESCE(created_at,0), id").fetchall()
            out: list[dict] = []
            for row in rows:
                try:
                    selected = _student(json.loads(row["student_json"] or "null"))
                except ValueError:
                    selected = None
                worker = self._workers.get(row["id"])
                meta = _json_file(Path(row["school_dir"]) / "meta.json")
                out.append({
                    "account_id": row["account_id"], "connection_id": row["id"],
                    "legacy": bool(row["legacy"]), "desired": bool(row["desired"]),
                    "state": row["state"], "error": _PUBLIC_ERROR.get(row["error"] or ""),
                    "student": selected,
                    "worker_running": bool(worker and worker.process.poll() is None),
                    "last_update": {name: meta.get(name) for name in _META_KEYS},
                    "created_at": row["created_at"], "updated_at": row["updated_at"],
                })
            return out

    def status(self, account_id: str) -> dict:
        account = self._account(account_id)
        with self._guard:
            row = self._connection(account)
            state, error, selected, last = "unlinked", None, None, {}
            if row:
                state, error = row["state"], row["error"]
                try:
                    selected = _student(json.loads(row["student_json"] or "null"))
                except ValueError:
                    pass
                school = Path(row["school_dir"])
                meta = _json_file(school / "meta.json")
                last = {name: meta.get(name) for name in _META_KEYS}
                if not row["legacy"] and row["desired"]:
                    observed = _json_file(school / "worker_status.json")
                    if isinstance(observed.get("at"), (float, int)) and observed["at"] >= row["updated_at"]:
                        if observed.get("state") in _STATES:
                            state = observed["state"]
                            error = observed.get("error") if observed.get("error") in _PUBLIC_ERROR else None
            attempt = self._logins.get(account)
            login = None
            if attempt:
                if attempt.state in _LOGIN_STATES and time.time() >= attempt.expires_at:
                    self._end_login(attempt, "expired", "expired")
                login = {"id": attempt.id, "state": attempt.state, "url": attempt.url,
                         "qr_image": attempt.qr_image, "expires_at": attempt.expires_at,
                         "needs_code": attempt.state == "needs_code", "students": attempt.students,
                         "error": _PUBLIC_ERROR.get(attempt.error or "")}
                if attempt.state in _LOGIN_STATES and not row:
                    state = "pending"
            route_id = attempt.id if attempt and attempt.state in _LOGIN_STATES else row["id"] if row else None
            return {"state": state, "linked": bool(row and state != "disabled"),
                    "proxy_assigned": bool(route_id and self._route(route_id) is not None),
                    "legacy": bool(row and row["legacy"]), "configured": self._key_ready,
                    "key_id": hashlib.sha256(self._key.encode("ascii")).hexdigest()[:12] if self._key_ready else None,
                    "session_key_id": (_stored_key_id(self._folder(row["id"]) / "session.enc")
                                       if row and not row["legacy"] else None),
                    "connection_id": row["id"] if row else None, "student": selected,
                    "last_update": last, "error": _PUBLIC_ERROR.get(error or ""), "login": login}

    def login_status(self, account_id: str) -> dict:
        return self.status(account_id)

    def start_login(self, account_id: str, *, proxy_ciphertext: str | None = None) -> dict:
        account = self._account(account_id)
        if not self._key_ready:
            raise MeshError(_PUBLIC_ERROR["key_not_configured"], "key_not_configured", 503)
        script = self.parser_dir / "mesh_login_worker.py"
        if not script.is_file():
            raise MeshError(_PUBLIC_ERROR["parser_unavailable"], "parser_unavailable", 503)
        if proxy_ciphertext is None:
            current = self._connection(account)
            proxy_ciphertext = self._route(current["id"]) if current and not current["legacy"] else None
        if proxy_ciphertext is not None:
            self._proxy_from_ciphertext(proxy_ciphertext)
        self.start()
        with self._guard:
            old = self._logins.get(account)
            if old:
                self._end_login(old, "cancelled")
            if sum(a.state in _LOGIN_STATES for a in self._logins.values()) >= 8:
                raise MeshError("Сейчас много попыток входа. Повторите позже.", "busy", 429)
            cid = uuid.uuid4().hex
            folder = self._prepare(cid)
            if proxy_ciphertext is not None:
                with self._db() as db:
                    db.execute("INSERT INTO connection_routes(connection_id,proxy_ciphertext,created_at) VALUES(?,?,?)",
                               (cid, proxy_ciphertext, time.time()))
            log = open(folder / "logs" / "login.log", "ab", buffering=0)
            try:
                process = subprocess.Popen([sys.executable, "-u", str(script)], cwd=folder,
                                           env=self._environment(cid), stdin=subprocess.PIPE,
                                           stdout=subprocess.PIPE, stderr=log, text=True, bufsize=1,
                                           close_fds=True)
            except (OSError, MeshError):
                log.close()
                shutil.rmtree(folder)
                with self._db() as db:
                    db.execute("DELETE FROM connection_routes WHERE connection_id=?", (cid,))
                raise MeshError(_PUBLIC_ERROR["worker_start_failed"], "worker_start_failed", 503) from None
            attempt = _Login(cid, account, folder, process, log, expires_at=time.time() + 300)
            self._logins[account] = attempt
            threading.Thread(target=self._read_login, args=(attempt,), name="mesh-login-" + cid[:8], daemon=True).start()
        return self.status(account)

    rebind = start_login

    def _read_login(self, attempt: _Login):
        try:
            for raw in iter(attempt.process.stdout.readline, ""):
                if len(raw) > 200_000:
                    continue
                try:
                    event = json.loads(raw)
                except ValueError:
                    continue
                with self._guard:
                    if self._logins.get(attempt.account) is not attempt or attempt.state not in _LOGIN_STATES:
                        break
                    if not isinstance(event, dict):
                        continue
                    state = event.get("state")
                    if state == "waiting":
                        attempt.state = "waiting"
                        attempt.url = str(event.get("url") or "")[:5000] or None
                        image = event.get("qr_image")
                        attempt.qr_image = image if isinstance(image, str) and image.startswith("data:image/svg+xml;base64,") else None
                        expiry = event.get("expires_at")
                        if isinstance(expiry, (int, float)):
                            attempt.expires_at = min(float(expiry), time.time() + 600)
                    elif state == "needs_code":
                        attempt.state = "needs_code"
                        expiry = event.get("expires_at")
                        if isinstance(expiry, (int, float)):
                            attempt.expires_at = min(float(expiry), time.time() + 300)
                    elif state == "select_student":
                        attempt.students = [s for s in (_student(v) for v in event.get("students", [])) if s]
                        if not attempt.students:
                            self._end_login(attempt, "error", "no_students")
                            break
                        attempt.state = "select_student"
                        attempt.url = attempt.qr_image = None
                        attempt.expires_at = time.time() + 300
                    elif state == "ready":
                        selected = _student(event.get("student"))
                        if attempt.state != "selecting" or not selected or selected["id"] not in {s["id"] for s in attempt.students}:
                            self._end_login(attempt, "error", "login_failed")
                            break
                        self._commit_login(attempt, selected)
                        break
                    elif state in {"expired", "error", "cancelled"}:
                        code = event.get("error")
                        self._end_login(attempt, state, code if code in _PUBLIC_ERROR else "login_failed")
                        break
        except (OSError, ValueError):
            pass
        finally:
            with self._guard:
                if attempt.state in _LOGIN_STATES:
                    self._end_login(attempt, "error", "login_failed")
                if attempt.process.stdout:
                    attempt.process.stdout.close()
                if attempt.process.stdin:
                    attempt.process.stdin.close()
                attempt.log.close()

    def _commit_login(self, attempt: _Login, selected: dict):
        if not (attempt.folder / "session.enc").is_file():
            self._end_login(attempt, "error", "login_failed")
            return
        # Wait for the writer to leave its session lock before starting daemon.
        try:
            attempt.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self._end_login(attempt, "error", "login_failed")
            return
        if attempt.process.returncode != 0:
            self._end_login(attempt, "error", "login_failed")
            return
        old = self._connection(attempt.account)
        if old and not old["legacy"]:
            self._stop_worker(old["id"])
        now = time.time()
        with self._db() as db:
            if old:
                db.execute("UPDATE connections SET account_id=NULL,desired=0,state='disabled',updated_at=? WHERE id=?", (now, old["id"]))
            db.execute("""INSERT INTO connections(id,account_id,owner_account_id,school_dir,student_id,
                student_json,desired,state,created_at,updated_at) VALUES(?,?,?,?,?,?,1,'syncing',?,?)""",
                       (attempt.id, attempt.account, attempt.account, str(attempt.folder / "school"),
                        selected["id"], json.dumps(selected, ensure_ascii=False), now, now))
        attempt.student = selected
        attempt.state = "complete"
        attempt.url = attempt.qr_image = None

    def _send(self, attempt: _Login, event: dict):
        try:
            attempt.process.stdin.write(json.dumps(event) + "\n")
            attempt.process.stdin.flush()
        except (OSError, ValueError, BrokenPipeError):
            self._end_login(attempt, "error", "login_failed")
            raise MeshError(_PUBLIC_ERROR["login_failed"], "login_failed", 409) from None

    def submit_code(self, account_id: str, code: str) -> dict:
        account = self._account(account_id)
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{4}", code.strip()):
            raise MeshError("Введите последние 4 цифры номера проверочного звонка.")
        with self._guard:
            self.status(account)
            attempt = self._logins.get(account)
            if not attempt or attempt.state != "needs_code":
                raise MeshError("Код сейчас не ожидается.", "no_pending_code", 409)
            attempt.code_attempts += 1
            if attempt.code_attempts > 5:
                self._end_login(attempt, "error", "login_failed")
                raise MeshError("Попытки подтверждения исчерпаны. Начните вход заново.", "too_many_codes", 429)
            self._send(attempt, {"action": "code", "code": code.strip()})
            attempt.state = "waiting"
        return self.status(account)

    def select_student(self, account_id: str, student_id: int) -> dict:
        account = self._account(account_id)
        try:
            sid = int(student_id)
        except (ValueError, TypeError):
            raise MeshError("Выберите ученика.") from None
        with self._guard:
            self.status(account)
            attempt = self._logins.get(account)
            if not attempt or attempt.state != "select_student":
                raise MeshError("Сначала подтвердите вход в МЭШ.", "no_pending_login", 409)
            if sid not in {s["id"] for s in attempt.students}:
                raise MeshError("Ученик отсутствует в подтверждённом профиле.", "invalid_student", 403)
            attempt.state = "selecting"
            self._send(attempt, {"action": "select", "student_id": sid})
        return self.status(account)

    def _end_login(self, attempt: _Login, state: str, error: str | None = None):
        if attempt.state not in _LOGIN_STATES:
            return
        attempt.state, attempt.error = state, error
        attempt.url = attempt.qr_image = None
        self._terminate(attempt.process)
        attempt.log.close()
        # An uncommitted provider session is never retained after cancellation.
        if attempt.folder.is_dir() and not attempt.folder.is_symlink():
            shutil.rmtree(attempt.folder)
        with self._db() as db:
            db.execute("DELETE FROM connection_routes WHERE connection_id=?", (attempt.id,))

    def cancel_login(self, account_id: str) -> dict:
        account = self._account(account_id)
        with self._guard:
            attempt = self._logins.get(account)
            if attempt:
                self._end_login(attempt, "cancelled")
        return self.status(account)

    def disable(self, account_id: str) -> dict:
        account = self._account(account_id)
        with self._guard:
            self.cancel_login(account)
            row = self._connection(account)
            if row:
                if not row["legacy"]:
                    self._stop_worker(row["id"])
                with self._db() as db:
                    db.execute("UPDATE connections SET desired=0,state='disabled',error=NULL,updated_at=? WHERE id=?",
                               (time.time(), row["id"]))
        return self.status(account)

    def delete(self, account_id: str) -> dict:
        account = self._account(account_id)
        with self._guard:
            self.disable(account)
            with self._db() as db:
                rows = db.execute("SELECT * FROM connections WHERE owner_account_id=?", (account,)).fetchall()
                db.execute("DELETE FROM connections WHERE owner_account_id=?", (account,))
                db.executemany("DELETE FROM connection_routes WHERE connection_id=?", [(row["id"],) for row in rows])
            for row in rows:
                if not row["legacy"]:
                    self._stop_worker(row["id"])
                    folder = self._folder(row["id"])
                    if folder.is_dir():
                        shutil.rmtree(folder)
            self._logins.pop(account, None)
        return self.status(account)


def main():
    parser = argparse.ArgumentParser(description="Supervise account MESH connections (normally embedded in app_server)")
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--parser-dir", default=str(Path(__file__).resolve().parent))
    args = parser.parse_args()
    manager = MeshManager(args.state_dir, args.parser_dir)
    manager.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        manager.stop()


if __name__ == "__main__":
    main()
