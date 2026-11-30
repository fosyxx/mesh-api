"""Private session storage shared by the daemon, CLI and account login worker.

New account workers require ``MESH_SESSION_ENCRYPTED=1`` and a Fernet
``ACCOUNTS_KEY``. Legacy standalone sessions remain readable as plaintext only
when encryption is explicitly disabled. No downgrade from ciphertext is allowed.
"""
from __future__ import annotations

import json
import base64
import errno
import hashlib
import os
import stat
import tempfile
from pathlib import Path
from typing import Any, Iterable

_MAGIC_V1 = b"MESH-SESSION-FERNET-1\n"
_MAGIC_V2 = b"MESH-SESSION-FERNET-2\n"
PreviousKeys = Iterable[str | bytes] | str | bytes | None


class SessionStorageError(RuntimeError):
    """A session cannot be safely read or persisted (never contains secrets)."""


class SessionBusy(SessionStorageError):
    """Another process already owns this session's token rotation."""


def _lock_owner(fd: int) -> int | None:
    """Find a live flock owner by device/inode, never by the lock file's text."""
    target = os.fstat(fd)
    try:
        with open("/proc/locks", encoding="ascii") as locks:
            for line in locks:
                fields = line.split()
                if len(fields) < 8 or fields[1] != "FLOCK":
                    continue
                major, minor, inode = fields[5].split(":")
                if (int(major, 16), int(minor, 16), int(inode)) == (
                    os.major(target.st_dev), os.minor(target.st_dev), target.st_ino,
                ):
                    pid = int(fields[4])
                    return pid if pid > 0 else None
    except (OSError, ValueError):
        pass
    return None


def encrypted_mode(value: bool | None = None) -> bool:
    if value is not None:
        return bool(value)
    return (os.getenv("MESH_SESSION_ENCRYPTED") or "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _validated_key(value: str | bytes) -> tuple[bytes, bytes]:
    """Return encoded and decoded key bytes; errors never include key values."""
    try:
        encoded = value.encode("ascii") if isinstance(value, str) else value
        if not isinstance(encoded, bytes):
            raise ValueError("invalid key type")
        decoded = base64.b64decode(encoded, altchars=b"-_", validate=True)
        if len(decoded) != 32:
            raise ValueError("invalid key size")
        return encoded, decoded
    except (TypeError, ValueError, UnicodeError) as exc:
        raise SessionStorageError("Неверный формат ключа сессии (требуется Fernet key)") from exc


def _previous_keys(value: PreviousKeys) -> list[str | bytes]:
    if value is None:
        value = os.getenv("ACCOUNTS_PREVIOUS_KEYS", "")
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except UnicodeError as exc:
            raise SessionStorageError("Неверный формат предыдущих ключей сессии") from exc
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    try:
        return list(value)
    except TypeError as exc:
        raise SessionStorageError("Неверный формат предыдущих ключей сессии") from exc


def _ciphers(key: str | bytes | None = None, *, previous_keys: PreviousKeys = None):
    try:
        from cryptography.fernet import Fernet, MultiFernet
    except ImportError as exc:
        raise SessionStorageError("Для защищённой сессии установите cryptography") from exc
    key = key if key is not None else os.getenv("ACCOUNTS_KEY")
    if not key:
        raise SessionStorageError("Для подключения МЭШ требуется ACCOUNTS_KEY")
    primary, _ = _validated_key(key)
    keys = [primary]
    # Validate every configured key even on writes; silently skipping a bad
    # recovery key could leave older sessions unreadable during a rotation.
    for previous in _previous_keys(previous_keys):
        encoded, _ = _validated_key(previous)
        if encoded not in keys:
            keys.append(encoded)
    ciphers = [Fernet(encoded) for encoded in keys]
    return ciphers[0], MultiFernet(ciphers), hashlib.sha256(primary).hexdigest()[:12]


def validate_key(key: str | bytes | None = None, *, previous_keys: PreviousKeys = None) -> None:
    """Fail before authorizing a new session if the encryption key is unusable."""
    _ciphers(key, previous_keys=previous_keys)


def session_key_id(key: str | bytes | None = None, *, previous_keys: PreviousKeys = None) -> str:
    """Nonsecret identifier: SHA-256 of the encoded primary key, 12 hex digits."""
    return _ciphers(key, previous_keys=previous_keys)[2]


key_id = session_key_id


def read_session(
    path: str | os.PathLike,
    *,
    encrypted: bool | None = None,
    key: str | bytes | None = None,
    previous_keys: PreviousKeys = None,
) -> dict[str, Any]:
    path = Path(path)
    use_encryption = encrypted_mode(encrypted)
    cipher = _ciphers(key, previous_keys=previous_keys)[1] if use_encryption else None
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return {}
    if use_encryption:
        if payload.startswith(_MAGIC_V2):
            envelope = payload[len(_MAGIC_V2):].split(b"\n", 1)
            if len(envelope) != 2 or len(envelope[0]) != 12 or any(c not in b"0123456789abcdef" for c in envelope[0]):
                raise SessionStorageError("Повреждён заголовок защищённой сессии МЭШ")
            payload = envelope[1]
        elif payload.startswith(_MAGIC_V1):
            payload = payload[len(_MAGIC_V1):]
        else:
            raise SessionStorageError("Ожидалась зашифрованная сессия МЭШ")
        try:
            # The public key id is informational, never an authorization
            # selector. Authenticated decryption must succeed with a real key.
            payload = cipher.decrypt(payload)
        except Exception as exc:
            raise SessionStorageError("Не удалось расшифровать сессию МЭШ") from exc
    elif payload.startswith((_MAGIC_V1, _MAGIC_V2)):
        raise SessionStorageError("Сессия зашифрована; включите MESH_SESSION_ENCRYPTED")
    try:
        data = json.loads(payload)
    except (ValueError, UnicodeError) as exc:
        raise SessionStorageError("Повреждён файл сессии МЭШ") from exc
    if not isinstance(data, dict):
        raise SessionStorageError("Неверная структура сессии МЭШ")
    return data


def write_session(
    path: str | os.PathLike,
    data: dict[str, Any],
    *,
    encrypted: bool | None = None,
    key: str | bytes | None = None,
    previous_keys: PreviousKeys = None,
) -> Path:
    """Encrypt before writing; atomically replace a 0600 file, with no fallback."""
    path = Path(path)
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if encrypted_mode(encrypted):
        primary, _, identifier = _ciphers(key, previous_keys=previous_keys)
        payload = _MAGIC_V2 + identifier.encode("ascii") + b"\n" + primary.encrypt(payload)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        # Persist the directory entry as well as the token payload.
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    return path


class SessionLock:
    """Lifetime exclusive ownership of a session, compatible with daemon locks.

    The lock file is deliberately never unlinked: replacing it would let another
    process lock a different inode while the original owner is still running.
    """

    def __init__(self, session_path: str | os.PathLike) -> None:
        session_path = Path(session_path)
        self.path = session_path.with_name(session_path.name + ".lock")
        self._fd: int | None = None

    def acquire(self) -> "SessionLock":
        if self._fd is not None:
            return self
        try:
            import fcntl
        except ImportError as exc:
            raise SessionStorageError("Для блокировки сессии требуется ОС с flock") from exc
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(
            self.path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise SessionStorageError("Неверный файл блокировки сессии")
            os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                path = self.path.absolute()
                if exc.errno not in {errno.EAGAIN, errno.EACCES}:
                    raise SessionStorageError(
                        f"Не удалось заблокировать сессию МЭШ: {path} (errno={exc.errno})"
                    ) from exc
                owner = _lock_owner(fd)
                detail = f"; PID {owner}" if owner is not None else "; PID владельца не определён"
                raise SessionBusy(f"Сессия МЭШ занята другим процессом: {path}{detail}") from exc
            os.ftruncate(fd, 0)
            os.write(fd, f"pid {os.getpid()}\n".encode("ascii"))
            self._fd = fd
            fd = -1
        finally:
            if fd >= 0:
                os.close(fd)
        return self

    def release(self) -> None:
        if self._fd is not None:
            fd, self._fd = self._fd, None
            os.close(fd)  # flock is released even on process death.

    def __enter__(self) -> "SessionLock":
        return self.acquire()

    def __exit__(self, *exc: Any) -> None:
        self.release()

    def __del__(self) -> None:
        self.release()
