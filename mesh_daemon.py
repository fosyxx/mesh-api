"""mesh_daemon.py — автономный демон для МЭШ.

При запуске демон СРАЗУ забирает свежие данные (ДЗ, расписание, оценки) и
только после этого переходит к работе по расписанию:
  * ДЗ — каждый час (в активные часы)
  * Расписание уроков — раз в день (в указанное время)
  * Оценки — раз в день (в указанное время)

Результаты сохраняются в JSON-файлы (кэш), которые отдаёт HTTP API.
Клиент (.apk / браузер) читает кэш мгновенно, без ожидания МЭШ.

Запуск:
    python mesh_daemon.py            # демон: стартовая синхронизация + расписание
    MESH_ONCE=1 python mesh_daemon.py  # только забрать данные один раз и выйти

Переменные окружения (все опциональны, кроме MESH_AUPD_TOKEN):
    MESH_AUPD_TOKEN            — токен (обязателен, если нет файла сессии)
    MESH_AUPD_REFRESH_TOKEN    — refresh-токен (опционально)
    MESH_STUDENT_ID            — ID ученика (опционально)
    MESH_SESSION_FILE          — файл сессии (по умолчанию ~/.mesh_session.json)
    MESH_CACHE_DIR             — каталог кэша (по умолчанию ./mesh_cache)
    MESH_LOG_FILE              — файл лога (по умолчанию ./mesh.log)
    MESH_PORT                  — порт HTTP API (по умолчанию 8000)
    MESH_BIND_HOST             — адрес прослушивания (по умолчанию 127.0.0.1)
    MESH_HTTP                  — 0: не поднимать HTTP API (данные только в файлах кэша)
    MESH_ATTACHMENTS           — 0: не скачивать вложения ДЗ (по умолчанию скачиваются)
    MESH_ATTACH_DIR            — куда класть вложения (по умолчанию <папка бота или кэша>/attachments)
    MESH_PORT_STRICT           — 1: при занятом порте не искать запасной, а завершиться
    MESH_TOKEN_WARN_DAYS       — за сколько дней предупреждать о конце refresh-токена (по умолчанию 3)
    MESH_TZ                    — часовой пояс расписания (по умолчанию Europe/Moscow)
    MESH_HOMEWORK_INTERVAL_MIN — интервал ДЗ в минутах (по умолчанию 60)
    MESH_LESSONS_HOUR          — час обновления расписания (по умолчанию 6)
    MESH_MARKS_HOUR            — час обновления оценок (по умолчанию 18)
    MESH_ACTIVE_START          — начало активных часов для ДЗ (по умолчанию 7)
    MESH_ACTIVE_END            — конец активных часов для ДЗ (по умолчанию 22)
    MESH_HOMEWORK_DAYS         — на сколько дней вперёд ДЗ (по умолчанию 14)
    MESH_LESSONS_DAYS          — на сколько дней вперёд расписание (по умолчанию 7)
    MESH_MARKS_DAYS            — на сколько дней назад оценки (по умолчанию 30)
    MESH_RETRY_DELAY_SEC       — пауза между повторами задачи (по умолчанию 60)
    MESH_PROXY                 — прокси для запросов к МЭШ (напр. http://user:pass@host:port)
    MESH_TRUST_ENV             — 1: использовать HTTPS_PROXY/NO_PROXY из окружения
    MESH_STARTUP_CHECK         — 0: отключить проверку связи при старте
    MESH_ONCE                  — 1: забрать данные один раз и выйти (для cron)
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import signal
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Awaitable, Callable

from mesh_worker_lifecycle import bind_to_parent
bind_to_parent()

from mesh_attachments import attachments_status, export_app_index
from mesh_session import SessionLock, SessionBusy, SessionStorageError, read_session
from mesh_client import (
    MeshClient,
    env_tokens,
    error_hint,
    install_secret_filter,
    is_proxy_config_error,
    jwt_times,
    load_dotenv,
)

# ---------- загрузка .env ----------
load_dotenv()  # общий загрузчик из mesh_client: тот же .env видит и CLI, и доктор

# ---------- конфиг ----------
CACHE_DIR = Path(os.getenv("MESH_CACHE_DIR", "./mesh_cache"))
BOT_DIR = os.getenv("MESH_BOT_DIR")  # папка бота для копирования кэша
_bot_dir_error: OSError | None = None
if BOT_DIR:
    BOT_DIR = Path(BOT_DIR)
    try:
        BOT_DIR.mkdir(parents=True, exist_ok=True)
    except OSError as _exc:  # не роняем демон: объясним в main()
        _bot_dir_error = _exc
# Вложения ДЗ: homework.json и attachments/ лежат рядом — там, откуда их читает бот
ATTACH_ENABLED = (os.getenv("MESH_ATTACHMENTS", "1") or "1").strip().lower() not in {
    "0", "false", "no", "off",
}
ATTACH_DIR = Path(os.getenv("MESH_ATTACH_DIR") or ((BOT_DIR or CACHE_DIR) / "attachments"))
# в разовом режиме (MESH_ONCE=1) вложения докачиваются синхронно, но не дольше этого времени
ATTACH_RUN_LIMIT_SEC = float(os.getenv("MESH_ATTACH_RUN_LIMIT_SEC") or 600)
LOG_FILE = os.getenv("MESH_LOG_FILE", "./mesh.log")
# MESH_PORT имеет приоритет над общим PORT (в PORT часто прописывают порт
# самого приложения/бота — из-за этого демон молча уезжал на чужой порт)
_port_raw = (os.getenv("MESH_PORT") or os.getenv("PORT") or "8000").strip()
try:
    PORT = int(_port_raw)
except ValueError:
    raise SystemExit(
        f"Неверный порт MESH_PORT={_port_raw!r}: ожидается число, например MESH_PORT=8000"
    ) from None
BIND_HOST = os.getenv("MESH_BIND_HOST", "127.0.0.1")
HTTP_PORT = PORT  # реальный порт HTTP API: при занятом PORT демон берёт запасной
# MESH_HTTP=0 — не поднимать HTTP API вообще (если бот читает файлы кэша, порт не нужен)
HTTP_ENABLED = (os.getenv("MESH_HTTP", "1") or "1").strip().lower() not in {
    "0", "false", "no", "off",
}
# MESH_PORT_STRICT=1 — если порт занят, не искать запасной, а завершиться с ошибкой
PORT_STRICT = (os.getenv("MESH_PORT_STRICT", "0") or "0").strip().lower() in {
    "1", "true", "yes", "on",
}
SESSION_FILE = Path(os.getenv("MESH_SESSION_FILE", str(Path.home() / ".mesh_session.json")))
LOCK_FILE = SESSION_FILE.with_name(SESSION_FILE.name + ".lock")
TIMEZONE = os.getenv("MESH_TZ", "Europe/Moscow")
REQUEST_TIMEOUT = float(os.getenv("MESH_REQUEST_TIMEOUT", "30"))

HOMEWORK_INTERVAL_MIN = int(os.getenv("MESH_HOMEWORK_INTERVAL_MIN", "60"))
LESSONS_HOUR = int(os.getenv("MESH_LESSONS_HOUR", "6"))
MARKS_HOUR = int(os.getenv("MESH_MARKS_HOUR", "18"))
ACTIVE_START = int(os.getenv("MESH_ACTIVE_START", "7"))
ACTIVE_END = int(os.getenv("MESH_ACTIVE_END", "22"))
JITTER_MIN = int(os.getenv("MESH_JITTER_MIN", "15"))

HOMEWORK_DAYS = int(os.getenv("MESH_HOMEWORK_DAYS", "14"))
LESSONS_DAYS = int(os.getenv("MESH_LESSONS_DAYS", "7"))
MARKS_DAYS = int(os.getenv("MESH_MARKS_DAYS", "30"))

RETRY_DELAY_SEC = int(os.getenv("MESH_RETRY_DELAY_SEC", "60"))
STARTUP_CHECK = (os.getenv("MESH_STARTUP_CHECK", "1") or "1").strip().lower() in {
    "1", "true", "yes", "on",
}
# MESH_ONCE=1 — забрать данные один раз и выйти (удобно для cron/проверки)
RUN_ONCE = (os.getenv("MESH_ONCE", "0") or "0").strip().lower() in {
    "1", "true", "yes", "on",
}

# токены из .env/окружения — очищенные от артефактов копирования («Bearer …», «aupd_token=…»,
# целая строка Cookie, кавычки, «;»); пустые значения превращаются в None
TOKEN, REFRESH_TOKEN = env_tokens()
# пауза запросов после отказа токена: не долбим МЭШ каждую минуту, пока токен не заменят
AUTH_RETRY_MIN = int(os.getenv("MESH_AUTH_RETRY_MIN") or 15)
# за сколько дней до конца refresh-токена предупредить, что пора сделать qr-login
TOKEN_WARN_DAYS = float(os.getenv("MESH_TOKEN_WARN_DAYS") or 3)
STUDENT_ID = os.getenv("MESH_STUDENT_ID")
if STUDENT_ID is not None:
    try:
        STUDENT_ID = int(STUDENT_ID)
    except ValueError:
        STUDENT_ID = None


def _tzinfo():
    """Часовой пояс расписания (по умолчанию московское время)."""
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(TIMEZONE)
    except Exception:  # noqa: BLE001 - нет tzdata или неверная зона
        return None


TZ = _tzinfo()


def _now() -> datetime:
    return datetime.now(TZ) if TZ is not None else datetime.now()


def _parse_dt(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None and TZ is not None:
        dt = dt.replace(tzinfo=TZ)
    return dt


def _session_tokens() -> tuple[str | None, str | None]:
    """Прочитать токены из файла сессии."""
    try:
        data = read_session(SESSION_FILE)
    except (OSError, SessionStorageError):
        return None, None
    return data.get("aupd_token"), data.get("aupd_refresh_token")


# ---------- логирование ----------
# Проблемы с правами не должны ронять демон сырым traceback на импорте (типичный случай: файлы
# кэша и лога создал root, а работать должен другой пользователь) — запоминаем и объясняем в main().
_startup_problems: list[str] = []
if _bot_dir_error is not None:
    _startup_problems.append(f"папка бота {BOT_DIR}: {_bot_dir_error}")
try:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
except OSError as _exc:
    _startup_problems.append(f"каталог кэша {CACHE_DIR}: {_exc}")
_log_handlers: list[logging.Handler] = [logging.StreamHandler()]
try:
    _log_handlers.insert(0, logging.FileHandler(LOG_FILE, encoding="utf-8"))
except OSError as _exc:
    _startup_problems.append(f"лог-файл {LOG_FILE}: {_exc} — пишу только в консоль/journald")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=_log_handlers,
)
install_secret_filter()  # токены и пароль прокси не должны попадать в mesh.log и journald
log = logging.getLogger("mesh_daemon")

# ---------- состояние ----------
META_FILE = CACHE_DIR / "meta.json"
_last: dict[str, datetime | None] = {
    "homework": None,
    "lessons": None,
    "marks": None,
    "date_marks": None,
}
_offsets: dict[str, Any] = {"lessons": 0, "marks": 0, "date": None}
# Время последней попытки по каждой задаче (чтобы не долбить API при ошибках)
_last_attempt: dict[str, datetime] = {}


def _load_meta() -> None:
    global _last, _offsets
    if META_FILE.exists():
        try:
            data = json.loads(META_FILE.read_text(encoding="utf-8"))
            for k in _last:
                v = data.get(k)
                if v:
                    _last[k] = _parse_dt(v)
            if "offsets" in data:
                _offsets.update(data["offsets"])
        except Exception as e:
            log.warning("Не удалось прочитать meta.json: %s", e)


def _save_meta() -> None:
    try:
        data = {k: (v.isoformat() if v else None) for k, v in _last.items()}
        data["offsets"] = _offsets
        text = json.dumps(data, ensure_ascii=False, indent=2)
        _atomic_write_text(META_FILE, text)
        if BOT_DIR and BOT_DIR.resolve() != CACHE_DIR.resolve():
            _atomic_write_text(BOT_DIR / "meta.json", text)
    except Exception as e:
        log.warning("Не удалось записать meta.json: %s", e)


def _atomic_write_text(path: Path, text: str) -> None:
    """Запись через временный файл + os.replace: бот, читающий файл в этот момент, увидит либо
    старую версию, либо новую целиком — но не недописанный JSON."""
    tmp = path.with_name(path.name + ".tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _save_cache(name: str, data: Any) -> None:
    path = CACHE_DIR / name
    text = json.dumps(data, ensure_ascii=False, indent=2)
    _atomic_write_text(path, text)
    log.info("Кэш обновлён: %s (%s)", name, path)
    if BOT_DIR:
        try:
            _atomic_write_text(BOT_DIR / name, text)
            log.info("Кэш скопирован в папку бота: %s", BOT_DIR / name)
        except Exception as e:
            log.warning("Не удалось скопировать кэш в папку бота: %s", e)


def _save_worker_status(state: str, error: str | None = None) -> None:
    """Machine-readable, secret-free state consumed by the account supervisor."""
    if state == "active" and globals().get("_auth_block", {}).get("until"):
        state, error = "needs_reauth", "auth_rejected"
    data = {"state": state, "error": error, "at": time.time(),
            "last_update": {k: v.isoformat() if v else None for k, v in _last.items()}}
    text = json.dumps(data, ensure_ascii=False)
    for directory in {CACHE_DIR, BOT_DIR} - {None}:
        try:
            _atomic_write_text(directory / "worker_status.json", text)
        except OSError:
            log.error("Не удалось сохранить состояние МЭШ")


def _export_attachments(homework: Any) -> None:
    try:
        export_app_index(homework, ATTACH_DIR, school_dir=BOT_DIR or CACHE_DIR)
    except OSError:
        log.warning("Не удалось экспортировать индекс вложений приложения")


def _read_cache(name: str) -> Any | None:
    path = CACHE_DIR / name
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        log.warning("Ошибка чтения кэша %s: %s", name, e)
        return None


# ---------- клиент ----------
_client: MeshClient | None = None
_client_lock = asyncio.Lock()
_client_source = "env"
_SOURCE_NAMES = {"env": ".env/окружения", "session": "файла сессии"}


def _tokens_from(source: str) -> tuple[str | None, str | None]:
    """Пара (access, refresh) из .env/окружения ('env') или из файла сессии ('session')."""
    if source == "session":
        access, refresh = _session_tokens()
        return access, refresh or ""  # "" — чтобы не подмешивать refresh из окружения
    return TOKEN, REFRESH_TOKEN


def _token_stamp(token: str | None) -> float:
    """Метка свежести токена: exp (или iat) из JWT, 0 — если это не JWT."""
    iat, exp = jwt_times(token)
    return exp or iat or 0.0


def _pick_source() -> str:
    """Откуда брать токены: .env или файл сессии — тот, где токен свежее.

    Файл сессии пишет сам клиент при каждом обновлении/QR-входе, поэтому после
    `qr-login` или автообновления в нём токены новее, чем устаревшие строки в .env.
    Если свежее у .env (вы вставили новый токен) — берём его. Если сравнить нельзя
    (токен не JWT) — предпочитаем файл сессии.
    """
    session_token, _ = _session_tokens()
    if not session_token:
        return "env"
    if not TOKEN or session_token == TOKEN:
        return "session" if not TOKEN else "env"
    return "env" if _token_stamp(TOKEN) > _token_stamp(session_token) else "session"


async def _get_client(source: str | None = None) -> MeshClient:
    async with _client_lock:
        return await _make_client(source)


async def _make_client(source: str | None = None) -> MeshClient:
    """Единый клиент на весь демон.

    Клиент переиспользуется, чтобы обновлённый (ротированный) токен не терялся
    между задачами: refresh_session() обновляет токены внутри клиента и пишет их
    в файл сессии, но переменные окружения остаются прежними.
    """
    global _client, _client_source
    if _client is not None:
        return _client

    source = source or _pick_source()
    token, refresh = _tokens_from(source)
    client = MeshClient(
        aupd_token=token,
        aupd_refresh_token=refresh,
        student_id=STUDENT_ID,
        session_file=SESSION_FILE,
        timeout=REQUEST_TIMEOUT,
        session_lock_held=True,
    )
    await client.connect()
    if not client.has_token:
        raise RuntimeError(
            "Не найден aupd_token. Задайте MESH_AUPD_TOKEN в .env или выполните "
            "python3 mesh_client.py qr-login"
        )
    _client, _client_source = client, source
    log.info("Токены взяты из %s", _SOURCE_NAMES[source])
    _note_tokens(client)
    return _client


async def _reset_client() -> None:
    global _client
    task = globals().get("_attach_task")
    if task is not None and not task.done() and task is not asyncio.current_task():
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    async with _client_lock:
        if _client is not None:
            try:
                await _client.close()
            except Exception:  # noqa: BLE001
                pass
            _client = None


def _is_auth_error(exc: BaseException) -> bool:
    from mosdiary import exceptions as mex

    if isinstance(exc, (mex.TokenExpired, mex.AuthenticationRequiredException)):
        return True
    return isinstance(exc, mex.APIHTTPException) and getattr(exc, "status_code", None) == 401


# ---------- задачи ----------
# Блокировки не дают одной и той же задаче выполняться дважды одновременно
# (например, первичное наполнение кэша и планировщик).
_job_locks: dict[str, asyncio.Lock] = {
    "homework": asyncio.Lock(),
    "lessons": asyncio.Lock(),
    "marks": asyncio.Lock(),
}


# ---------- права на файлы и пользователь ----------
def _current_user() -> str:
    try:
        import getpass

        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return "пользователь_демона"


def _file_access_problems() -> list[str]:
    """Что мешает демону писать кэш (обычно — файлы, созданные от root)."""
    problems: list[str] = []
    if CACHE_DIR.exists() and not os.access(CACHE_DIR, os.W_OK | os.X_OK):
        problems.append(f"нет прав на запись в каталог кэша {CACHE_DIR}")
    else:
        try:
            locked = [
                f.name
                for f in CACHE_DIR.iterdir()
                if f.is_file() and not os.access(f, os.W_OK)
            ]
        except OSError:
            locked = []
        if locked:
            problems.append(
                f"в каталоге кэша {CACHE_DIR} есть файлы без права записи: "
                + ", ".join(sorted(locked)[:4])
            )
    return problems


def _run_as_warning() -> str | None:
    """Предупреждение, если демон запущен от root, а проект принадлежит другому пользователю."""
    try:
        import pwd

        euid = os.geteuid()
        owner_uid = Path(__file__).resolve().parent.stat().st_uid
    except (ImportError, AttributeError, OSError):
        return None
    if euid != 0 or owner_uid == 0:
        return None
    try:
        owner = pwd.getpwuid(owner_uid).pw_name
    except KeyError:
        owner = str(owner_uid)
    return (
        f"Демон запущен от root, а проект принадлежит пользователю {owner}. Здесь HOME={Path.home()}, "
        f"поэтому файл сессии — {SESSION_FILE}, а не тот, что у сервиса от {owner}; файлы кэша, лога "
        f"и сессии, созданные от root, потом станут недоступны для {owner}. Запускайте от него "
        f"(в systemd — User={owner}): sudo -u {owner} python3 mesh_daemon.py"
    )


# ---------- сроки токенов ----------
_tokens_seen: dict[str, Any] = {"access": None}
_expiry_warned_at: datetime | None = None


def _human_span(seconds: float) -> str:
    seconds = abs(int(seconds))
    if seconds < 90:
        return f"{seconds} с"
    minutes = seconds // 60
    if minutes < 120:
        return f"{minutes} мин"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} ч"
    return f"{hours // 24} дн"


def _fromtimestamp(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, TZ) if TZ is not None else datetime.fromtimestamp(ts)


def _describe_expiry(token: str | None) -> str:
    """Срок действия токена по полю exp (если токен — JWT)."""
    if not token:
        return "отсутствует"
    _iat, exp = jwt_times(token)
    if exp is None:
        return "срок неизвестен (токен не JWT)"
    left = exp - time.time()
    tail = f"истёк {_human_span(left)} назад" if left <= 0 else f"ещё {_human_span(left)}"
    return f"до {_fromtimestamp(exp):%d.%m %H:%M} ({tail})"


def _note_tokens(client: MeshClient) -> None:
    """Записать в лог сроки токенов, когда они появились или сменились (после refresh)."""
    access = client.aupd_token
    if not access or access == _tokens_seen["access"]:
        return
    refreshed = _tokens_seen["access"] is not None
    _tokens_seen["access"] = access
    refresh = client.aupd_refresh_token
    log.info(
        "Токены %s: access %s; refresh %s",
        "обновлены" if refreshed else f"(из {_SOURCE_NAMES.get(_client_source, '?')})",
        _describe_expiry(access),
        _describe_expiry(refresh) if refresh else "отсутствует — автообновление невозможно",
    )


def _warn_if_refresh_expiring() -> None:
    """Заранее предупредить, что refresh-токен скоро перестанет действовать (не чаще раза в 12 ч).

    Порог — меньшее из MESH_TOKEN_WARN_DAYS и четверти полного срока токена: так у токена с
    коротким сроком, который демон продлевает при каждом обновлении, не бывает ложных тревог.
    """
    global _expiry_warned_at
    client = _client
    if client is None or not client.aupd_refresh_token:
        return
    iat, exp = jwt_times(client.aupd_refresh_token)
    if exp is None:
        return
    threshold = TOKEN_WARN_DAYS * 86400
    if iat is not None and exp > iat:
        threshold = min(threshold, 0.25 * (exp - iat))
    left = exp - time.time()
    if left >= threshold:
        return
    now = _now()
    if _expiry_warned_at is not None and (now - _expiry_warned_at).total_seconds() < 12 * 3600:
        return
    _expiry_warned_at = now
    if left <= 0:
        log.warning(
            "Refresh-токен уже истёк (%s) — обновить сессию автоматически нельзя. "
            "Войдите заново: python3 mesh_client.py qr-login", _describe_expiry(client.aupd_refresh_token),
        )
    else:
        log.warning(
            "Refresh-токен действует ещё %s — выполните python3 mesh_client.py qr-login "
            "заранее, чтобы данные не перестали обновляться", _human_span(left),
        )


def _tokens_status() -> dict[str, Any]:
    """Сведения о токенах для /status — только сроки, без самих токенов."""
    client = _client
    if client is None:
        return {"source": None}

    def iso(token: str | None) -> str | None:
        _iat, exp = jwt_times(token)
        return _fromtimestamp(exp).isoformat() if exp else None

    return {
        "source": _client_source,
        "access_expires": iso(client.aupd_token),
        "refresh_present": bool(client.aupd_refresh_token),
        "refresh_expires": iso(client.aupd_refresh_token),
    }


def _session_write_problem() -> str | None:
    """Почему обновлённые токены не удастся сохранить в файл сессии (или None, если всё в порядке)."""
    try:
        if SESSION_FILE.exists():
            if not os.access(SESSION_FILE, os.W_OK):
                return f"нет прав на запись в файл {SESSION_FILE}"
            return None  # файл доступен для записи — клиент запишет хотя бы напрямую
        directory = SESSION_FILE.parent
        while not directory.exists() and directory != directory.parent:
            directory = directory.parent
        if not os.access(directory, os.W_OK | os.X_OK):
            return f"нет прав на запись в каталог {directory}"
    except OSError as exc:
        return str(exc)
    return None


# ---------- пауза после отказа токена ----------
_auth_block: dict[str, Any] = {"until": None, "session": None}


def _block_after_auth_error() -> None:
    """Токен не принят: приостановить запросы, пока его не заменят (или не пройдёт пауза)."""
    until = _now() + timedelta(minutes=AUTH_RETRY_MIN)
    _auth_block["until"] = until
    _auth_block["session"] = _session_tokens()
    _save_worker_status("needs_reauth", "auth_rejected")
    log.error(
        "Токен не принят — запросы к МЭШ приостановлены до %s (потом попробую снова). "
        "Чтобы возобновить сразу: python3 mesh_client.py qr-login — демон заметит новые "
        "токены в файле сессии сам. Проверка токена: python3 mesh_doctor.py",
        until.strftime("%H:%M"),
    )


async def _auth_unblocked() -> bool:
    """True, если можно обращаться к МЭШ (нет паузы после отказа токена)."""
    until = _auth_block["until"]
    if until is None:
        return True
    if _session_tokens() != _auth_block["session"]:
        log.info("Токены в файле сессии изменились (новый вход?) — возобновляю запросы к МЭШ")
    elif _now() < until:
        return False
    else:
        log.info("Пауза после отказа токена закончилась — пробую снова")
    _auth_block["until"] = None
    _auth_block["session"] = None
    await _reset_client()  # заново выбрать самые свежие токены
    return True


async def _fetch(
    name: str,
    action: Callable[[MeshClient], Awaitable[Any]],
    retries: int = 3,
) -> Any:
    """Запрос к API с повторами и автопереподключением по файлу сессии.

    Если токен из окружения отклонён (401), а в файле сессии лежит другой,
    демон переключается на него сразу, не тратя время на повторы.
    """
    client = await _get_client()
    delay = RETRY_DELAY_SEC
    switched = False
    for attempt in range(1, retries + 1):
        try:
            result = await action(client)
            _note_tokens(client)  # если токены обновились по refresh — сроки попадут в лог
            return result
        except Exception as exc:
            if _is_auth_error(exc) and not switched:
                other = "env" if _client_source == "session" else "session"
                # сначала тот же источник (файл сессии мог обновить `mesh_client.py refresh`),
                # потом второй
                for candidate in (_client_source, other):
                    candidate_token, _ = _tokens_from(candidate)
                    if candidate_token and candidate_token != client.aupd_token:
                        if candidate == _client_source:
                            log.warning(
                                "%s: токен отклонён, но %s изменились — перечитываю токены",
                                name, _SOURCE_NAMES[candidate],
                            )
                        else:
                            log.warning(
                                "%s: токен из %s отклонён, пробую токен из %s",
                                name, _SOURCE_NAMES[_client_source], _SOURCE_NAMES[candidate],
                            )
                        await _reset_client()
                        client = await _get_client(candidate)
                        switched = True
                        break
                if switched:
                    continue
            if is_proxy_config_error(exc) or _is_auth_error(exc):
                # 407 / кривой адрес прокси / отказ токена: повтор ничего не изменит, а серия
                # неверных логинов может кончиться блокировкой — нужно исправить настройку.
                # Причину с подсказкой запишет вызывающий код.
                raise
            hint = error_hint(exc)
            log.warning(
                "%s: попытка %d/%d не удалась: %s%s",
                name, attempt, retries, exc, f" — {hint}" if hint else "",
            )
            if attempt < retries:
                await asyncio.sleep(delay)
                delay *= 2
            else:
                raise


async def job_homework() -> None:
    global _last
    async with _job_locks["homework"]:
        log.info("Обновление ДЗ...")
        data = await _fetch("homework", lambda c: c.get_homework(days=HOMEWORK_DAYS))
        _save_cache("homework.json", data)
        _last["homework"] = _now()
        _save_meta()
        _save_worker_status("active")
        log.info("ДЗ обновлено: %d записей", len(data) if isinstance(data, list) else 0)
        _export_attachments(data)
        _kick_attachments(data)  # вложения — фоном: список ДЗ уже у бота, ждать файлы он не должен


def _add_lesson_rooms(days, events):
    def school_time(value):
        try:
            time = datetime.fromisoformat(value)
        except (TypeError, ValueError):
            return ""
        return (time.astimezone(TZ) if time.tzinfo else time).isoformat(timespec="minutes")[:16]

    def key(subject, begin, end):
        return subject, school_time(begin), school_time(end)

    matches = {key(event.get("subject_name"), event.get("start_at"), event.get("finish_at")): event
               for event in events}
    for day in days:
        for lesson in day.get("lessons") or []:
            event = matches.get(key(lesson.get("subject_name"), lesson.get("begin_time"), lesson.get("end_time")), {})
            if event.get("is_cancelled"):
                lesson["is_cancelled"] = True
            room = event.get("room_number") or event.get("room_name")
            if room:
                lesson["room_number"] = room


async def job_lessons() -> None:
    global _last
    async with _job_locks["lessons"]:
        log.info("Обновление расписания...")
        data = await _fetch("lessons", lambda c: c.get_lessons(days=LESSONS_DAYS))
        try:
            events = await _fetch("lesson rooms", lambda c: c.get_schedule_events(
                days=LESSONS_DAYS, source_types=["PLAN", "EC"]), retries=1)
            _add_lesson_rooms(data, events)
        except Exception as exc:  # Keep the timetable usable if this optional provider call fails.
            log.warning("Кабинеты не обновились: %s", type(exc).__name__)
        _save_cache("lessons.json", data)
        _last["lessons"] = _now()
        _save_meta()
        _save_worker_status("active")
        log.info("Расписание обновлено: %d дней", len(data) if isinstance(data, list) else 0)


async def job_marks() -> None:
    global _last
    async with _job_locks["marks"]:
        log.info("Обновление оценок...")
        marks = await _fetch("marks", lambda c: c.get_marks())
        date_marks = await _fetch("date_marks", lambda c: c.get_date_marks(days=MARKS_DAYS))
        _save_cache("marks.json", marks)
        _save_cache("date_marks.json", date_marks)
        _last["marks"] = _now()
        _last["date_marks"] = _now()
        _save_meta()
        _save_worker_status("active")
        log.info(
            "Оценки обновлены: предметов %d, записей за период %d",
            len(marks) if isinstance(marks, list) else 0,
            len(date_marks) if isinstance(date_marks, list) else 0,
        )


async def _maybe_run(name: str, coro, last_key: str, condition: bool) -> None:
    if not condition:
        return
    if not await _auth_unblocked():
        return  # токен не принят — ждём новый токен или конца паузы
    last = _last.get(last_key)
    if last is not None and (_now() - last).total_seconds() < 60:
        return  # защита от двойного запуска
    attempted = _last_attempt.get(last_key)
    if attempted is not None and (_now() - attempted).total_seconds() < RETRY_DELAY_SEC:
        return  # недавно пробовали и не вышло — не стучим в стену
    _last_attempt[last_key] = _now()
    try:
        await coro()
    except Exception as e:
        hint = error_hint(e)
        log.error("Задача %s завершилась с ошибкой: %s%s", name, e, f" — {hint}" if hint else "")
        if _is_auth_error(e):
            _block_after_auth_error()
        else:
            _save_worker_status("error", "sync_failed")


# ---------- вложения ДЗ ----------
_attach_lock = asyncio.Lock()
_attach_task: asyncio.Task | None = None
_attach_state: dict[str, Any] = {"last_run": None, "last_error": None}


def _has_attachments(data: Any) -> bool:
    return isinstance(data, list) and any(
        isinstance(item, dict) and item.get("attachments") for item in data
    )


async def _attachments_job(data: Any, forced: bool) -> None:
    """Скачать вложения: незаметно (паузы и лимиты внутри) и без последствий для основного цикла."""
    async with _attach_lock:
        try:
            if not forced and not (ACTIVE_START <= _now().hour < ACTIVE_END):
                log.debug("Вложения: вне активных часов — отложено до следующего обновления")
                return
            if await _auth_unblocked() is False:
                return  # токен не принят — не стучимся лишний раз
            client = await _get_client()
            await client.download_homework_attachments(data, save_dir=ATTACH_DIR)
            _attach_state.update(last_run=_now().isoformat(), last_error=None)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 — вложения не должны ломать работу демона
            hint = error_hint(exc)
            _attach_state["last_error"] = f"{type(exc).__name__}: {exc}"[:200]
            log.warning("Вложения: не скачаны: %s%s", exc, f" — {hint}" if hint else "")
            if _is_auth_error(exc):
                _block_after_auth_error()
        finally:
            _export_attachments(data)


def _kick_attachments(data: Any) -> None:
    """Запустить скачивание вложений фоновой задачей (если их нет или уже идёт загрузка — ничего)."""
    global _attach_task
    if not ATTACH_ENABLED or not _has_attachments(data):
        return
    if _attach_task is not None and not _attach_task.done():
        return
    _attach_task = asyncio.create_task(_attachments_job(data, forced=RUN_ONCE))


async def _finish_attachments() -> None:
    """Разовый режим: дождаться фоновой загрузки вложений (не дольше ATTACH_RUN_LIMIT_SEC)."""
    task = _attach_task
    if task is None or task.done():
        return
    try:
        await asyncio.wait_for(task, timeout=ATTACH_RUN_LIMIT_SEC)
    except asyncio.TimeoutError:
        log.warning(
            "Вложения: не уложились в %d с — остальное будет докачано при следующем запуске",
            ATTACH_RUN_LIMIT_SEC,
        )


# ---------- планировщик ----------
async def scheduler() -> None:
    log.info("Планировщик запущен")
    while True:
        now = _now()
        hour = now.hour
        _warn_if_refresh_expiring()

        # Случайный offset для разовых задач (генерируется раз в день)
        if _offsets.get("date") != now.date().isoformat():
            _offsets["lessons"] = random.randint(0, 59)
            _offsets["marks"] = random.randint(0, 59)
            _offsets["date"] = now.date().isoformat()
            _save_meta()

        # ДЗ: каждый час в активные часы + случайный jitter
        if ACTIVE_START <= hour < ACTIVE_END:
            last = _last["homework"]
            jitter = random.randint(0, JITTER_MIN * 60)
            interval = HOMEWORK_INTERVAL_MIN * 60 + jitter
            if last is None or (now - last).total_seconds() >= interval:
                await _maybe_run("homework", job_homework, "homework", True)

        # Расписание: раз в день в указанное время + случайный offset минут
        last = _last["lessons"]
        if last is None or last.date() < now.date():
            if hour > LESSONS_HOUR or (hour == LESSONS_HOUR and now.minute >= _offsets["lessons"]):
                await _maybe_run("lessons", job_lessons, "lessons", True)

        # Оценки: раз в день в указанное время + случайный offset минут
        last = _last["marks"]
        if last is None or last.date() < now.date():
            if hour > MARKS_HOUR or (hour == MARKS_HOUR and now.minute >= _offsets["marks"]):
                await _maybe_run("marks", job_marks, "marks", True)

        await asyncio.sleep(60)


# ---------- HTTP API ----------
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="MESH Cache API", version="1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/status")
async def status() -> dict[str, Any]:
    return {
        "last_update": {k: (v.isoformat() if v else None) for k, v in _last.items()},
        "cache_files": [p.name for p in CACHE_DIR.iterdir() if p.is_file()],
        "cache_dir": str(CACHE_DIR),
        "http_port": HTTP_PORT,
        "tokens": _tokens_status(),
        "attachments": {
            "enabled": ATTACH_ENABLED,
            **(attachments_status(ATTACH_DIR) if ATTACH_ENABLED else {}),
            "last_run": _attach_state["last_run"],
            "last_error": _attach_state["last_error"],
        },
        # не None — токен не принят, запросы к МЭШ приостановлены до этого времени
        "auth_blocked_until": (
            _auth_block["until"].isoformat() if _auth_block["until"] else None
        ),
    }


def _serve_cache(name: str) -> Any:
    data = _read_cache(name)
    if data is None:
        raise HTTPException(status_code=404, detail=f"Кэш {name} ещё не готов")
    return data


@app.get("/homework")
async def api_homework() -> Any:
    return _serve_cache("homework.json")


@app.get("/lessons")
async def api_lessons() -> Any:
    return _serve_cache("lessons.json")


@app.get("/marks")
async def api_marks() -> Any:
    return _serve_cache("marks.json")


@app.get("/date-marks")
async def api_date_marks() -> Any:
    return _serve_cache("date_marks.json")


@app.get("/all")
async def api_all() -> dict[str, Any]:
    return {
        "homework": _read_cache("homework.json"),
        "lessons": _read_cache("lessons.json"),
        "marks": _read_cache("marks.json"),
        "date_marks": _read_cache("date_marks.json"),
        "last_update": {k: (v.isoformat() if v else None) for k, v in _last.items()},
    }


# ---------- main ----------
async def _startup_check() -> None:
    """Проверить связь с МЭШ при старте, чтобы ошибка была видна сразу."""
    try:
        client = await _get_client()
        await client.get_base_info()
        log.info("Проверка связи с МЭШ: ок")
    except Exception as e:
        hint = error_hint(e)
        log.error(
            "Проверка связи с МЭШ не удалась: %s%s",
            e, f" — {hint}" if hint else "",
        )


async def _initial_sync() -> None:
    """Стартовая синхронизация.

    Сразу после запуска демон ВСЕГДА пытается забрать свежие данные
    (ДЗ, расписание, оценки) — независимо от того, есть ли уже кэш.
    Только после этого включается работа по расписанию.
    """
    log.info("Стартовая синхронизация: забираю ДЗ, расписание и оценки...")
    jobs = (
        ("ДЗ", job_homework),
        ("расписание", job_lessons),
        ("оценки", job_marks),
    )
    for name, job in jobs:
        try:
            await job()
        except Exception as e:
            hint = error_hint(e)
            log.error(
                "Стартовая синхронизация (%s) не удалась: %s%s",
                name, e, f" — {hint}" if hint else "",
            )
            if is_proxy_config_error(e):
                log.error(
                    "Ошибка настройки прокси (MESH_PROXY) — остальные запросы стартовой "
                    "синхронизации пропускаю, они упадут так же"
                )
                break
            if _is_auth_error(e):
                log.error(
                    "Токен не принят — остальные запросы стартовой синхронизации пропускаю, "
                    "они упадут так же"
                )
                _block_after_auth_error()
                break
            _save_worker_status("error", "sync_failed")
            await asyncio.sleep(1)
    files = ", ".join(
        f"{p.name} ({p.stat().st_size} Б)"
        for p in sorted(CACHE_DIR.glob("*.json"))
        if p.is_file()
    )
    log.info("Стартовая синхронизация завершена. Файлы кэша: %s", files or "нет")
    log.info("Перехожу к работе по расписанию")


def _port_error(host: str, port: int) -> str | None:
    """None — порт свободен; 'busy' — занят; 'denied' — нет прав (порты ниже 1024)."""
    import errno
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
        except OSError as exc:
            return "denied" if exc.errno == errno.EACCES else "busy"
    return None


def _free_port(host: str, avoid: tuple[int, ...] = ()) -> int:
    """Подобрать свободный порт для подсказки (не из `avoid`)."""
    import socket

    for candidate in (8001, 8081, 8090, 8765, 9000, 18000, 18080):
        if candidate not in avoid and _port_error(host, candidate) is None:
            return candidate
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _port_owner(port: int) -> str | None:
    """Кто слушает порт, по `ss` (без root виден только свой процесс) — для сообщения об ошибке."""
    import re
    import shutil
    import subprocess

    if not shutil.which("ss"):
        return None
    try:
        out = subprocess.run(
            ["ss", "-ltnp", f"sport = :{port}"], capture_output=True, text=True, timeout=3
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r'users:\(\("([^"]+)",pid=(\d+)', out)
    return f"{match.group(1)} (pid {match.group(2)})" if match else None


def _is_mesh_daemon(port: int) -> bool:
    """Отвечает ли на порту демон МЭШ (по /status) — например, прежний запуск."""
    import urllib.request

    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # мимо прокси
        with opener.open(f"http://127.0.0.1:{port}/status", timeout=1.5) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return False
    return isinstance(data, dict) and "last_update" in data and "cache_dir" in data


def _busy_reason(port: int, problem: str) -> str:
    """Почему порт не удалось занять (кто его держит)."""
    if problem == "denied":
        return f"Нет прав слушать порт {port} (порты ниже 1024 — только для root)"
    if _is_mesh_daemon(port):
        return f"Порт {port} занят другим демоном МЭШ"
    owner = _port_owner(port)
    return f"Порт {port} занят " + (f"процессом {owner}" if owner else "другим процессом")


# ---------- защита от второго экземпляра ----------
_lock_handle = None


def _lock_note() -> str:
    return f"pid {os.getpid()}, порт {HTTP_PORT if HTTP_ENABLED else 'нет'}"


def _acquire_single_instance() -> None:
    """Не даём запустить второй демон с той же сессией.

    refresh-токен одноразовый: два демона наперебой обновляют его и ломают друг другу вход.
    Замок (flock) снимается сам, когда процесс завершается, — «залипших» замков не бывает.
    """
    global _lock_handle
    try:
        _lock_handle = SessionLock(SESSION_FILE).acquire()
    except (SessionBusy, SessionStorageError, OSError):
        log.error("Сессия МЭШ занята или недоступна. Второй процесс с той же сессией не запускается.")
        raise SystemExit(1)


def _write_lock_note() -> None:
    # SessionLock owns and writes the common lock inode; never replace it.
    pass


async def _main() -> None:
    _save_worker_status("syncing")
    session_token, _ = _session_tokens()
    if not TOKEN and not session_token:
        _save_worker_status("needs_reauth", "session_unreadable")
        log.error(
            "Не найден aupd_token. Задайте MESH_AUPD_TOKEN в .env или выполните "
            "python3 mesh_client.py qr-login"
        )
        raise SystemExit(1)

    global HTTP_PORT
    _load_meta()

    if HTTP_ENABLED:
        problem = _port_error(BIND_HOST, PORT)
        if problem:
            reason = _busy_reason(PORT, problem)
            if PORT_STRICT:
                log.error(
                    "%s. Укажите другой порт: MESH_PORT=%d (или MESH_HTTP=0, если HTTP API не "
                    "нужен). Запасной порт не ищу, потому что задан MESH_PORT_STRICT=1",
                    reason, _free_port(BIND_HOST, avoid=(PORT,)),
                )
                raise SystemExit(1)
            HTTP_PORT = _free_port(BIND_HOST, avoid=(PORT,))
            log.warning(
                "%s. Сбор данных от этого не зависит — HTTP API поднимаю на свободном порту %d. "
                "Чтобы закрепить, впишите MESH_PORT=%d в .env и укажите этот порт там, где бот "
                "обращается к API (если бот читает файлы кэша — можно MESH_HTTP=0).",
                reason, HTTP_PORT, HTTP_PORT,
            )
    _write_lock_note()
    run_as = _run_as_warning()
    if run_as:
        log.warning(run_as)
    for problem in _startup_problems + _file_access_problems():
        log.error(
            "Проблема с правами: %s. Если файлы создал root — верните владельца пользователю "
            "демона: sudo chown -R %s: %s",
            problem, _current_user(), CACHE_DIR.parent if CACHE_DIR.is_absolute() else Path.cwd(),
        )
    write_problem = _session_write_problem()
    if write_problem:
        log.warning(
            "Обновлённые токены не удастся сохранить: %s. Пока демон работает, они живут в "
            "памяти, но после перезапуска понадобится новый вход (qr-login). Исправьте права "
            "или задайте другой файл: MESH_SESSION_FILE=/путь/к/файлу.json",
            write_problem,
        )
    log.info(
        "Демон МЭШ запущен. Кэш: %s, %s, часовой пояс: %s, файл сессии: %s",
        CACHE_DIR, f"порт: {HTTP_PORT}" if HTTP_ENABLED else "HTTP API выключен", TIMEZONE,
        SESSION_FILE,
    )

    if STARTUP_CHECK:
        await _startup_check()

    # HTTP сервер поднимаем первым, чтобы кэш был доступен клиенту сразу,
    # пока идёт стартовая синхронизация
    server = None
    server_task = None
    if HTTP_ENABLED:
        import uvicorn

        config = uvicorn.Config(app, host=BIND_HOST, port=HTTP_PORT, log_level="warning")
        server = uvicorn.Server(config)
        server_task = asyncio.create_task(server.serve())
        await asyncio.sleep(0.3)
        log.info("HTTP API слушает %s:%d (/health, /status, /all)", BIND_HOST, HTTP_PORT)
    else:
        log.info("HTTP API отключён (MESH_HTTP=0): данные лежат в файлах кэша %s", CACHE_DIR)

    # Сначала забираем данные, и только потом переходим к расписанию
    await _initial_sync()

    if RUN_ONCE:
        await _finish_attachments()
        log.info("Режим MESH_ONCE=1: разовая синхронизация выполнена, выхожу")
        if server is not None and server_task is not None:
            server.should_exit = True
            await server_task
        return

    if server_task is not None:
        await asyncio.gather(scheduler(), server_task)
    else:
        await scheduler()


async def main() -> None:
    _acquire_single_instance()
    try:
        await _main()
    finally:
        await _reset_client()
        if _lock_handle is not None:
            _lock_handle.release()


def _handle_signal(sig, frame):
    log.info("Получен сигнал %s, завершение...", sig)
    raise SystemExit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("Демон остановлен")
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        if code:
            log.error("Демон завершился с кодом %d", code)
        raise SystemExit(code)
    except Exception:
        # Никогда не падать молча: полный трейсбек в лог
        log.exception("Непредвиденная ошибка в демоне — работа остановлена")
        raise SystemExit(1)
