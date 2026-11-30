"""mesh_client.py — легитимный доступ к МЭШ (school.mos.ru) без автоматического ввода пароля.

Библиотека использует неофициальный клиент MOSDiary (https://github.com/vra000/MOSDiary),
который работает ТОЛЬКО через:
  * cookie aupd_token, полученную пользователем вручную в браузере, или
  * официальный QR-вход Mos ID (пользователь сам подтверждает вход в приложении).

Никакого автоматического ввода логина/пароля на login.mos.ru нет — именно это
вызывало блокировку в предыдущей реализации. Здесь скрипт лишь использует уже
выданную сессию, как обычный браузер.

Возможности:
  * расписание уроков (get_lessons)
  * домашние задания (get_homework)
  * оценки по предметам (get_marks) и за период (get_date_marks)
  * события расписания с ДЗ/оценками (get_schedule_events)
  * профиль семьи и список детей (list_students / select_student)
  * обновление сессии (refresh), QR-вход (qr_login)
  * сохранение/загрузка сессии в JSON

Использование в коде (async):

    import asyncio
    from mesh_client import MeshClient

    async def main():
        async with MeshClient(aupd_token="...") as mesh:
            hw = await mesh.get_homework(days=7)          # list[dict]
            print(hw)

    asyncio.run(main())

Синхронная обёртка (для кода без event loop):

    from mesh_client import SyncMeshClient
    mesh = SyncMeshClient(aupd_token="...")
    hw = mesh.get_homework(days=7)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import os
import re
import sys
import traceback
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import quote, unquote

from mesh_session import (
    SessionLock,
    SessionStorageError,
    encrypted_mode,
    read_session,
    validate_key,
    write_session,
)

try:
    from mosdiary import MOSDiaryClient
    from mosdiary.types.profile import Family, FamilyChild
    from mosdiary.types.homework import Homework
    from mosdiary.types.lessons import LessonDay
    from mosdiary.types.marks import Mark, SubjectMark
    from mosdiary.types.schedule_events import ScheduleEvent
except ModuleNotFoundError as exc:  # pragma: no cover - зависит от окружения
    raise ImportError(
        "Не установлена библиотека 'mosdiary'.\n"
        "Установите зависимости:  python3 -m pip install -r requirements.txt\n"
        "Требуется Python 3.11+ и mosdiary>=0.3.2."
    ) from exc

DEFAULT_SESSION_FILE = Path.home() / ".mesh_session.json"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

# Начиная с 0.3.2 клиент mosdiary умеет хранить и обновлять aupd_refresh_token.
# В более старых версиях нет параметра aupd_refresh_token, а refresh_session()
# возвращает строку вместо пары токенов — с ними этот код несовместим.
MOSDIARY_MIN_VERSION = (0, 3, 2)



def _proxy() -> str | None:
    """Прокси для запросов к МЭШ (MESH_PROXY).

    aiohttp (который использует mosdiary) по умолчанию игнорирует переменные
    *_PROXY, поэтому прокси задаётся явно. Значение читается в момент
    использования, а не при импорте: иначе прокси из .env терялся, если .env
    загружался уже после `import mesh_client`.
    """
    return (os.getenv("MESH_PROXY") or "").strip() or None


def _trust_env() -> bool:
    """MESH_TRUST_ENV=1 — разрешить aiohttp использовать HTTPS_PROXY/NO_PROXY из окружения."""
    return (os.getenv("MESH_TRUST_ENV") or "").strip().lower() in {"1", "true", "yes", "on"}


def _require_proxy() -> bool:
    return (os.getenv("MESH_REQUIRE_PROXY") or "").strip().lower() in {"1", "true", "yes", "on"}


def load_dotenv(path: str = ".env") -> Path | None:
    """Прочитать .env (текущая папка → папка скрипта) в os.environ.

    Уже заданные переменные окружения не перезаписываются. Поддерживаются
    строки вида `KEY=value`, `export KEY=value` и значения в кавычках. Если ключ
    повторяется в файле, действует последняя строка (поэтому `echo KEY=… >> .env`
    работает так, как ожидается).
    Возвращает путь к прочитанному файлу или None.
    """
    # Account workers receive an explicit environment. A shared parser .env can
    # contain the owner's credentials and must never become a fallback for them.
    if (os.getenv("MESH_ISOLATED") or "").strip().lower() in {"1", "true", "yes", "on"}:
        return None
    for candidate in (Path(path), Path(__file__).resolve().parent / path):
        if not candidate.is_file():
            continue
        try:
            text = candidate.read_text(encoding="utf-8-sig")
        except OSError as exc:
            print(f"Не удалось прочитать {candidate}: {exc}", file=sys.stderr)
            continue
        values: dict[str, str] = {}
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export "):].lstrip()
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            if key:
                values[key] = value  # при повторе ключа побеждает ПОСЛЕДНЯЯ строка файла
        for key, value in values.items():
            os.environ.setdefault(key, value)  # переменные окружения сильнее .env
        return candidate
    return None

log = logging.getLogger("mesh_client")


# ---------- защита секретов в логах и сообщениях об ошибках ----------
#
# aiohttp кладёт в текст исключения полный URL прокси ВМЕСТЕ с паролем, например:
#   ClientHttpProxyError: 407, message='Proxy Authentication Required',
#   url='http://user:pass@host:port'
# а traceback из log.exception() попадает в mesh.log и в journald. Поэтому всё,
# что уходит в лог или в stderr, пропускается через scrub_secrets().

_SECRETS: set[str] = set()
_MIN_SECRET_LEN = 4
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s'\"<>@]*@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*")
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=\-]{8,}")
_COOKIE_RE = re.compile(r"(?i)\b(aupd_(?:refresh_)?token\s*[=:]\s*)[^\s;,'\"]+")
# urllib/yarl при кривом адресе прокси пишут в ошибку кусок пароля: «...as 'w'»
_PORT_ERR_RE = re.compile(r"(Port could not be cast to integer value as )'[^']*'")
# в подписанных ссылках на файлы токен лежит в query-части: «https://хост/путь?sig=…» → «…?…»
_URL_QUERY_RE = re.compile(r"(https?://[^\s?'\"<>]+)\?[^\s'\"<>]+")
_PROXY_ENV_VARS = (
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
)


def _secret_variants(value: str) -> set[str]:
    """Значение в «сыром», url-кодированном и раскодированном виде."""
    value = value.strip()
    return {v for v in (value, quote(value, safe=""), unquote(value)) if len(v) >= _MIN_SECRET_LEN}


def register_secret(value: str | None) -> None:
    """Запомнить значение, которое нельзя печатать (токен, пароль прокси)."""
    if value and isinstance(value, str):
        _SECRETS.update(_secret_variants(value))


def _proxy_userinfo(url: str | None) -> list[str]:
    """Логин и пароль из URL прокси (в том виде, как записаны в URL)."""
    if not url:
        return []
    rest = url.split("://", 1)[-1]
    userinfo, sep, _host = rest.rpartition("@")
    if not sep:
        return []
    user, _, password = userinfo.partition(":")
    return [part for part in (user, password) if part]


def _all_secrets() -> list[str]:
    values = set(_SECRETS)
    for token in (_env_token(), _env_refresh_token()):
        if token:
            values |= _secret_variants(token)
    for url in (_proxy(), *(os.getenv(name) for name in _PROXY_ENV_VARS)):
        for part in _proxy_userinfo(url):
            values |= _secret_variants(part)
    # длинные первыми — чтобы короткий секрет не «съел» часть длинного
    return sorted(values, key=len, reverse=True)


def scrub_secrets(text: Any) -> str:
    """Убрать из строки токены, пароли прокси и логины в URL."""
    text = str(text)
    if not text:
        return text
    for secret in _all_secrets():
        if secret in text:
            text = text.replace(secret, "***")
    text = _URL_USERINFO_RE.sub(r"\1***:***@", text)
    text = _JWT_RE.sub("<jwt скрыт>", text)
    text = _BEARER_RE.sub(r"\1***", text)
    text = _COOKIE_RE.sub(r"\1***", text)
    text = _PORT_ERR_RE.sub(r"\1'***'", text)
    text = _URL_QUERY_RE.sub(r"\1?…", text)
    return text


class SecretFilter(logging.Filter):
    """Фильтр логов: вырезает секреты из сообщения и из traceback."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = scrub_secrets(record.getMessage())
            record.args = ()
            if record.exc_info and not record.exc_text:
                record.exc_text = "".join(traceback.format_exception(*record.exc_info)).rstrip()
            if record.exc_text:
                record.exc_text = scrub_secrets(record.exc_text)
            if record.stack_info:
                record.stack_info = scrub_secrets(record.stack_info)
        except Exception:  # noqa: BLE001 — из-за фильтра логирование падать не должно
            pass
        return True


def install_secret_filter() -> None:
    """Повесить SecretFilter на все обработчики корневого логгера (файл, консоль)."""
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, SecretFilter) for f in handler.filters):
            handler.addFilter(SecretFilter())


def _parse_version(raw: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in raw.split("."):
        digits = ""
        for ch in chunk:
            if not ch.isdigit():
                break
            digits += ch
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def _installed_mosdiary_version() -> str | None:
    try:
        from importlib import metadata

        return metadata.version("mosdiary")
    except Exception:  # noqa: BLE001
        return None


def _client_kwargs(**kwargs: Any) -> tuple[dict[str, Any], list[str]]:
    """Оставить только те kwargs, которые поддерживает установленная версия mosdiary."""
    import inspect

    try:
        params = inspect.signature(MOSDiaryClient.__init__).parameters
    except (TypeError, ValueError):  # pragma: no cover
        return dict(kwargs), []
    accepted = {k: v for k, v in kwargs.items() if k in params}
    dropped = sorted(set(kwargs) - set(accepted))
    return accepted, dropped


def _is_socks_proxy(url: str) -> bool:
    return url.lower().startswith(("socks5://", "socks5h://", "socks4://"))


def _build_mosdiary_client(**kwargs: Any) -> "MOSDiaryClient":
    """Создать клиент mosdiary, адаптируясь к версии установленной библиотеки."""
    if _require_proxy() and not _proxy():
        raise ValueError("MESH_REQUIRE_PROXY=1: задайте MESH_PROXY. Прямое подключение к МЭШ запрещено настройкой.")
    accepted, dropped = _client_kwargs(**kwargs)
    if "aupd_refresh_token" in dropped:
        version = _installed_mosdiary_version() or "?"
        raise RuntimeError(
            f"Установлена несовместимая версия mosdiary {version}: "
            "в ней нет параметра aupd_refresh_token, который нужен этому коду.\n"
            "Исправьте:  pip install -U 'mosdiary>=0.3.2'\n"
            "Подробности:  python3 mesh_doctor.py"
        )

    if not _proxy() and not _trust_env():
        return MOSDiaryClient(**accepted)
    return _ProxiedMOSDiaryClient(**accepted)


class _ProxiedMOSDiaryClient(MOSDiaryClient):
    """Клиент mosdiary с поддержкой прокси.

    aiohttp по умолчанию игнорирует переменные окружения HTTP(S)_PROXY
    (trust_env=False), поэтому прокси из MESH_PROXY передаётся явно в каждый
    запрос, а MESH_TRUST_ENV=1 включает штатное поведение aiohttp.

    Для socks5:// нужен пакет aiohttp-socks (он подключается через коннектор).
    """

    def _ensure_session(self):  # type: ignore[override]
        if self._session is None or self._session.closed:
            from aiohttp import ClientSession

            headers = {"User-Agent": self.user_agent} if self.user_agent is not None else None
            connector = None
            proxy = _proxy()
            if proxy and _is_socks_proxy(proxy):
                try:
                    from aiohttp_socks import ProxyConnector
                except ImportError as exc:  # pragma: no cover
                    raise RuntimeError(
                        "Для socks5-прокси нужен пакет aiohttp-socks: "
                        "pip install aiohttp-socks"
                    ) from exc
                connector = ProxyConnector.from_url(proxy)
            self._session = ClientSession(
                headers=headers, trust_env=_trust_env(), connector=connector
            )
        return self._session

    async def _send_request(self, method, endpoint, *args, **kwargs):  # type: ignore[override]
        proxy = _proxy()
        if proxy and not _is_socks_proxy(proxy) and not kwargs.get("proxy"):
            kwargs["proxy"] = proxy
        return await super()._send_request(method, endpoint, *args, **kwargs)


@dataclass
class MeshSession:
    aupd_token: str
    aupd_refresh_token: str | None = None
    student_id: int | None = None


def cookie_value(text: str | None, name: str) -> str | None:
    """Достать значение cookie `name` из строки вида «a=1; name=XYZ; b=2» (или None)."""
    match = re.search(rf"(?:^|[;\s]){re.escape(name)}\s*=\s*([^;\s]+)", text or "")
    return match.group(1) if match else None


def clean_token(value: str | None, cookie: str = "aupd_token") -> str | None:
    """Привести вставленное значение к «чистому» токену.

    Принимает сам токен, а также типичные артефакты копирования из браузера:
    «Bearer <токен>», «aupd_token=<токен>», целую строку Cookie с несколькими cookie,
    кавычки по краям и «;» на конце. Пустое значение превращается в None.
    """
    text = (value or "").strip().strip("'\"").strip()
    if not text:
        return None
    from_cookie = cookie_value(text, cookie)
    if from_cookie:
        return from_cookie.strip("'\"")
    if text.lower().startswith("bearer "):
        text = text[len("bearer "):].strip()
    text = text.rstrip(";").strip().strip("'\"").strip()
    return text or None


def jwt_times(token: str | None) -> tuple[float | None, float | None]:
    """(iat, exp) из JWT-токена без проверки подписи; (None, None), если это не JWT."""
    import base64

    parts = (token or "").strip().split(".")
    if len(parts) != 3 or not parts[1]:
        return None, None
    try:
        payload = json.loads(
            base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)).decode("utf-8")
        )
    except (ValueError, UnicodeDecodeError):
        return None, None
    if not isinstance(payload, dict):
        return None, None

    def number(key: str) -> float | None:
        raw = payload.get(key)
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            return raw / 1000.0 if raw > 1e11 else float(raw)  # на случай миллисекунд
        return None

    return number("iat"), number("exp")


_ACCESS_ENV_NAMES = ("MESH_AUPD_TOKEN", "AUPD_TOKEN", "MOSDIARY_TOKEN")
_REFRESH_ENV_NAMES = ("MESH_AUPD_REFRESH_TOKEN", "AUPD_REFRESH_TOKEN")


def _env_token() -> str | None:
    if (os.getenv("MESH_ISOLATED") or "").strip().lower() in {"1", "true", "yes", "on"}:
        return None
    for name in _ACCESS_ENV_NAMES:
        token = clean_token(os.getenv(name))
        if token:
            return token
    return None


def _env_refresh_token() -> str | None:
    if (os.getenv("MESH_ISOLATED") or "").strip().lower() in {"1", "true", "yes", "on"}:
        return None
    for name in _REFRESH_ENV_NAMES:
        token = clean_token(os.getenv(name), "aupd_refresh_token")
        if token:
            return token
    # в поле access-токена могли вставить целую строку Cookie — refresh берём из неё
    for name in _ACCESS_ENV_NAMES:
        token = cookie_value(os.getenv(name), "aupd_refresh_token")
        if token:
            return token
    return None


def env_tokens() -> tuple[str | None, str | None]:
    """(access, refresh) из .env/окружения — уже очищенные от артефактов копирования."""
    return _env_token(), _env_refresh_token()


def to_dict(obj: Any) -> Any:
    """Преобразовать Pydantic-модель (или список) в JSON-сериализуемый dict."""
    if isinstance(obj, list):
        return [to_dict(item) for item in obj]
    if isinstance(obj, tuple):
        return [to_dict(item) for item in obj]
    if hasattr(obj, "model_dump"):
        try:
            return obj.model_dump(mode="json")
        except TypeError:
            return obj.model_dump()
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {k: to_dict(v) for k, v in obj.items()}
    return obj


def _parse_date(value: str) -> date:
    return date.fromisoformat(value)


def _default_range(days: int) -> tuple[date, date]:
    today = date.today()
    return today, today + timedelta(days=days)


def _exception_chain(exc: BaseException):
    """Само исключение и все его причины (__cause__/__context__)."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        yield exc
        exc = exc.__cause__ or exc.__context__


def is_proxy_config_error(exc: BaseException) -> bool:
    """Ошибка в настройке прокси (407 или неразбираемый адрес): повторы бессмысленны."""
    try:
        from aiohttp import ClientHttpProxyError
    except ImportError:  # pragma: no cover
        ClientHttpProxyError = ()  # type: ignore[assignment]
    for err in _exception_chain(exc):
        if (
            ClientHttpProxyError
            and isinstance(err, ClientHttpProxyError)
            and getattr(err, "status", None) == 407
        ):
            return True
        if _proxy() and (
            type(err).__name__ == "InvalidURL"
            or (isinstance(err, ValueError) and "Port could not be cast" in str(err))
        ):
            return True
    return False


def _proxy_error_hint(exc: BaseException) -> str | None:
    """Подсказка, если запрос упал на прокси (mosdiary прячет это за общим текстом)."""
    try:
        from aiohttp import ClientHttpProxyError, ClientProxyConnectionError
    except ImportError:  # pragma: no cover
        ClientHttpProxyError = ClientProxyConnectionError = ()  # type: ignore[assignment]

    for err in _exception_chain(exc):
        if ClientHttpProxyError and isinstance(err, ClientHttpProxyError):
            status = getattr(err, "status", None)
            if status == 407:
                return (
                    "Прокси отклонил авторизацию (407 Proxy Authentication Required). "
                    "Проверьте логин и пароль в MESH_PROXY=http://логин:пароль@хост:порт. "
                    "Если в пароле есть символы @ : / # ? % — запишите их как "
                    "%40 %3A %2F %23 %3F %25. Если провайдер выдаёт доступ по IP — "
                    "добавьте IP этого сервера в белый список в кабинете прокси. "
                    "Проверка: python3 mesh_doctor.py"
                )
            if status == 403:
                return (
                    "Прокси запретил подключение к school.mos.ru:443 (403). Часто так "
                    "бывает на тарифах, где открыт только часть сайтов, или при блокировке "
                    "по стране. Проверьте тариф/страну прокси: python3 mesh_doctor.py"
                )
            return (
                f"Прокси ответил {status} на запрос соединения с МЭШ — он не смог "
                "достучаться до school.mos.ru:443. Нужен прокси с российским IP: "
                "python3 mesh_doctor.py"
            )
        if ClientProxyConnectionError and isinstance(err, ClientProxyConnectionError):
            return (
                "Не удалось подключиться к самому прокси: неверные адрес/порт в MESH_PROXY "
                "или прокси выключен. Проверка: python3 mesh_doctor.py"
            )
        if _proxy() and (
            type(err).__name__ == "InvalidURL"
            or (isinstance(err, ValueError) and "Port could not be cast" in str(err))
        ):
            return (
                "Адрес прокси в MESH_PROXY разобран неверно — спецсимволы в логине и "
                "пароле нужно кодировать: @ → %40, : → %3A, / → %2F, # → %23, ? → %3F, "
                "% → %25. Проверка: python3 mesh_doctor.py"
            )
        if type(err).__module__.startswith("python_socks"):
            return (
                f"Ошибка SOCKS-прокси ({type(err).__name__}): проверьте адрес, порт, "
                "логин и пароль в MESH_PROXY. Проверка: python3 mesh_doctor.py"
            )
    return None


def error_hint(exc: BaseException) -> str | None:
    """Человекочитаемая подсказка по типичным ошибкам mosdiary."""
    from mosdiary import exceptions as mex

    proxy_hint = _proxy_error_hint(exc)
    if proxy_hint:
        return proxy_hint

    if isinstance(exc, mex.APIHTTPException):
        status = getattr(exc, "status_code", None)
        if status == 401:
            return (
                "Токен отклонён (401). Если есть refresh-токен — python3 mesh_client.py "
                "refresh, иначе войдите заново через QR: python3 mesh_client.py qr-login"
            )
        if status == 403:
            return (
                "Доступ запрещён (403). Возможны две причины: антибот-защита по IP вашего VPS "
                "(тогда помогает российский адрес: MESH_PROXY=http://user:pass@host:port) либо "
                "токен отозван сервером (token_revoked: пару заменили новой или сессию "
                "завершили) — тогда войдите заново: python3 mesh_client.py qr-login. "
                "Различит их python3 mesh_doctor.py"
            )
        if status == 429:
            return "Лимит запросов (429). Уменьшите частоту опроса (MESH_HOMEWORK_INTERVAL_MIN)."
        if status and status >= 500:
            return f"Ошибка на стороне МЭШ ({status}). Попробуйте позже."
        return f"МЭШ вернул HTTP {status}."
    if isinstance(exc, mex.TokenExpired):
        if "refresh" in str(exc).lower():
            return (
                "Refresh-токен отклонён: он одноразовый и уже использован (например, "
                "браузером или другой копией демона) либо истёк. Войдите заново через QR: "
                "python3 mesh_client.py qr-login"
            )
        return (
            "Токен отклонён (401): он истёк, заменён новым или скопирован неверно. "
            "Проверка токена: python3 mesh_doctor.py. Если есть refresh-токен — "
            "python3 mesh_client.py refresh, иначе войдите заново через QR: "
            "python3 mesh_client.py qr-login"
        )
    if isinstance(exc, mex.AuthenticationRequiredException):
        if "refresh" in str(exc).lower():
            return (
                "Токен отклонён (401), а refresh-токена нет — обновить его автоматически "
                "нельзя. Войдите заново через QR на этом сервере: python3 mesh_client.py "
                "qr-login (он сохранит пару токенов, и дальше демон будет обновлять их сам). "
                "Проверка токена: python3 mesh_doctor.py"
            )
        return (
            "Не задан aupd_token. Задайте MESH_AUPD_TOKEN или выполните "
            "python3 mesh_client.py qr-login"
        )
    via_proxy = (
        " Запросы идут через прокси — он должен быть с российским IP и пропускать "
        "school.mos.ru:443."
        if _proxy()
        else ""
    )
    if isinstance(exc, mex.APITimeoutException):
        return (
            "Таймаут обращения к МЭШ. Проверьте доступность school.mos.ru: "
            "python3 mesh_doctor.py" + via_proxy
        )
    if isinstance(exc, mex.APIConnectionException):
        return (
            "Не удалось соединиться с МЭШ. Проверьте сеть и прокси: "
            "python3 mesh_doctor.py" + via_proxy
        )
    if isinstance(exc, mex.InvalidResponseException):
        if "не является" in str(exc):  # «Ответ API не является корректным JSON / JSON-объектом»
            return (
                "Ответ МЭШ не является JSON — чаще всего это антибот-заглушка вместо API. "
                "Проверьте: python3 mesh_doctor.py"
            )
        return (
            "МЭШ вернул JSON в неожиданном формате — возможно, изменился API или устарела "
            "библиотека. Обновите её: pip install -U mosdiary; диагностика: "
            "python3 mesh_doctor.py"
        )
    if isinstance(exc, mex.QRLoginExpiredException):
        return "Истёк срок действия QR-кода — начните вход заново."
    if isinstance(exc, mex.TwoFactorRequiredException):
        return "Mos ID требует второй фактор (SMS/звонок/почта)."
    if isinstance(exc, (ImportError, RuntimeError)) and "mosdiary" in str(exc).lower():
        # само сообщение уже содержит инструкцию, добавим только ссылку на диагностику
        return "Подробности: python3 mesh_doctor.py"
    return None


class MeshClient:
    """Асинхронный клиент МЭШ.

    Параметры:
        aupd_token: cookie aupd_token (если None — берётся из env или session_file).
        aupd_refresh_token: refresh cookie (опционально).
        student_id: ID ученика (если None — определяется автоматически).
        session_file: путь к JSON-файлу сессии (по умолчанию ~/.mesh_session.json).
        user_agent: User-Agent для запросов.
        timeout: тайм-аут HTTP-запросов.
    """

    def __init__(
        self,
        *,
        aupd_token: str | None = None,
        aupd_refresh_token: str | None = None,
        student_id: int | None = None,
        session_file: str | os.PathLike | None = None,
        user_agent: str | None = None,
        timeout: float = 30.0,
        auto_load_session: bool = True,
        session_encrypted: bool | None = None,
        session_key: str | bytes | None = None,
        session_lock_held: bool = False,
    ) -> None:
        self._session_lock: SessionLock | None = None
        self._session_lock_external = session_lock_held
        self._connected = False
        self.session_file = (
            Path(session_file)
            if session_file
            else Path(os.getenv("MESH_SESSION_FILE") or DEFAULT_SESSION_FILE)
        )
        self.session_encrypted = encrypted_mode(session_encrypted)
        self._session_key = session_key
        # Validate before QR authorization: never obtain a new refresh pair if
        # the configured persistence cannot encrypt it.
        if self.session_encrypted:
            validate_key(session_key)
        if not session_lock_held:
            self._session_lock = SessionLock(self.session_file).acquire()

        try:
            # Explicit credentials, otherwise the private session, then legacy
            # env. Isolated workers deliberately have no env credential fallback.
            if aupd_token is None and auto_load_session and self.session_file.exists():
                data = read_session(
                    self.session_file, encrypted=self.session_encrypted, key=self._session_key,
                )
                aupd_token = data.get("aupd_token")
                aupd_refresh_token = aupd_refresh_token or data.get("aupd_refresh_token")
                student_id = student_id if student_id is not None else data.get("student_id")
            if aupd_token is None:
                aupd_token = _env_token()
            if aupd_refresh_token is None:
                aupd_refresh_token = _env_refresh_token()
            aupd_token = clean_token(aupd_token)
            aupd_refresh_token = clean_token(aupd_refresh_token, "aupd_refresh_token")
            register_secret(aupd_token)
            register_secret(aupd_refresh_token)

            self._client = _build_mosdiary_client(
                aupd_token=aupd_token,
                aupd_refresh_token=aupd_refresh_token,
                timeout=timeout,
                user_agent=user_agent or DEFAULT_USER_AGENT,
            )
        except BaseException:
            self._release_session_lock()
            raise
        self.student_id = student_id
        # refresh-токены, которые сервер уже отклонил: они одноразовые, повторно их не шлём
        self._dead_refresh: set[str] = set()
        self._family: Family | None = None
        self._base_info = None
        self._refresh_lock = asyncio.Lock()
        self._token_generation = 0
        self.last_error: Exception | None = None

    # ---------- lifecycle ----------

    async def connect(self) -> "MeshClient":
        try:
            self._ensure_session_lock()
            await self._client.__aenter__()
            self._connected = True
            if self._client.aupd_token:
                await self._ensure_student()
        except BaseException:
            await self.close()
            raise
        return self

    async def close(self) -> None:
        try:
            if self._connected:
                self._connected = False
                await self._client.__aexit__(None, None, None)
        finally:
            self._release_session_lock()

    def _release_session_lock(self) -> None:
        lock = getattr(self, "_session_lock", None)
        if lock is not None:
            lock.release()
            self._session_lock = None

    def _ensure_session_lock(self) -> None:
        if not self._session_lock_external and self._session_lock is None:
            self._session_lock = SessionLock(self.session_file).acquire()

    def __del__(self) -> None:
        self._release_session_lock()

    async def __aenter__(self) -> "MeshClient":
        return await self.connect()

    async def __aexit__(self, *exc) -> None:
        await self.close()

    # ---------- internal helpers ----------

    async def _ensure_student(self) -> None:
        """Определить student_id, если он не задан."""
        if self.student_id is not None:
            self._client.id = self.student_id
            return
        try:
            family = await self._client.get_family_info()
            self._family = family
            if family.children:
                self.student_id = family.children[0].id
            else:
                self.student_id = family.profile.id
            self._client.id = self.student_id
        except Exception as exc:
            # не критично: возможно, токен невалиден — но причину запомним,
            # иначе настоящая причина (401/403/таймаут) теряется в трассировке
            self.last_error = exc
            log.debug("Не удалось получить профиль семьи: %r", exc)
        # uid для schedule_events
        try:
            if self._client.uid is None:
                await self._client.get_base_info()
        except Exception as exc:
            self.last_error = exc
            log.debug("Не удалось получить base info: %r", exc)

    async def _call(self, coro_factory: Callable[[], Any]) -> Any:
        """Вызвать корутину с авто-рефрешем при TokenExpired."""
        from mosdiary.exceptions import TokenExpired
        generation = self._token_generation
        try:
            return await coro_factory()
        except TokenExpired:
            await self.refresh(expected_generation=generation)
            return await coro_factory()

    # ---------- auth ----------

    @property
    def has_token(self) -> bool:
        return bool(self._client.aupd_token)

    @property
    def aupd_token(self) -> str | None:
        return self._client.aupd_token

    @property
    def aupd_refresh_token(self) -> str | None:
        return self._client.aupd_refresh_token

    async def refresh(self, *, expected_generation: int | None = None) -> tuple[str, str]:
        """Rotate once for concurrent callers that observed the same token pair.

        The generation must be captured before the failed request, not after it:
        another task may finish rotation while this request is still in flight.
        Explicit sequential calls still request a fresh pair each time.
        """
        generation = self._token_generation if expected_generation is None else expected_generation
        async with self._refresh_lock:
            if generation != self._token_generation:
                return self._client.aupd_token, self._client.aupd_refresh_token
            return await self._refresh_once()

    async def _refresh_once(self) -> tuple[str, str]:
        from mosdiary.exceptions import APIHTTPException, TokenExpired

        self._ensure_session_lock()
        current = self._client.aupd_refresh_token
        if current and current in self._dead_refresh:
            raise TokenExpired("Сервер отклонил aupd_refresh_token (HTTP 401/403)")
        try:
            result = await self._client.refresh_session()
        except TokenExpired:
            if current:
                self._dead_refresh.add(current)
            raise
        except APIHTTPException as exc:
            # использованный или отозванный refresh-токен МЭШ отклоняет кодом 403 (token_revoked),
            # а не 401 — библиотека превращает в TokenExpired только 401, поэтому делаем это здесь
            if exc.status_code in (401, 403):
                if current:
                    self._dead_refresh.add(current)
                raise TokenExpired(
                    f"Сервер отклонил aupd_refresh_token (HTTP {exc.status_code})"
                ) from exc
            raise
        if isinstance(result, tuple):
            aupd, refresh = result[0], result[1]
        else:  # mosdiary < 0.3.2 возвращает только aupd_token
            aupd, refresh = result, self._client.aupd_refresh_token
        self._client.aupd_token = aupd
        if refresh:
            self._client.aupd_refresh_token = refresh
        self._token_generation += 1
        register_secret(aupd)
        register_secret(refresh)
        try:
            self.save_session()
        except (OSError, SessionStorageError) as exc:
            # сервер уже выдал новую пару, а старый refresh больше не действует: без записи в
            # файл после перезапуска придётся входить заново, поэтому говорим об этом громко
            log.error(
                "Токены обновлены, но сохранить их в %s не удалось: %s. Пока демон работает, "
                "они живут в памяти, но после перезапуска понадобится новый вход "
                "(python3 mesh_client.py qr-login). Проверьте права на файл и каталог.",
                self.session_file, exc,
            )
            raise SessionStorageError("Новая сессия МЭШ не сохранена; проверьте хранилище") from exc
        else:
            log.info("Сессия обновлена: получена новая пара токенов")
        return aupd, refresh

    async def start_qr_login(self, return_type: str = "link", *, timeout: float = 60.0) -> tuple[Any, int]:
        """Начать QR-вход. return_type: 'link' | 'qr' | 'link&qr'.

        Возвращает (ссылка/bytes, expires_unix). timeout ограничивает весь этап
        получения QR, включая повторы HTTP-запросов внутри mosdiary.
        """
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Таймаут получения QR должен быть конечным положительным числом")
        try:
            return await asyncio.wait_for(self._client.start_qr_login(return_type=return_type), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise TimeoutError(
                f"Не удалось получить QR за {timeout:g} с. Проверьте прокси и доступ к school.mos.ru/login.mos.ru"
            ) from exc

    async def wait_qr_login(
        self,
        expires: int,
        get_code: Callable[[], Any] | None = None,
        verification_method: str = "flash_call",
        trust_browser: bool = False,
        save: bool = True,
    ) -> tuple[str, str]:
        """Дождаться подтверждения QR-входа и получить токены."""
        self._ensure_session_lock()
        aupd, refresh = await self._client.wait_qr_login(
            expires,
            get_code=get_code,
            verification_method=verification_method,
            trust_browser=trust_browser,
        )
        self._client.aupd_token = aupd
        self._client.aupd_refresh_token = refresh
        self._token_generation += 1
        register_secret(aupd)
        register_secret(refresh)
        await self._ensure_student()
        if save:
            self.save_session()
        return aupd, refresh

    async def qr_login_interactive(self, print_fn: Callable[[str], None] = print) -> tuple[str, str]:
        """Удобный интерактивный QR-вход: печатает ссылку, ждёт подтверждения."""
        link, expires = await self.start_qr_login(return_type="link")
        print_fn(f"Откройте ссылку и подтвердите вход в приложении Mos ID:\n{link}")
        print_fn(f"QR истекает: {datetime.fromtimestamp(expires).isoformat()}")
        aupd, refresh = await self.wait_qr_login(expires, get_code=_read_verification_code)
        print_fn("Вход выполнен. Токены сохранены.")
        return aupd, refresh

    # ---------- session persistence ----------

    def save_session(self, path: str | os.PathLike | None = None) -> Path:
        self._ensure_session_lock()
        path = Path(path) if path else self.session_file
        if path.resolve() != self.session_file.resolve():
            # Export to another location must not overwrite another worker's
            # live pair. Use the same ownership protocol for the export target.
            with SessionLock(path):
                return self._write_session(path)
        return self._write_session(path)

    def _write_session(self, path: Path) -> Path:
        data = {
            "aupd_token": self._client.aupd_token,
            "aupd_refresh_token": self._client.aupd_refresh_token,
            "student_id": self.student_id,
        }
        return write_session(path, data, encrypted=self.session_encrypted, key=self._session_key)

    @classmethod
    def from_session_file(cls, path: str | os.PathLike = DEFAULT_SESSION_FILE, **kwargs) -> "MeshClient":
        return cls(session_file=path, auto_load_session=True, **kwargs)

    # ---------- profile / family ----------

    async def get_base_info(self, as_dict: bool = True) -> Any:
        info = await self._call(lambda: self._client.get_base_info())
        self._base_info = info
        return to_dict(info) if as_dict else info

    async def get_family(self, as_dict: bool = True) -> Any:
        if self._family is None:
            self._family = await self._call(lambda: self._client.get_family_info())
            if self.student_id is None:
                if self._family.children:
                    self.student_id = self._family.children[0].id
                else:
                    self.student_id = self._family.profile.id
                self._client.id = self.student_id
        return to_dict(self._family) if as_dict else self._family

    async def list_students(self, as_dict: bool = True) -> list[dict]:
        family = await self.get_family(as_dict=False)
        result: list[dict] = []
        result.append({
            "id": family.profile.id,
            "name": f"{family.profile.last_name} {family.profile.first_name}".strip(),
            "role": str(family.profile.role),
            "is_self": True,
            "class_name": None,
        })
        for child in family.children:
            result.append({
                "id": child.id,
                "name": f"{child.last_name} {child.first_name}".strip(),
                "role": "student",
                "is_self": False,
                "class_name": child.class_name,
                "class_level": child.class_level,
                "school": child.school.short_name,
            })
        return result

    async def select_student(self, student_id: int) -> None:
        self.student_id = student_id
        self._client.id = student_id

    # ---------- schedule ----------

    async def get_lessons(
        self,
        dates: Sequence[date] | None = None,
        days: int | None = None,
        as_dict: bool = True,
    ) -> Any:
        if dates is None:
            if days is None:
                days = 1
            start = date.today()
            dates = [start + timedelta(days=i) for i in range(days)]
        await self._ensure_student()
        lessons: list[LessonDay] = await self._call(
            lambda: self._client.get_lessons(list(dates))
        )
        return to_dict(lessons) if as_dict else lessons

    async def get_schedule_events(
        self,
        from_date: date | None = None,
        to_date: date | None = None,
        days: int | None = None,
        include: Sequence[str] | None = None,
        source_types: Sequence[Any] | None = None,
        as_dict: bool = True,
    ) -> Any:
        if from_date is None or to_date is None:
            if days is None:
                days = 7
            from_date, to_date = _default_range(days)
        await self._ensure_student()
        events: list[ScheduleEvent] = await self._call(
            lambda: self._client.get_schedule_events(
                from_date, to_date, include=include, source_types=source_types
            )
        )
        return to_dict(events) if as_dict else events

    # ---------- homework ----------

    async def get_homework(
        self,
        from_date: date | None = None,
        to_date: date | None = None,
        days: int | None = None,
        as_dict: bool = True,
    ) -> Any:
        if from_date is None or to_date is None:
            if days is None:
                days = 14
            from_date, to_date = _default_range(days)
        await self._ensure_student()
        hw: list[Homework] = await self._call(
            lambda: self._client.get_homework(from_date, to_date)
        )
        if not as_dict:
            return hw
        from mesh_attachments import normalize_homework

        # записи в виде, который ждёт бот: attachments — список URL (+ attachments_meta/raw,
        # homework_id); данные МЭШ при этом не теряются
        return normalize_homework(to_dict(hw))

    async def download_homework_attachments(
        self,
        homework: Any,
        save_dir: str | os.PathLike = "./attachments",
        policy: Any = None,
    ) -> list[dict]:
        """Скачать вложения ДЗ в {save_dir}/{предмет}/{дата}/{файл}.

        Возвращает [{"subject": ..., "date": ..., "homework_id": ..., "files": [путь, ...]}] для
        ДЗ, у которых есть файлы на диске. Уже скачанные файлы повторно не запрашиваются; качает
        по одному, с паузами и лимитами (см. mesh_attachments). `homework` — список записей из
        homework.json (или одна запись, или модели mosdiary).
        """
        import mesh_attachments as attachments

        items = to_dict(homework)
        if isinstance(items, dict):
            items = [items]
        proxy = _proxy()
        http_proxy = proxy if proxy and not _is_socks_proxy(proxy) else None  # socks — через коннектор

        async def run() -> list[dict]:
            return await attachments.download_homework_attachments(
                self._client._ensure_session(),
                items,
                save_dir,
                token=self.aupd_token,
                proxy=http_proxy,
                policy=policy,
            )

        generation = self._token_generation
        try:
            return await run()
        except attachments.AuthExpired:  # 401 на запросе с токеном: обновляем пару и повторяем
            await self.refresh(expected_generation=generation)
            return await run()

    # ---------- marks ----------

    async def get_marks(self, as_dict: bool = True) -> Any:
        await self._ensure_student()
        marks: list[SubjectMark] = await self._call(lambda: self._client.get_marks())
        return to_dict(marks) if as_dict else marks

    async def get_date_marks(
        self,
        from_date: date | None = None,
        to_date: date | None = None,
        days: int | None = None,
        as_dict: bool = True,
    ) -> Any:
        if from_date is None or to_date is None:
            if days is None:
                days = 30
            from_date, to_date = _default_range(days)
        await self._ensure_student()
        marks: list[Mark] = await self._call(
            lambda: self._client.get_date_marks(from_date, to_date)
        )
        return to_dict(marks) if as_dict else marks

    # ---------- convenience: everything ----------

    async def get_all(
        self,
        days_homework: int = 14,
        days_lessons: int = 7,
        days_marks: int = 30,
    ) -> dict[str, Any]:
        """Собрать расписание, ДЗ и оценки одним вызовом."""
        lessons, homework, marks, date_marks = await asyncio.gather(
            self.get_lessons(days=days_lessons),
            self.get_homework(days=days_homework),
            self.get_marks(),
            self.get_date_marks(days=days_marks),
        )
        return {
            "generated_at": datetime.now().isoformat(),
            "student_id": self.student_id,
            "lessons": lessons,
            "homework": homework,
            "marks": marks,
            "date_marks": date_marks,
        }


class SyncMeshClient:
    """Синхронная обёртка над MeshClient для кода без event loop."""

    def __init__(self, **kwargs) -> None:
        self._client = MeshClient(**kwargs)
        self._loop = asyncio.new_event_loop()

    def _run(self, coro):
        return self._loop.run_until_complete(coro)

    def connect(self):
        return self._run(self._client.connect())

    def close(self):
        return self._run(self._client.close())

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    def get_base_info(self, *a, **kw):
        return self._run(self._client.get_base_info(*a, **kw))

    def get_family(self, *a, **kw):
        return self._run(self._client.get_family(*a, **kw))

    def list_students(self, *a, **kw):
        return self._run(self._client.list_students(*a, **kw))

    def select_student(self, student_id):
        return self._run(self._client.select_student(student_id))

    def get_lessons(self, *a, **kw):
        return self._run(self._client.get_lessons(*a, **kw))

    def download_homework_attachments(self, *a, **kw):
        return self._run(self._client.download_homework_attachments(*a, **kw))

    def get_schedule_events(self, *a, **kw):
        return self._run(self._client.get_schedule_events(*a, **kw))

    def get_homework(self, *a, **kw):
        return self._run(self._client.get_homework(*a, **kw))

    def get_marks(self, *a, **kw):
        return self._run(self._client.get_marks(*a, **kw))

    def get_date_marks(self, *a, **kw):
        return self._run(self._client.get_date_marks(*a, **kw))

    def get_all(self, *a, **kw):
        return self._run(self._client.get_all(*a, **kw))

    def start_qr_login(self, *a, **kw):
        return self._run(self._client.start_qr_login(*a, **kw))

    def wait_qr_login(self, *a, **kw):
        return self._run(self._client.wait_qr_login(*a, **kw))

    def qr_login_interactive(self, *a, **kw):
        return self._run(self._client.qr_login_interactive(*a, **kw))

    def refresh(self):
        return self._run(self._client.refresh())

    def save_session(self, *a, **kw):
        return self._client.save_session(*a, **kw)

    @property
    def has_token(self):
        return self._client.has_token

    @property
    def aupd_token(self):
        return self._client.aupd_token

    @property
    def student_id(self):
        return self._client.student_id

    @student_id.setter
    def student_id(self, value):
        self._client.student_id = value


# ---------- CLI ----------

def _add_common_options(parser: argparse.ArgumentParser, suppress: bool = False) -> None:
    """Общие опции CLI.

    suppress=True нужен для дочерних парсеров: argparse иначе перезапишет
    значения, заданные до имени команды, своими значениями по умолчанию.
    Благодаря этому работают оба порядка:
        mesh_client.py --token XXX info
        mesh_client.py info --token XXX
    """
    default = argparse.SUPPRESS if suppress else None
    parser.add_argument("--token", default=default, help="aupd_token (или env MESH_AUPD_TOKEN)")
    parser.add_argument("--refresh-token", default=default, help="aupd_refresh_token")
    parser.add_argument("--student-id", type=int, default=default, help="ID ученика")
    parser.add_argument("--session-file", default=default, help="путь к JSON-сессии")
    parser.add_argument("--env-file", default=default, help="явный путь к .env с настройками МЭШ")
    parser.add_argument("--out", default=default, help="сохранить результат в JSON-файл")
    parser.add_argument(
        "--pretty",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help="красивый JSON",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=argparse.SUPPRESS if suppress else 30.0,
        help="таймаут HTTP-запросов и всего этапа получения QR, c",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="МЭШ: расписание, ДЗ и оценки через MOSDiary (без автологина)."
    )
    _add_common_options(parser)

    common = argparse.ArgumentParser(add_help=False)
    _add_common_options(common, suppress=True)

    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("doctor", parents=[common], help="диагностика окружения и доступа к API МЭШ")
    p.add_argument("--json", action="store_true", help="вывести отчёт в JSON")
    p.add_argument("--skip-network", action="store_true", help="без сетевых проверок")

    sub.add_parser("info", parents=[common], help="профиль пользователя")
    sub.add_parser("students", parents=[common], help="список детей/аккаунтов")
    p = sub.add_parser("select-student", parents=[common], help="выбрать ученика")
    p.add_argument("id", type=int)

    p = sub.add_parser("lessons", parents=[common], help="расписание уроков")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--from", dest="from_date")
    p.add_argument("--to", dest="to_date")

    p = sub.add_parser("homework", parents=[common], help="домашние задания")
    p.add_argument("--days", type=int, default=14)
    p.add_argument("--from", dest="from_date")
    p.add_argument("--to", dest="to_date")

    p = sub.add_parser(
        "attachments", parents=[common],
        help="вложения ДЗ: скачать в attachments/{предмет}/{дата}/ (аккуратно, с паузами)",
    )
    p.add_argument("--days", type=int, default=14)
    p.add_argument("--dir", default="./attachments", help="куда сохранять (по умолчанию ./attachments)")
    p.add_argument("--dry-run", action="store_true", help="только показать, что скачается (без загрузки)")
    p.add_argument(
        "--shape", action="store_true",
        help="показать структуру вложений (имена полей и обезличенные адреса, без значений)",
    )

    p = sub.add_parser("marks", parents=[common], help="оценки по предметам")

    p = sub.add_parser("date-marks", parents=[common], help="оценки за период")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--from", dest="from_date")
    p.add_argument("--to", dest="to_date")

    p = sub.add_parser("schedule-events", parents=[common], help="события расписания (с ДЗ/оценками)")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--from", dest="from_date")
    p.add_argument("--to", dest="to_date")

    sub.add_parser("all", parents=[common], help="всё сразу (расписание + ДЗ + оценки)")

    p = sub.add_parser("qr-login", parents=[common], help="интерактивный вход по QR-коду Mos ID")
    p.add_argument("--method", default="flash_call", choices=["flash_call", "sms", "email"])
    p.add_argument("--require-proxy", action="store_true", help="не начинать вход без явного MESH_PROXY")
    p.add_argument(
        "--show-tokens",
        action="store_true",
        help="напечатать токены целиком (по умолчанию скрыты — они и так сохранены в файл сессии)",
    )

    p = sub.add_parser("refresh", parents=[common], help="обновить токены")
    p.add_argument(
        "--show-tokens",
        action="store_true",
        help="напечатать токены целиком (по умолчанию скрыты — они и так сохранены в файл сессии)",
    )

    return parser


def _mask_token(value: str | None) -> str:
    """Токен для вывода в терминал: только длина (сам токен уже сохранён в файл сессии)."""
    return f"<скрыто: {len(value)} симв.>" if value else "(нет)"


def _tokens_result(client: "MeshClient", aupd: str, refresh: str | None, show: bool) -> dict:
    """Результат qr-login/refresh. Живые токены в терминал не печатаем без --show-tokens:
    вывод терминала часто попадает в скриншоты, логи и историю."""
    if show:
        return {"aupd_token": aupd, "aupd_refresh_token": refresh}
    return {
        "aupd_token": _mask_token(aupd),
        "aupd_refresh_token": _mask_token(refresh),
        "saved_to": str(client.session_file),
        "note": "токены сохранены в файл сессии; напечатать их целиком — флаг --show-tokens",
    }


def _print_terminal_qr(link: str) -> None:
    """Нарисовать QR-код прямо в терминале (удобно при работе по SSH)."""
    try:
        import segno

        segno.make(link, error="m").terminal(compact=True)
    except ImportError:
        try:
            import qrcode
            qr = qrcode.QRCode(border=2)
            qr.add_data(link)
            qr.make(fit=True)
            qr.print_ascii(invert=True)
        except ImportError:
            pass  # The link is printed by the caller even without QR libraries.


async def _read_verification_code(method: str = "flash_call") -> str:
    """Mos ID's second factor is separate from old app/Telegram codes."""
    import getpass
    length = 4 if method == "flash_call" else 6
    prompt = ("Последние 4 цифры номера входящего звонка Mos ID: " if method == "flash_call"
              else f"Код подтверждения Mos ID ({length} цифр, {method}): ")
    while True:
        code = (await asyncio.to_thread(getpass.getpass, prompt)).strip()
        if code.isdigit() and len(code) == length:
            register_secret(code)
            return code
        print(f"Нужно ввести {length} цифр подтверждения Mos ID.", flush=True)


async def _run_cli(args: argparse.Namespace) -> Any:
    if args.command == "doctor":
        import mesh_doctor

        argv = ["--json"] if args.json else []
        if args.skip_network:
            argv.append("--skip-network")
        if args.token:
            argv += ["--token", args.token]
        return {"doctor_exit_code": mesh_doctor.main(argv)}

    if args.command == "qr-login":
        if (args.require_proxy or _require_proxy()) and not _proxy():
            raise ValueError("Для входа через прокси задайте MESH_PROXY в .env или окружении. Прямой запрос не выполнялся.")
        route = "MESH_PROXY" if _proxy() else "HTTP(S)_PROXY из окружения (MESH_TRUST_ENV=1)" if _trust_env() else "прямое подключение: MESH_PROXY не задан"
        print(f"Маршрут запросов МЭШ: {route}", flush=True)
        print(f"Получаю QR Mos ID (не более {args.timeout:g} с)...", flush=True)
    client = MeshClient(
        aupd_token="" if args.command == "qr-login" else args.token,
        aupd_refresh_token="" if args.command == "qr-login" else args.refresh_token,
        auto_load_session=args.command != "qr-login",
        student_id=args.student_id,
        session_file=args.session_file,
        timeout=args.timeout,
    )
    await client.connect()

    try:
        cmd = args.command

        if cmd == "info":
            result = await client.get_base_info()
        elif cmd == "students":
            result = await client.list_students()
        elif cmd == "select-student":
            await client.select_student(args.id)
            client.save_session()
            result = {"student_id": args.id, "saved": True}
        elif cmd == "lessons":
            if args.from_date and args.to_date:
                fd = _parse_date(args.from_date)
                td = _parse_date(args.to_date)
                # get_lessons expects dates list; build range
                dates = []
                d = fd
                while d <= td:
                    dates.append(d)
                    d += timedelta(days=1)
                result = await client.get_lessons(dates=dates)
            else:
                result = await client.get_lessons(days=args.days)
        elif cmd == "homework":
            if args.from_date and args.to_date:
                result = await client.get_homework(
                    from_date=_parse_date(args.from_date),
                    to_date=_parse_date(args.to_date),
                )
            else:
                result = await client.get_homework(days=args.days)
        elif cmd == "attachments":
            import mesh_attachments as attachments

            homework = await client.get_homework(days=args.days)
            if args.shape:
                result = {"структура_вложений": attachments.describe_shape(homework)}
            elif args.dry_run:
                result = attachments.plan_downloads(homework, args.dir)
            else:
                result = await client.download_homework_attachments(homework, save_dir=args.dir)
        elif cmd == "marks":
            result = await client.get_marks()
        elif cmd == "date-marks":
            if args.from_date and args.to_date:
                result = await client.get_date_marks(
                    from_date=_parse_date(args.from_date),
                    to_date=_parse_date(args.to_date),
                )
            else:
                result = await client.get_date_marks(days=args.days)
        elif cmd == "schedule-events":
            if args.from_date and args.to_date:
                result = await client.get_schedule_events(
                    from_date=_parse_date(args.from_date),
                    to_date=_parse_date(args.to_date),
                )
            else:
                result = await client.get_schedule_events(days=args.days)
        elif cmd == "all":
            result = await client.get_all()
        elif cmd == "qr-login":
            link, expires = await client.start_qr_login(return_type="link", timeout=args.timeout)
            print(
                "Подтвердите вход в Mos ID: отсканируйте QR-код приложением Mos.ru на телефоне "
                "или откройте ссылку на телефоне, где оно установлено."
            )
            _print_terminal_qr(link)
            print(f"Ссылка: {link}")
            print(f"Истекает: {datetime.fromtimestamp(expires).isoformat()}")
            print("Жду подтверждения входа...", flush=True)
            aupd, refresh = await client.wait_qr_login(
                expires, verification_method=args.method,
                get_code=lambda: _read_verification_code(args.method),
            )
            print("Вход выполнен. Токены сохранены в", client.session_file)
            result = _tokens_result(client, aupd, refresh, args.show_tokens)
        elif cmd == "refresh":
            aupd, refresh = await client.refresh()
            result = _tokens_result(client, aupd, refresh, args.show_tokens)
        else:
            raise ValueError(f"Неизвестная команда: {cmd}")

        return result
    finally:
        await client.close()


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        source = load_dotenv(args.env_file or ".env")
        if args.env_file and source is None:
            raise ValueError("Указанный --env-file не найден или недоступен")
        if args.command == "qr-login":
            print(f"Настройки: {source.absolute() if source else 'переменные окружения; .env не найден'}", flush=True)
        result = asyncio.run(_run_cli(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        print(f"Ошибка: {scrub_secrets(exc)}", file=sys.stderr)
        hint = error_hint(exc)
        if hint:
            print(f"Подсказка: {hint}", file=sys.stderr)
        print(
            f"Диагностика: {sys.executable} {Path(__file__).resolve().with_name('mesh_doctor.py')} --skip-network",
            file=sys.stderr,
        )
        return 1

    if isinstance(result, dict) and "doctor_exit_code" in result:
        return int(result["doctor_exit_code"])

    text = json.dumps(result, ensure_ascii=False, indent=2 if args.pretty else None)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"Сохранено в {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
