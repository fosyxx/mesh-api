#!/usr/bin/env python3
"""mesh_doctor.py — диагностика окружения и доступа к API МЭШ.

Скрипт не требует установленных зависимостей (только стандартная библиотека),
поэтому его можно запускать даже на сервере, где mosdiary ещё не установлен.

Запуск:
    python3 mesh_doctor.py                # полная проверка
    python3 mesh_doctor.py --token TOKEN  # проверить конкретный токен
    python3 mesh_doctor.py --json         # вывод в JSON (для CI/ботов)

Что проверяется:
    1. Версия Python (mosdiary требует 3.11+)
    2. Установленные пакеты и совместимость версии mosdiary с этим кодом
    3. Переменные окружения / файл сессии / наличие токена
    4. DNS-резолв school.mos.ru, login.mos.ru, www.mos.ru
    5. TCP-соединение на 443 (IPv4 и IPv6 отдельно)
    6. TLS-рукопожатие и проверка сертификатов (системный CA vs certifi)
    7. Реальный HTTP-запрос к API тем же способом, что и у клиента
    8. Сравнение с curl (как в вашем скриншоте) и с aiohttp (как в клиенте)
    9. Проверка токена: 200 = живой, 401 = истёк, 403 = заблокирован
   10. Расхождение часов сервера с часами МЭШ (ломает TLS и подпись токена)
   11. Если задан MESH_PROXY: работает ли прокси (логин/пароль, CONNECT на 443)
       и достаёт ли он до МЭШ — теми же способами, что и демон (aiohttp, curl)
   12. Порт HTTP API демона: свободен ли он, кто его занял, какой порт свободен
   13. Вложения ДЗ: каталог, права, место на диске, пауза после 429/403

Отчёт можно публиковать: токены, логины/пароли прокси и тела ответов не
печатаются (весь вывод проходит через scrub()).

Код возврата: 0 — всё в порядке, 1 — есть критичные проблемы, 2 — есть предупреждения.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, NamedTuple
from mesh_session import read_session, SessionStorageError

# --- константы -------------------------------------------------------------

HOSTS = ("school.mos.ru", "login.mos.ru", "www.mos.ru", "ya.ru")
API_URL = "https://school.mos.ru/api/family/web/v1/profile"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
PYTHON_MIN = (3, 11)
MOSDIARY_MIN = (0, 3, 2)  # начиная с 0.3.2 клиент умеет aupd_refresh_token

# Признаки антибот-заглушки (Raptor/Qrator и подобные) вместо JSON-ответа
ANTIBOT_MARKERS = (
    "raptor",
    "qrator",
    "captcha",
    "challenge",
    "jschl",
    "ddos-guard",
    "access denied",
    "доступ ограничен",
    "подозрительная активность",
    "вы не робот",
    "подтвердите, что запросы отправляли вы",
    "checking your browser",
    "cf-chl",
    "px-captcha",
    "perimeterx",
)

RESET, BOLD, GREEN, YELLOW, RED, CYAN, DIM = (
    "\033[0m",
    "\033[1m",
    "\033[32m",
    "\033[33m",
    "\033[31m",
    "\033[36m",
    "\033[2m",
)

LEVEL_COLORS = {"ok": GREEN, "warn": YELLOW, "fail": RED, "info": CYAN}
LEVEL_MARKS = {"ok": "✔", "warn": "⚠", "fail": "✖", "info": "•"}


# --- отчёт -----------------------------------------------------------------


class Doctor:
    """Собирает результаты проверок и печатает их.

    Весь вывод проходит через scrub(): токены, логины/пароли прокси и прочие
    зарегистрированные секреты не попадут ни в консоль, ни в JSON-отчёт.
    """

    def __init__(self, use_color: bool = True, quiet: bool = False) -> None:
        self.use_color = use_color
        self.quiet = quiet  # --json: печатаем только итоговый JSON
        self.soft = False  # True: ошибки прямого соединения не считаются проблемой
        self.via_proxy = False  # МЭШ доступен через прокси (для итоговой строки)
        self.findings: list[dict[str, Any]] = []
        self._section = ""

    # -- вывод --
    def _print(self, text: str = "") -> None:
        if not self.quiet:
            print(text)

    def _c(self, text: str, color: str) -> str:
        if not self.use_color:
            return text
        return f"{color}{text}{RESET}"

    def section(self, title: str) -> None:
        title = scrub(title)
        self._section = title
        self._print()
        self._print(self._c(f"── {title} " + "─" * max(0, 58 - len(title)), BOLD))

    def add(self, level: str, title: str, detail: str = "", hint: str = "") -> None:
        title, detail, hint = scrub(title), scrub(detail), scrub(hint)
        if self.soft and level in ("fail", "warn"):
            # МЭШ доступен через прокси — сбой прямого соединения не мешает работе
            level = "info"
            title = f"{title} — напрямую, на работу через прокси не влияет"
            hint = ""
        self.findings.append(
            {
                "level": level,
                "section": self._section,
                "title": title,
                "detail": detail,
                "hint": hint,
            }
        )
        mark = self._c(LEVEL_MARKS.get(level, "•"), LEVEL_COLORS.get(level, ""))
        line = f"  {mark} {title}"
        if detail:
            line += f"\n      {self._c(detail, DIM)}"
        self._print(line)
        if hint:
            self._print(f"      → {self._c(hint, CYAN)}")

    def ok(self, title: str, detail: str = "") -> None:
        self.add("ok", title, detail)

    def info(self, title: str, detail: str = "") -> None:
        self.add("info", title, detail)

    def warn(self, title: str, detail: str = "", hint: str = "") -> None:
        self.add("warn", title, detail, hint)

    def fail(self, title: str, detail: str = "", hint: str = "") -> None:
        self.add("fail", title, detail, hint)

    # -- итог --
    def summary(self, network_checked: bool = True) -> int:
        fails = [f for f in self.findings if f["level"] == "fail"]
        warns = [f for f in self.findings if f["level"] == "warn"]
        self._print()
        self._print(self._c("═" * 62, BOLD))
        self._print(self._c("ИТОГ", BOLD))
        self._print(self._c("═" * 62, BOLD))
        if not fails and not warns:
            if self.via_proxy:
                self._print(
                    self._c(
                        "✔ Всё в порядке: МЭШ доступен через прокси (MESH_PROXY), токен рабочий.",
                        GREEN,
                    )
                )
            elif network_checked:
                self._print(self._c("✔ Всё в порядке: окружение готово, API МЭШ отвечает.", GREEN))
            else:
                self._print(self._c("✔ Локальные проверки пройдены (сеть не проверялась).", GREEN))
            return 0
        shown_hints: set[str] = set()

        def show(f: dict[str, Any]) -> None:
            self._print(f"  • {f['title']}")
            hint = f.get("hint")
            if hint and hint not in shown_hints:  # одинаковую подсказку печатаем один раз
                shown_hints.add(hint)
                self._print(f"    → {hint}")

        if fails:
            self._print(self._c(f"✖ Критичных проблем: {len(fails)}", RED))
            for f in fails:
                show(f)
        if warns:
            self._print(self._c(f"⚠ Предупреждений: {len(warns)}", YELLOW))
            for f in warns:
                show(f)
        self._print()
        self._print("Подробности: python3 mesh_doctor.py --json")
        return 1 if fails else 2


# --- секреты: ничего конфиденциального в отчёт не попадает ---------------------

_SECRETS: set[str] = set()
_MIN_SECRET_LEN = 4
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s'\"<>@]*@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*")
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=\-]{8,}")
_COOKIE_RE = re.compile(r"(?i)\b(aupd_(?:refresh_)?token\s*[=:]\s*)[^\s;,'\"]+")
# urllib/yarl при кривом адресе прокси пишут в ошибку кусок пароля: «...as 'w'»
_PORT_ERR_RE = re.compile(r"(Port could not be cast to integer value as )'[^']*'")
_SECRET_ENV_NAMES = (
    "MESH_AUPD_TOKEN", "MESH_AUPD_REFRESH_TOKEN", "AUPD_TOKEN", "AUPD_REFRESH_TOKEN",
    "MOSDIARY_TOKEN",
)
_SECRET_KEY_RE = re.compile(r"(?i)(token|secret|passw|pwd|cookie|api_?key)")
_BORING_VALUES = {"0", "1", "true", "false", "yes", "no", "on", "off"}
_PROXY_VARS = (
    "MESH_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
    "ALL_PROXY", "all_proxy",
)


def _secret_variants(value: str) -> set[str]:
    """Значение в «сыром», url-кодированном и раскодированном виде."""
    from urllib.parse import quote, unquote

    value = value.strip()
    return {v for v in (value, quote(value, safe=""), unquote(value)) if len(v) >= _MIN_SECRET_LEN}


def register_secret(value: str | None) -> None:
    """Запомнить значение, которое нельзя печатать."""
    if value and isinstance(value, str):
        _SECRETS.update(_secret_variants(value))


def _split_proxy(url: str | None) -> tuple[str, bool, str, str]:
    """Разобрать адрес прокси вручную: (схема, есть_логин, userinfo, хост:порт).

    urlparse тут не годится: на «сыром» пароле со спецсимволами он бросает
    ValueError, в тексте которого оказывается кусок пароля.
    """
    raw = (url or "").strip()
    scheme, sep, rest = raw.partition("://")
    if not sep:
        scheme, rest = "http", raw
    userinfo, at, hostport = rest.rpartition("@")
    hostport = re.split(r"[/?#]", hostport, maxsplit=1)[0]
    return scheme.lower(), bool(at), userinfo, hostport


def proxy_userinfo(url: str | None) -> tuple[str, str]:
    """(логин, пароль) из URL прокси — в том виде, как записаны в URL."""
    _scheme, has_auth, userinfo, _hostport = _split_proxy(url)
    if not has_auth:
        return "", ""
    user, _, password = userinfo.partition(":")
    return user, password


def scrub(text: Any) -> str:
    """Убрать из строки всё секретное: токены, логины/пароли прокси, Bearer/JWT."""
    text = "" if text is None else str(text)
    if not text:
        return text
    for secret in sorted(_SECRETS, key=len, reverse=True):
        if secret in text:
            text = text.replace(secret, "***")
    text = _URL_USERINFO_RE.sub(r"\1***:***@", text)
    text = _JWT_RE.sub("<jwt скрыт>", text)
    text = _BEARER_RE.sub(r"\1***", text)
    text = _COOKIE_RE.sub(r"\1***", text)
    text = _PORT_ERR_RE.sub(r"\1'***'", text)
    return text


def collect_secrets(token: str | None, env_values: dict[str, str]) -> None:
    """Зарегистрировать все секреты, которые доктор может встретить в выводе."""
    register_secret(token)
    register_secret(os.getenv("ACCOUNTS_KEY"))
    for previous in (os.getenv("ACCOUNTS_PREVIOUS_KEYS") or "").split(","):
        register_secret(previous.strip())
    for name in _SECRET_ENV_NAMES:
        register_secret(os.getenv(name))
        register_secret(env_values.get(name))
    for key, value in env_values.items():
        if _SECRET_KEY_RE.search(key) and value.strip().lower() not in _BORING_VALUES:
            register_secret(value)
    for var in _PROXY_VARS:
        for value in (os.getenv(var), env_values.get(var)):
            user, password = proxy_userinfo(value)
            register_secret(user)
            register_secret(password)
    session = Path(os.getenv("MESH_SESSION_FILE", str(Path.home() / ".mesh_session.json")))
    try:
        data = read_session(session)
        for key, value in data.items():
            if "token" in str(key).lower() and isinstance(value, str):
                register_secret(value)
    except (OSError, ValueError, AttributeError, SessionStorageError):
        pass


# --- утилиты ----------------------------------------------------------------


def parse_version(raw: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in raw.split("."):
        num = ""
        for ch in chunk:
            if ch.isdigit():
                num += ch
            else:
                break
        if not num:
            break
        parts.append(int(num))
    return tuple(parts)


def load_dotenv(path: str = ".env") -> tuple[Path | None, dict[str, str]]:
    """Прочитать .env так же, как демон и CLI (текущая папка → папка скрипта).

    Поддерживаются `KEY=value`, `export KEY=value` и значения в кавычках.
    """
    values: dict[str, str] = {}
    if os.getenv("MESH_ISOLATED") == "1":
        return None, values
    for candidate in (Path(path), Path(__file__).resolve().parent / path):
        if not candidate.is_file():
            continue
        try:
            text = candidate.read_text(encoding="utf-8")
        except OSError:
            continue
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
                values[key] = value
        return candidate, values
    return None, {}


class ProxyInfo(NamedTuple):
    url: str
    source: str  # имя переменной, откуда взят адрес
    via_env: bool  # True: адрес из HTTPS_PROXY при MESH_TRUST_ENV=1 (а не из MESH_PROXY)


def resolve_proxy(env_values: dict[str, str]) -> tuple[ProxyInfo | None, str | None]:
    """Прокси, которым реально воспользуется клиент (те же правила, что в mesh_client).

    * MESH_PROXY — используется всегда;
    * HTTPS_PROXY — только при MESH_TRUST_ENV=1 (aiohttp сам переменные окружения не читает).

    Второй элемент — имя переменной с прокси, которую клиент ИГНОРИРУЕТ (для предупреждения).
    """

    def get(name: str) -> str:
        return (os.getenv(name) or env_values.get(name) or "").strip()

    explicit = get("MESH_PROXY")
    if explicit:
        return ProxyInfo(explicit, "MESH_PROXY", False), None
    trust = get("MESH_TRUST_ENV").lower() in {"1", "true", "yes", "on"}
    for name in ("HTTPS_PROXY", "https_proxy"):
        value = get(name)
        if value:
            if trust:
                return ProxyInfo(value, name, True), None
            return None, name
    return None, None


def inspect_proxy_url(url: str) -> tuple[str, list[str]]:
    """Что записано в адресе прокси (без раскрытия значений) и что в нём подозрительно."""
    raw = url.strip()
    problems: list[str] = []
    scheme = raw.split("://", 1)[0].lower() if "://" in raw else ""
    if not scheme:
        problems.append("в адресе нет схемы — допишите http:// (или socks5://)")
    elif scheme not in ("http", "https", "socks5", "socks5h", "socks4"):
        problems.append(f"схема {scheme}:// не поддерживается — нужны http:// или socks5://")
    user, password = proxy_userinfo(raw)
    has_userinfo = "@" in raw.split("://", 1)[-1]
    if not has_userinfo:
        summary = "логин и пароль в адресе не указаны"
    elif user and password:
        summary = "логин и пароль указаны"
    elif user:
        summary = "указан логин, пароль пустой"
    else:
        summary = "логин пустой"
    userinfo = f"{user}:{password}"
    if re.search(r"%(?![0-9A-Fa-f]{2})", userinfo):
        problems.append("в логине/пароле есть символ % без кода — запишите его как %25")
    if re.search(r"[/?#]", userinfo):
        problems.append(
            "в логине/пароле есть символ / ? или # — запишите его как %2F, %3F или %23, "
            "иначе адрес прокси разбирается неверно"
        )
    if "@" in user or "@" in password:
        problems.append(
            "в логине/пароле есть символ @ — запишите его как %40, иначе разные "
            "программы могут разобрать адрес по-разному"
        )
    return summary, problems


def parse_proxy(proxy_url: str) -> tuple[str, int] | None:
    """Достать host:port из URL прокси."""
    scheme, _has_auth, _userinfo, hostport = _split_proxy(proxy_url)
    match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", hostport) or re.fullmatch(
        r"([^:\s\[\]]+)(?::(\d+))?", hostport
    )
    if not match:
        return None
    default_port = 443 if scheme == "https" else 1080 if scheme.startswith("socks") else 80
    return match.group(1), int(match.group(2) or default_port)


_ACCESS_NAMES = ("MESH_AUPD_TOKEN", "AUPD_TOKEN", "MOSDIARY_TOKEN")
_REFRESH_NAMES = ("MESH_AUPD_REFRESH_TOKEN", "AUPD_REFRESH_TOKEN")


class TokenChoice(NamedTuple):
    access_raw: str | None
    access_source: str
    refresh_raw: str | None
    refresh_source: str
    note: str  # какой источник выбран и почему ("" — если выбирать было не из чего)
    stale_other: bool  # во втором источнике лежат другие (более старые) токены


def _env_lookup(names: tuple[str, ...], env_values: dict[str, str] | None) -> tuple[str | None, str]:
    """Значение из переменных окружения, затем из .env: (значение, источник)."""
    if os.getenv("MESH_ISOLATED") == "1":
        return None, ""
    for name in names:
        value = os.getenv(name)
        if value and value.strip():
            return value.strip(), f"переменная {name}"
    for name in names:
        value = (env_values or {}).get(name)
        if value and value.strip():
            return value.strip(), f"файл .env ({name})"
    return None, ""


def read_session_tokens() -> tuple[str | None, str | None, Path]:
    """(access, refresh, путь) из файла сессии."""
    session = Path(os.getenv("MESH_SESSION_FILE", str(Path.home() / ".mesh_session.json")))
    try:
        data = read_session(session)
        access = str(data.get("aupd_token") or "") or None
        refresh = str(data.get("aupd_refresh_token") or "") or None
        return access, refresh, session
    except (OSError, ValueError, AttributeError, SessionStorageError):
        return None, None, session


def cookie_value(text: str | None, name: str) -> str | None:
    """Достать значение cookie `name` из строки вида «a=1; name=XYZ; b=2» (или None)."""
    match = re.search(rf"(?:^|[;\s]){re.escape(name)}\s*=\s*([^;\s]+)", text or "")
    return match.group(1) if match else None


def clean_token(value: str | None, cookie: str = "aupd_token") -> str | None:
    """Та же очистка, что делает клиент: «Bearer …», «aupd_token=…», строка Cookie, кавычки, «;»."""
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


def _token_stamp(raw: str | None, cookie: str = "aupd_token") -> float:
    """Метка свежести токена: exp (или iat) из JWT, 0 — если это не JWT."""
    info = inspect_token(raw, cookie)
    return float(info.expires or info.issued or 0.0) if info.kind == "jwt" else 0.0


def choose_tokens(explicit: str | None, env_values: dict[str, str] | None) -> TokenChoice:
    """Выбрать токены ТАК ЖЕ, как это делает демон.

    Если токены есть и в .env/окружении, и в файле сессии, берётся пара, где токен свежее
    (по сроку exp); если сравнить нельзя — файл сессии. После `qr-login` и автообновления
    свежая пара лежит именно в файле сессии, а строки в .env устаревают.
    """
    env_access, env_access_src = _env_lookup(_ACCESS_NAMES, env_values)
    env_refresh, env_refresh_src = _env_lookup(_REFRESH_NAMES, env_values)
    if not env_refresh:  # в поле access могли вставить целую строку Cookie — refresh берём из неё
        extracted = cookie_value(env_access, "aupd_refresh_token")
        if extracted:
            env_refresh, env_refresh_src = extracted, f"{env_access_src}, строка Cookie"
    ses_access, ses_refresh, ses_path = read_session_tokens()
    ses_refresh_src = f"файл {ses_path}"

    if explicit:
        refresh, refresh_src = cookie_value(explicit, "aupd_refresh_token"), "аргумент --token"
        if not refresh:
            refresh, refresh_src = env_refresh or ses_refresh, (
                env_refresh_src if env_refresh else ses_refresh_src
            )
        return TokenChoice(explicit.strip(), "аргумент --token", refresh, refresh_src, "", False)

    use_session = False
    stale_other = False
    note = ""
    if ses_access and env_access:
        if clean_token(ses_access) == clean_token(env_access):
            use_session = False  # один и тот же токен
        else:
            use_session = _token_stamp(env_access) <= _token_stamp(ses_access)
            stale_other = True
            note = (
                "токены взяты из файла сессии: они свежее, чем в .env"
                if use_session
                else "токены взяты из .env: они свежее, чем в файле сессии"
            )
    elif ses_access and not env_access:
        use_session = True
    if use_session:
        return TokenChoice(ses_access, f"файл {ses_path}", ses_refresh, ses_refresh_src, note, stale_other)
    return TokenChoice(env_access, env_access_src, env_refresh, env_refresh_src, note, stale_other)


# --- анализ токена: локально, без сети, без раскрытия содержимого ---------------

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SAFE_CLAIM_RE = re.compile(r"^[A-Za-z0-9:/._\-]{1,80}$")
# ожидаемая длина подписи JWT (base64url без «=») для типовых алгоритмов
_JWT_SIG_LENGTHS: dict[str, tuple[int, ...]] = {
    "HS256": (43,), "HS384": (64,), "HS512": (86,),
    "RS256": (342, 683), "RS384": (342, 683), "RS512": (342, 683),
    "PS256": (342, 683), "PS384": (342, 683), "PS512": (342, 683),
    "ES256": (86,), "ES384": (128,), "ES512": (176,), "EdDSA": (86,),
}

# состояние для вердиктов «сервер вернул 401»: результат анализа токена и наличие refresh
_STATE: dict[str, Any] = {"token_info": None, "has_refresh": False}


class TokenInfo(NamedTuple):
    kind: str  # "empty" | "jwt" | "opaque"
    problems: tuple[str, ...]  # настоящие ошибки записи/копирования (клиент их не исправит)
    fixed: tuple[str, ...]  # артефакты копирования, которые клиент уберёт сам
    alg: str | None
    issued: float | None
    expires: float | None
    claims: tuple[str, ...]  # только ИМЕНА полей payload — значения могут быть личными
    issuer: str | None  # iss/aud/azp — только «безопасные» значения
    audience: str | None
    is_refresh: bool


def _b64url_json(segment: str) -> dict[str, Any] | None:
    import base64

    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _safe_claim(value: Any) -> str | None:
    """Значение iss/aud/azp, если оно похоже на идентификатор сервиса, иначе «(скрыто)»."""
    if value is None:
        return None
    items = value if isinstance(value, list) else [value]
    shown: list[str] = []
    for item in items[:4]:
        if isinstance(item, str) and _SAFE_CLAIM_RE.match(item):
            shown.append(item)
        else:
            return "(скрыто)"
    return ", ".join(shown) or None


def inspect_token(value: str | None, cookie: str = "aupd_token") -> TokenInfo:
    """Разобрать токен локально: формат, ошибки копирования, JWT-сроки (iat/exp)."""
    raw = (value or "").strip()
    if not raw:
        return TokenInfo("empty", (), (), None, None, None, (), None, None, False)

    token = clean_token(raw, cookie) or ""
    fixed: list[str] = []
    if token != raw:
        if re.search(rf"(?:^|[;\s]){re.escape(cookie)}\s*=", raw):
            fixed.append(
                f"в значении есть «{cookie}=…» (имя cookie или целая строка Cookie) — "
                "клиент возьмёт из неё только токен"
            )
        elif raw.lower().startswith("bearer "):
            fixed.append("значение начинается со слова «Bearer» — клиент его уберёт")
        else:
            fixed.append("по краям значения лишние кавычки, «;» или пробелы — клиент их уберёт")

    problems: list[str] = []
    if re.search(r"\s", token):
        problems.append(
            "внутри токена есть пробел или перенос строки — похоже, токен вставился с разрывом"
        )
    if "%" in token:
        problems.append("в токене есть «%» — похоже, скопировано url-кодированное значение")

    parts = token.split(".")
    header = payload = None
    if len(parts) == 3 and parts[0] and parts[1] and all(
        _B64URL_RE.match(p) for p in parts if p
    ):
        header, payload = _b64url_json(parts[0]), _b64url_json(parts[1])
    if header is None or payload is None:
        if token.startswith("eyJ"):
            problems.append(
                "токен начинается как JWT (eyJ…), но не разбирается — скорее всего, он "
                "повреждён или обрезан при копировании"
            )
        return TokenInfo(
            "opaque", tuple(problems), tuple(fixed), None, None, None, (), None, None, False
        )

    alg = header.get("alg") if isinstance(header.get("alg"), str) else None
    sig_len = len(parts[2])
    if alg and alg.lower() != "none":
        expected = _JWT_SIG_LENGTHS.get(alg)
        if sig_len == 0:
            problems.append("у токена нет подписи — он обрезан при копировании")
        elif expected and sig_len not in expected:
            problems.append(
                f"длина подписи ({sig_len} симв.) необычна для {alg} "
                f"(ожидается {' или '.join(str(n) for n in expected)}) — токен мог обрезаться "
                "при копировании"
            )

    def number(key: str) -> float | None:
        raw_value = payload.get(key)
        if isinstance(raw_value, (int, float)) and not isinstance(raw_value, bool):
            return raw_value / 1000.0 if raw_value > 1e11 else float(raw_value)
        return None

    marks = " ".join(
        str(item).lower()
        for item in (
            header.get("typ"),
            payload.get("typ"),
            payload.get("token_type"),
            payload.get("token_use"),
        )
        if item
    )
    return TokenInfo(
        "jwt",
        tuple(problems),
        tuple(fixed),
        alg,
        number("iat"),
        number("exp"),
        tuple(sorted(str(k) for k in payload)),
        _safe_claim(payload.get("iss")),
        _safe_claim(payload.get("aud")),
        "refresh" in marks,
    )


def human_duration(seconds: float) -> str:
    seconds = int(abs(seconds))
    if seconds < 90:
        return f"{seconds} с"
    minutes = seconds // 60
    if minutes < 120:
        return f"{minutes} мин"
    hours, rest = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} ч {rest} мин" if rest else f"{hours} ч"
    return f"{hours // 24} дн {hours % 24} ч"


def reissue_hint(has_refresh: bool) -> str:
    """Что делать, если токен отклонён или истёк."""
    if has_refresh:
        return (
            "попробуйте обновить: python3 mesh_client.py refresh; если и refresh-токен "
            "отклонён — войдите через QR: python3 mesh_client.py qr-login"
        )
    return (
        "войдите через QR прямо на сервере: python3 mesh_client.py qr-login — это отдельная "
        "сессия (access + refresh токены): браузер её не перебьёт, а демон дальше сам "
        "обновляет токены"
    )


NO_REFRESH_HINT = (
    "получите пару токенов через QR: python3 mesh_client.py qr-login — он сохранит access и "
    "refresh в файл сессии, и дальше демон обновляет их сам"
)


def report_token(
    doc: "Doctor",
    label: str,
    info: TokenInfo,
    has_refresh: bool,
    refresh_kind: bool = False,
) -> None:
    """Показать результат локального анализа токена (без значений и личных данных).

    refresh_kind=True — это сам refresh-токен (для него подсказки и проверки другие).
    """
    reissue = (
        "refresh-токен больше не годится — войдите заново через QR: "
        "python3 mesh_client.py qr-login"
        if refresh_kind
        else reissue_hint(has_refresh)
    )
    for note in info.fixed:
        doc.warn(
            f"{label}: в записи лишнее (клиент исправит само)",
            note,
            "лучше поправить .env: оставьте только значение токена",
        )
    for problem in info.problems:
        doc.warn(f"{label}: запись выглядит неправильно", problem)
    if info.kind == "opaque":
        doc.info(
            f"{label}: формат — не JWT",
            "срок действия по самому токену определить нельзя",
        )
        return
    if info.kind != "jwt":
        return

    details = []
    if info.issuer:
        details.append(f"iss={info.issuer}")
    if info.audience:
        details.append(f"aud={info.audience}")
    details.append("поля: " + ", ".join(info.claims))
    doc.info(f"{label}: JWT, алгоритм {info.alg or '?'}", "; ".join(details))

    now = time.time()
    if info.expires is None:
        doc.info(f"{label}: в токене нет поля exp — срок действия по нему определить нельзя")
    elif info.expires <= now:
        doc.fail(
            f"{label} истёк {human_duration(now - info.expires)} назад",
            "по полю exp в самом токене",
            reissue,
        )
    else:
        left = info.expires - now
        detail = (
            f"выдан {human_duration(now - info.issued)} назад; " if info.issued else ""
        ) + f"истекает через {human_duration(left)}"
        if info.issued:
            detail += f" (срок жизни {human_duration(info.expires - info.issued)})"
        if left < 600:
            doc.warn(f"{label} скоро истечёт", detail, reissue)
        else:
            doc.ok(f"{label}: срок действия не вышел", detail)
    if info.is_refresh and not refresh_kind:
        doc.fail(
            f"{label} похож на REFRESH-токен",
            "в поле access-токена должен лежать aupd_token, а не refresh",
            "возьмите cookie aupd_token (не aupd_refresh_token) с school.mos.ru",
        )


def token_rejected_details() -> tuple[str, str]:
    """(пояснение, подсказка) для вердикта «сервер вернул 401» с учётом анализа токена."""
    info: TokenInfo | None = _STATE["token_info"]
    hint = reissue_hint(bool(_STATE["has_refresh"]))
    now = time.time()
    if info is None or info.kind == "empty":
        return "сервер не принял токен", hint
    if info.problems:
        return (
            "в записи токена есть ошибки (см. раздел «Конфигурация») — исправьте их и повторите",
            hint,
        )
    if info.kind == "jwt" and info.expires is not None:
        if info.expires <= now:
            return (
                f"по полю exp токен истёк {human_duration(now - info.expires)} назад — "
                "это и есть причина",
                hint,
            )
        return (
            "срок действия по полю exp ещё не вышел, но сервер токен не принял. Частые "
            "причины: токен заменён новым (если сессия открыта в браузере, страница сама "
            "обновляет токены, и скопированный устаревает), токен обрезан при копировании "
            "либо взят не с school.mos.ru",
            hint,
        )
    return "сервер не принял токен; срок действия по самому токену определить нельзя", hint


def is_token_revoked(body: str | None) -> bool:
    """Ответ 403 с token_revoked: сервер отозвал токен (это НЕ антибот и не блокировка по IP)."""
    return "token_revoked" in (body or "").lower()


def looks_like_antibot(body: str) -> list[str]:
    low = body.lower()
    return [m for m in ANTIBOT_MARKERS if m in low]


def mask_secret(value: str | None) -> str:
    """Скрыть секрет: показать только длину и короткий отпечаток-хеш.

    Хеш нужен, чтобы можно было сравнить «тот же ли токен» в двух запусках,
    не раскрывая само значение.
    """
    if value is None:
        return "(не задан)"
    value = value.strip()
    if not value:
        return "(пусто)"
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
    return f"<скрыто: {len(value)} симв., sha256:{digest}>"


def mask_proxy(url: str) -> str:
    """Скрыть логин и пароль в URL прокси, оставив схему, хост и порт."""
    if not (url or "").strip():
        return "(пусто)"
    scheme, has_auth, _userinfo, hostport = _split_proxy(url)
    if not hostport:
        return "<скрыто>"
    return f"{scheme}://***:***@{hostport}" if has_auth else f"{scheme}://{hostport}"


def describe_body(body: str, limit: int = 220) -> str:
    """Короткое описание ответа БЕЗ содержимого (в отчёте могут быть личные данные)."""
    if not body:
        return "(пустое тело)"
    text = body.strip()
    try:
        data = json.loads(text)
    except ValueError:
        markers = looks_like_antibot(text)
        if markers:
            return f"HTML-заглушка антибота, маркеры: {', '.join(markers[:4])}"
        return f"не-JSON ответ, {len(text)} симв."
    if isinstance(data, dict):
        return f"JSON, ключи: {', '.join(list(data)[:10])}"
    if isinstance(data, list):
        return f"JSON-массив, элементов: {len(data)}"
    return f"JSON, тип: {type(data).__name__}"


# --- проверки ---------------------------------------------------------------


def check_python(doc: Doctor) -> None:
    doc.section("Окружение: Python")
    version = platform.python_version()
    info = f"{version} ({platform.python_implementation()}) на {platform.system()}"
    if sys.version_info >= PYTHON_MIN:
        doc.ok(f"Python {version}", info)
    else:
        doc.fail(
            f"Python {version} — слишком старый",
            info,
            "mosdiary требует Python 3.11+. Установите 3.11+ и пересоздайте venv: "
            "apt install python3.11 python3.11-venv && python3.11 -m venv .venv && "
            ". .venv/bin/activate && pip install -r requirements.txt",
        )


def check_packages(doc: Doctor) -> None:
    doc.section("Зависимости")
    from importlib import metadata

    for pkg in ("mosdiary", "aiohttp", "pydantic", "fastapi", "uvicorn"):
        try:
            ver = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            if pkg == "mosdiary":
                doc.fail(
                    "mosdiary не установлен",
                    "импорт `from mosdiary import MOSDiaryClient` упадёт с ModuleNotFoundError",
                    "pip install -r requirements.txt  (нужен Python 3.11+ и работающий pip)",
                )
            else:
                doc.warn(
                    f"{pkg} не установлен",
                    "нужен только для части функционала",
                    f"pip install {pkg}",
                )
            continue
        doc.ok(f"{pkg} {ver}")

    # совместимость mosdiary с этим кодом
    try:
        ver = metadata.version("mosdiary")
        parsed = parse_version(ver)
        if parsed < MOSDIARY_MIN:
            doc.fail(
                f"mosdiary {ver} несовместим с кодом",
                f"нужен mosdiary >= {'.'.join(map(str, MOSDIARY_MIN))}: "
                "в старых версиях нет параметра aupd_refresh_token и "
                "refresh_session() возвращает строку, а не пару токенов",
                "pip install -U 'mosdiary>=0.3.2'",
            )
        else:
            doc.ok(f"mosdiary {ver} совместим с mesh_client.py")
            try:
                import mosdiary as _md

                attr = getattr(_md, "__version__", None)
                if attr and attr != ver:
                    doc.info(
                        f"внимание: атрибут mosdiary.__version__ = {attr} устарел в самом пакете",
                        f"установленная версия — {ver} (определяется через importlib.metadata)",
                    )
            except Exception:  # noqa: BLE001
                pass
    except metadata.PackageNotFoundError:
        pass

    # реальная проверка совместимости API клиента
    try:
        import inspect

        from mosdiary import MOSDiaryClient

        params = inspect.signature(MOSDiaryClient.__init__).parameters
        if "aupd_refresh_token" in params:
            doc.ok("MOSDiaryClient принимает aupd_refresh_token")
        else:
            doc.fail(
                "MOSDiaryClient не принимает aupd_refresh_token",
                "MeshClient упадёт с TypeError при создании",
                "pip install -U 'mosdiary>=0.3.2'",
            )
    except Exception as exc:  # noqa: BLE001
        doc.fail(f"Не удалось импортировать mosdiary: {exc}", repr(exc), "pip install -r requirements.txt")

    # CA-хранилища: curl и Python могут использовать разные
    try:
        import certifi

        doc.info(f"certifi CA-файл: {certifi.where()}")
    except Exception:  # noqa: BLE001
        doc.info("certifi не установлен (Python использует системные сертификаты)")

    for var in ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        if os.getenv(var):
            doc.info(f"{var}={os.environ[var]}")


def ownership_warning(
    euid: int | None = None, owner_uid: int | None = None, home: str | None = None
) -> tuple[str, str, str] | None:
    """(заголовок, пояснение, подсказка), если запуск от root, а проект принадлежит другому пользователю."""
    try:
        import pwd

        euid = os.geteuid() if euid is None else euid
        owner_uid = Path(__file__).resolve().parent.stat().st_uid if owner_uid is None else owner_uid
    except (ImportError, AttributeError, OSError):
        return None
    if euid != 0 or owner_uid == 0:
        return None
    try:
        owner = pwd.getpwuid(owner_uid).pw_name
    except KeyError:
        owner = str(owner_uid)
    home = home or os.path.expanduser("~")
    return (
        f"Запущено от root, а проект принадлежит пользователю {owner}",
        f"здесь HOME={home}, поэтому файл сессии ищется в {home}/.mesh_session.json, а демон "
        f"(от {owner}) использует домашний каталог {owner}; файлы, созданные от root (кэш, лог, "
        f"сессия), потом станут недоступны для {owner}",
        f"запускайте от того же пользователя, что и демон: sudo -u {owner} python3 mesh_doctor.py "
        f"(а mesh_client.py и mesh_daemon.py — python из вашего venv)",
    )


def other_session_files(
    current: Path, bases: tuple[Path, ...] = (Path("/home"), Path("/root"))
) -> list[Path]:
    """Файлы сессии других пользователей (видны только то, что доступно для чтения каталога)."""
    found: list[Path] = []
    for base in bases:
        try:
            homes = [base] if base.name == "root" else sorted(d for d in base.iterdir() if d.is_dir())
        except OSError:
            continue
        for home in homes:
            candidate = home / ".mesh_session.json"
            try:
                if candidate.exists() and candidate != current:
                    found.append(candidate)
            except OSError:
                pass
    return found


def check_user(doc: Doctor) -> None:
    """Раздел появляется, только если есть что сказать: запуск от root в чужом проекте."""
    warning = ownership_warning()
    if warning is None:
        return
    doc.section("Пользователь и права")
    doc.warn(*warning)


def session_write_problem(session: Path) -> str | None:
    """Почему обновлённые токены не удастся записать в файл сессии (None — всё в порядке)."""
    try:
        if session.exists():
            if not os.access(session, os.W_OK):
                return f"нет прав на запись в файл {session}"
            return None  # файл доступен для записи — клиент запишет хотя бы напрямую
        directory = session.parent
        while not directory.exists() and directory != directory.parent:
            directory = directory.parent
        if not os.access(directory, os.W_OK | os.X_OK):
            return f"нет прав на запись в каталог {directory}"
    except OSError as exc:
        return str(exc)
    return None


def check_config(
    doc: Doctor,
    token: str | None,
    token_source: str,
    env_file: Path | None,
    env_values: dict[str, str],
    refresh: str | None = None,
    refresh_source: str = "",
    token_raw: str | None = None,
    refresh_raw: str | None = None,
    choice: TokenChoice | None = None,
) -> ProxyInfo | None:
    doc.section("Конфигурация")
    if env_file is not None:
        doc.info(f"Файл .env: {env_file}", f"переменных: {len(env_values)}")
    else:
        doc.info("Файл .env не найден")

    raw_token = env_values.get("MESH_AUPD_TOKEN")
    if raw_token is not None and not raw_token.strip():
        doc.fail(
            "MESH_AUPD_TOKEN в .env пустой",
            "демон запустится, но не сможет обратиться к МЭШ",
            "впишите токен (python3 mesh_client.py qr-login) или удалите эту строку, "
            "чтобы работал токен из ~/.mesh_session.json",
        )

    token_info = inspect_token(token_raw if token_raw is not None else token)
    _STATE["token_info"] = token_info
    _STATE["has_refresh"] = bool(refresh)
    if token:
        doc.ok("Токен найден", f"источник: {token_source}, значение: {mask_secret(token)}")
        if choice is not None and choice.note:
            doc.info(
                choice.note,
                "демон выбирает так же: берёт пару, где токен свежее"
                + (
                    "; устаревшие строки MESH_AUPD_TOKEN / MESH_AUPD_REFRESH_TOKEN в .env "
                    "можно удалить — они больше не нужны"
                    if "файла сессии" in choice.note.split(":")[0]
                    else ""
                ),
            )
        report_token(doc, "Токен", token_info, bool(refresh))
        if refresh:
            doc.ok(
                "Refresh-токен найден",
                f"источник: {refresh_source}, значение: {mask_secret(refresh)}",
            )
            if refresh.strip() == token.strip():
                doc.fail(
                    "Access- и refresh-токены совпадают",
                    "в обоих полях лежит одно и то же значение",
                    "access — это cookie aupd_token, refresh — cookie aupd_refresh_token",
                )
            else:
                report_token(
                    doc,
                    "Refresh-токен",
                    inspect_token(
                        refresh_raw if refresh_raw is not None else refresh, "aupd_refresh_token"
                    ),
                    True,
                    refresh_kind=True,
                )
        else:
            remaining = (
                token_info.expires - time.time()
                if token_info.kind == "jwt" and token_info.expires is not None
                else None
            )
            long_lived = remaining is not None and remaining > 3 * 86400
            (doc.info if long_lived else doc.warn)(
                "Refresh-токена нет — демон не сможет обновлять токен сам",
                "access-токен живёт ограниченное время; когда оно выйдет, данные перестанут "
                "обновляться",
                "" if long_lived else NO_REFRESH_HINT,
            )
    else:
        doc.warn(
            "Токен не найден",
            "проверка авторизации будет пропущена",
            "передайте --token <aupd_token> или задайте MESH_AUPD_TOKEN, "
            "либо выполните: python3 mesh_client.py qr-login",
        )

    proxy, ignored_env_proxy = resolve_proxy(env_values)
    if proxy:
        doc.info(f"Прокси: {proxy.source}={mask_proxy(proxy.url)}", "логин/пароль скрыты")
    elif ignored_env_proxy:
        doc.warn(
            f"Задан {ignored_env_proxy}, но клиент его не использует",
            "aiohttp сам не читает переменные окружения с прокси",
            "задайте MESH_PROXY=http://логин:пароль@хост:порт (приоритетно) "
            "или включите MESH_TRUST_ENV=1",
        )
    else:
        doc.info("Прокси не задан — запросы к МЭШ идут напрямую")
    for var in ("NO_PROXY", "no_proxy", "MESH_TRUST_ENV"):
        value = os.getenv(var) or env_values.get(var)
        if value:
            doc.info(f"{var}={value}")

    session = Path(os.getenv("MESH_SESSION_FILE", str(Path.home() / ".mesh_session.json")))
    if session.exists():
        try:
            data = read_session(session)
            keys = ", ".join(sorted(data))
            doc.ok(f"Файл сессии {session}", f"поля: {keys}")
        except (ValueError, OSError, SessionStorageError):
            doc.warn(f"Файл сессии {session} недоступен", "Проверьте ключи шифрования и права файла", "Не удаляйте рабочую сессию; повторное подключение — через аккаунт")
    else:
        others = other_session_files(session)
        if others:
            doc.warn(
                f"Файл сессии {session} не найден, но есть у другого пользователя",
                ", ".join(str(path) for path in others),
                "вы запустили доктор не от того пользователя, под которым работает демон: "
                "запустите от него (sudo -u <имя> python3 mesh_doctor.py) или укажите файл: "
                "MESH_SESSION_FILE=<путь из списка выше>",
            )
        else:
            doc.info(f"Файл сессии {session} отсутствует (это нормально, если есть env-переменные)")
    write_problem = session_write_problem(session)
    if write_problem:
        doc.warn(
            "Обновлённые токены не удастся сохранить",
            write_problem,
            "иначе после перезапуска демона понадобится новый вход (qr-login): исправьте права "
            "или задайте другой файл — MESH_SESSION_FILE=/путь/к/файлу.json",
        )

    return proxy


def _curl_quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def curl_probe(
    token: str | None,
    proxy_url: str | None = None,
    timeout: int = 20,
    write_out: str = "%{http_code}|%{time_total}",
) -> dict[str, Any]:
    """Запрос к API через curl.

    Токен и прокси передаются через stdin (`curl -K -`), а не в аргументах —
    иначе они видны в `ps` всем пользователям сервера.
    """
    lines = [
        "silent",
        "show-error",
        f"max-time = {timeout}",
        'output = "/dev/null"',
        f"write-out = {_curl_quote(write_out)}",
        f"url = {_curl_quote(API_URL)}",
        f"user-agent = {_curl_quote(USER_AGENT)}",
        f"header = {_curl_quote('Accept: application/json, text/plain, */*')}",
        f"header = {_curl_quote('X-mes-subsystem: familyweb')}",
    ]
    if proxy_url:
        lines.append(f"proxy = {_curl_quote(proxy_url)}")
    if token:
        lines.append(f"header = {_curl_quote('Authorization: Bearer ' + token)}")
        lines.append(f"header = {_curl_quote('Cookie: aupd_token=' + token)}")
    try:
        proc = subprocess.run(
            ["curl", "-K", "-"],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=timeout + 10,
        )
    except subprocess.TimeoutExpired:
        return {"status": 0, "proxy_status": 0, "out": "", "error": f"curl не ответил за {timeout} с"}
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    match = re.search(r"(?<!\d)(\d{3})(?!\d)", out)
    status = int(match.group(1)) if match else 0
    tunnel = re.search(r"CONNECT tunnel failed, response (\d{3})", err)
    elapsed: float | None = None
    if write_out == "%{http_code}|%{time_total}":
        try:
            elapsed = float(out.split("|")[1])
        except (IndexError, ValueError):
            elapsed = None
    return {
        "status": status,
        "proxy_status": int(tunnel.group(1)) if tunnel else 0,
        "out": out,
        "error": err if proc.returncode != 0 else "",
        "elapsed": elapsed,
    }


def aiohttp_probe(
    token: str | None,
    proxy_url: str | None = None,
    trust_env: bool = False,
    socks_url: str | None = None,
    timeout: int = 25,
) -> dict[str, Any]:
    """Запрос к API так же, как это делает клиент (aiohttp, куки + Bearer)."""
    import asyncio

    import aiohttp

    async def run() -> dict[str, Any]:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/plain, */*",
            "X-mes-subsystem": "familyweb",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        connector = None
        if socks_url:
            from aiohttp_socks import ProxyConnector

            connector = ProxyConnector.from_url(socks_url)
        started = time.time()
        async with aiohttp.ClientSession(
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
            trust_env=trust_env,
            connector=connector,
        ) as session:
            try:
                async with session.get(
                    API_URL,
                    cookies={"aupd_token": token} if token else None,
                    proxy=proxy_url,
                ) as resp:
                    body = await resp.text()
                    return {
                        "status": resp.status,
                        "body": body,
                        "proxy_status": 0,
                        "error": "",
                        "elapsed": time.time() - started,
                    }
            except aiohttp.ClientHttpProxyError as exc:
                return {
                    "status": 0,
                    "body": "",
                    "proxy_status": int(exc.status),
                    "error": f"{type(exc).__name__}: {exc}",
                    "elapsed": time.time() - started,
                }
            except Exception as exc:  # noqa: BLE001
                if isinstance(exc, (ValueError, aiohttp.InvalidURL)):
                    # в тексте таких ошибок бывает кусок пароля — не печатаем его
                    message = "адрес прокси не удалось разобрать (спецсимволы в логине/пароле?)"
                else:
                    message = str(exc) or f"нет ответа за {timeout} с"
                return {
                    "status": 0,
                    "body": "",
                    "proxy_status": 0,
                    "error": f"{type(exc).__name__}: {message}",
                    "elapsed": time.time() - started,
                }

    return asyncio.run(run())


PROXY_407_HINT = (
    "проверьте по порядку: (1) логин и пароль в кабинете провайдера прокси; "
    "(2) нет ли в пароле символов @ : / # ? % — их нужно кодировать "
    "(%40 %3A %2F %23 %3F %25); (3) если провайдер выдаёт доступ по IP — добавьте "
    "IP этого сервера в белый список; (4) не закончился ли оплаченный период"
)


def check_proxy(doc: Doctor, proxy: ProxyInfo, token: str | None) -> bool:
    """Проверить прокси так же, как им пользуется демон (aiohttp) и как это делает curl.

    Возвращает True, если через прокси удалось получить HTTP-ответ от МЭШ
    (не заглушку антибота) — то есть сеть настроена правильно.
    """
    doc.section(f"Проверка через прокси ({mask_proxy(proxy.url)})")
    origin = proxy.source + (" + MESH_TRUST_ENV=1" if proxy.via_env else "")
    doc.info(f"Источник адреса: {origin}")
    auth_summary, problems = inspect_proxy_url(proxy.url)
    doc.info(f"Авторизация в адресе прокси: {auth_summary}")
    for problem in problems:
        doc.warn("Подозрительная запись прокси", problem)

    endpoint = parse_proxy(proxy.url)
    if endpoint is None:
        doc.fail(
            "Не удалось разобрать адрес прокси",
            "проверьте формат MESH_PROXY",
            "формат: http://логин:пароль@хост:порт или socks5://логин:пароль@хост:порт",
        )
        return False
    host, port = endpoint
    try:
        with socket.create_connection((host, port), timeout=8):
            doc.ok(f"Прокси доступен: {host}:{port}")
    except OSError as exc:
        doc.fail(
            f"Прокси недоступен: {host}:{port}",
            f"{type(exc).__name__}: {exc}",
            "проверьте адрес и порт прокси и то, что фаервол VPS не режет исходящие "
            "соединения на этот порт",
        )
        return False

    scheme = proxy.url.split("://", 1)[0].lower() if "://" in proxy.url else "http"
    is_socks = scheme.startswith("socks")

    probes: list[tuple[str, dict[str, Any]]] = []
    if shutil.which("curl"):
        probes.append(("curl", curl_probe(token, proxy_url=proxy.url)))

    aio: dict[str, Any] | None = None
    aiohttp_ready = True
    try:
        import aiohttp  # noqa: F401
    except Exception:  # noqa: BLE001
        aiohttp_ready = False
        doc.fail(
            "aiohttp не установлен — демон через прокси работать не сможет",
            hint="pip install -r requirements.txt",
        )
    if aiohttp_ready and is_socks:
        try:
            import aiohttp_socks  # noqa: F401
        except ImportError:
            aiohttp_ready = False
            doc.fail(
                "Для socks-прокси нужен пакет aiohttp-socks",
                "без него клиент не сможет ходить через этот прокси",
                "pip install aiohttp-socks",
            )
    if aiohttp_ready:
        aio = aiohttp_probe(
            token,
            proxy_url=None if (proxy.via_env or is_socks) else proxy.url,
            trust_env=proxy.via_env,
            socks_url=proxy.url if is_socks else None,
        )
        probes.append(("aiohttp (так ходит демон)", aio))

    for label, res in probes:
        if res["status"]:
            took = res.get("elapsed")
            detail = f"{took:.2f} c" if isinstance(took, float) else ""
            doc.ok(f"{label}: через прокси получен HTTP {res['status']}", detail)
        elif res["proxy_status"]:
            doc.info(f"{label}: прокси ответил {res['proxy_status']} на соединение с МЭШ")
        else:
            doc.info(f"{label}: ответа нет", (res["error"] or "")[:250])

    answered = [res for _, res in probes if res["status"]]
    if not answered:
        if aio is None and not aiohttp_ready:
            return False  # причина уже показана выше (нет aiohttp / aiohttp-socks)
        codes = {res["proxy_status"] for _, res in probes if res["proxy_status"]}
        socks_auth_failed = is_socks and any(
            re.search(r"(?i)authentication failure|rejected by the socks|auth\w* (fail|reject)", res["error"])
            for _, res in probes
        )
        if socks_auth_failed:
            doc.fail(
                "SOCKS5-прокси отклонил логин/пароль",
                "прокси жив, но не принимает те данные, с которыми к нему обращаются",
                PROXY_407_HINT,
            )
        elif 407 in codes:
            extra = (
                "в адресе прокси нет логина и пароля, а прокси требует авторизацию. "
                if "не указаны" in auth_summary
                else ""
            )
            doc.fail(
                "Прокси отклонил логин/пароль (407 Proxy Authentication Required)",
                "прокси жив, но не принимает те данные, с которыми к нему обращаются",
                extra + PROXY_407_HINT,
            )
        elif codes:
            code = sorted(codes)[0]
            doc.fail(
                f"Прокси ответил {code} на соединение с school.mos.ru:443",
                hint="прокси не пускает на этот адрес или не может до него достучаться — "
                "нужен прокси с российским IP и доступом к school.mos.ru",
            )
        elif problems:
            doc.fail(
                "Запрос через прокси не отправился: адрес прокси записан неверно",
                "; ".join(problems),
                "закодируйте спецсимволы в логине/пароле (@ → %40, : → %3A, / → %2F, "
                "# → %23, ? → %3F, % → %25) и запустите доктор снова",
            )
        elif probes:
            doc.fail(
                "Через прокси нет ответа от school.mos.ru",
                "; ".join(res["error"][:150] for _, res in probes if res["error"]),
                "прокси принял соединение, но до МЭШ не достучался: он не в РФ или тоже "
                "блокируется (подсеть 94.79.51.0/24), либо не пускает CONNECT на порт 443",
            )
        return False

    curl_answered = any(label == "curl" and res["status"] for label, res in probes)
    if aio is not None and not aio["status"] and curl_answered:
        doc.fail(
            "curl через прокси работает, а aiohttp (как у демона) — нет",
            aio["error"][:250],
            "сам прокси исправен, проблема в Python-окружении: версия aiohttp, "
            "сертификаты (SSL_CERT_FILE) или переменные окружения",
        )
        return False

    status = aio["status"] if aio is not None and aio["status"] else answered[0]["status"]
    body = aio["body"] if aio is not None else ""
    if status == 403 and is_token_revoked(body):
        detail, hint = token_rejected_details()
        doc.fail(
            "Токен отозван сервером (403 token_revoked) — прокси при этом работает",
            "сервер отозвал токен: пару заменили новой (обновление по refresh, вход в другом "
            "месте) или сессию завершили. " + detail,
            hint,
        )
        return True  # сеть и прокси в порядке — проблема только в токене
    markers = looks_like_antibot(body)
    if status == 403 or markers:
        doc.fail(
            "Через прокси МЭШ отвечает 403/антибот-заглушкой",
            f"маркеры: {', '.join(markers[:6])}" if markers else describe_body(body),
            "IP этого прокси тоже блокируется защитой МЭШ — нужен прокси с «чистым» "
            "российским IP (лучше резидентный/мобильный)",
        )
        return False

    if status == 200:
        try:
            data = json.loads(body)
        except ValueError:
            data = {}
        children = len((data.get("children") or [])) if isinstance(data, dict) else 0
        doc.ok("Токен рабочий (HTTP 200)", f"профиль получен, детей в семье: {children}")
    elif status == 401:
        if token:
            detail, hint = token_rejected_details()
            doc.fail("Токен отклонён (401) — прокси при этом работает", detail, hint)
        else:
            doc.info("МЭШ ответил 401: токена нет — это ожидаемо, осталось получить токен")
    elif status == 429:
        doc.warn("МЭШ вернул 429 — слишком много запросов", "снизьте частоту опроса")
    elif status >= 500:
        doc.warn(f"МЭШ вернул {status} — ошибка на стороне МЭШ", "попробуйте позже")
    else:
        doc.warn(f"Неожиданный ответ МЭШ через прокси: {status}", describe_body(body))
    return True


def _port_error(host: str, port: int) -> str | None:
    """None — порт свободен; 'busy' — занят; 'denied' — нет прав (порты ниже 1024)."""
    import errno

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
        except OSError as exc:
            return "denied" if exc.errno == errno.EACCES else "busy"
    return None


def _free_port(host: str, avoid: tuple[int, ...] = ()) -> int:
    for candidate in (8001, 8081, 8090, 8765, 9000, 18000, 18080):
        if candidate not in avoid and _port_error(host, candidate) is None:
            return candidate
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _port_owner(port: int) -> str | None:
    """Кто слушает порт, по `ss` (без root виден только свой процесс)."""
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
    """Отвечает ли на порту демон МЭШ (по /status)."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # мимо прокси
        with opener.open(f"http://127.0.0.1:{port}/status", timeout=1.5) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return False
    return isinstance(data, dict) and "last_update" in data and "cache_dir" in data


def _daemon_lock_info() -> str | None:
    """Строка из замка работающего демона («pid N, порт P») или None, если демон не запущен."""
    try:
        import fcntl
    except ImportError:  # Windows
        return None
    session = Path(os.getenv("MESH_SESSION_FILE", str(Path.home() / ".mesh_session.json")))
    lock = session.with_name(session.name + ".lock")
    if not lock.exists():
        return None
    try:
        handle = open(lock, "a+", encoding="utf-8")
    except OSError:
        return None
    with handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:  # замок держит работающий демон
            handle.seek(0)
            return handle.read().strip() or "pid неизвестен"
        fcntl.flock(handle, fcntl.LOCK_UN)
    return None


def check_port(doc: Doctor) -> None:
    """Порт HTTP API демона: свободен ли он, кто его занял, запущен ли уже демон."""
    doc.section("Порт HTTP API демона")
    running = _daemon_lock_info()
    if (os.getenv("MESH_HTTP") or "1").strip().lower() in {"0", "false", "no", "off"}:
        doc.info("HTTP API отключён (MESH_HTTP=0) — порт демону не нужен")
        if running:
            doc.info(f"Демон МЭШ уже запущен ({running})")
        return
    raw = (os.getenv("MESH_PORT") or os.getenv("PORT") or "8000").strip()
    host = os.getenv("MESH_BIND_HOST") or "127.0.0.1"
    try:
        port = int(raw)
    except ValueError:
        doc.fail(
            f"Порт задан неверно: MESH_PORT={raw!r}",
            "ожидается число, например 8000",
            "поправьте MESH_PORT в .env",
        )
        return

    if running:
        match = re.search(r"порт (\d+)", running)
        daemon_port = int(match.group(1)) if match else None
        if daemon_port == port:
            doc.info(
                f"Порт {port} занимает запущенный демон МЭШ ({running})",
                "это нормально; второй экземпляр с той же сессией не стартует",
            )
        else:
            doc.info(
                f"Демон МЭШ уже запущен ({running})",
                "второй экземпляр с той же сессией не стартует — остановите прежний: "
                "kill <pid> (или systemctl stop mesh)",
            )
    if host in ("0.0.0.0", "::", ""):
        doc.info(
            "HTTP API слушает на всех интерфейсах и без пароля",
            "если бот на этом же сервере — задайте MESH_BIND_HOST=127.0.0.1, чтобы данные "
            "ребёнка (оценки, ДЗ, расписание) не были видны из интернета",
        )

    problem = _port_error(host, port)
    if problem is None:
        doc.ok(f"Порт {port} свободен — демон сможет его занять")
        return
    if running and re.search(rf"порт {port}\b", running):
        return  # порт держит сам демон — уже сказано выше
    free = _free_port(host, avoid=(port,))
    advice = (
        f"закрепить свободный порт: MESH_PORT={free} в .env (если ключ уже есть — поправьте "
        "строку; при повторе ключа действует последняя). Если HTTP API не нужен (бот читает "
        "файлы кэша) — MESH_HTTP=0"
    )
    if problem == "denied":
        doc.fail(
            f"Нет прав слушать порт {port}",
            "порты ниже 1024 доступны только root; демон поднимет API на запасном порту",
            advice,
        )
    elif _is_mesh_daemon(port):
        doc.warn(
            f"На порту {port} отвечает другой демон МЭШ",
            "возможно, прежний запуск из другого каталога или от другого пользователя; "
            "демон поднимет API на запасном порту",
            advice + "; прежний запуск можно остановить: pkill -f mesh_daemon.py",
        )
    else:
        owner = _port_owner(port)
        doc.warn(
            f"Порт {port} занят " + (f"процессом {owner}" if owner else "другим процессом"),
            f"сбору данных это не помешает: при старте демон поднимет HTTP API на запасном порту "
            f"(сейчас свободен {free}); запретить автоподбор — MESH_PORT_STRICT=1",
            advice,
        )


def check_attachments(doc: Doctor) -> None:
    """Вложения ДЗ: куда сохраняются, хватает ли прав и места, нет ли паузы. Только локально."""
    if (os.getenv("MESH_ATTACHMENTS") or "1").strip().lower() in {"0", "false", "no", "off"}:
        return  # отключено — раздел не нужен
    base = os.getenv("MESH_BOT_DIR") or os.getenv("MESH_CACHE_DIR") or "./mesh_cache"
    directory = Path(os.getenv("MESH_ATTACH_DIR") or Path(base) / "attachments")
    doc.section("Вложения ДЗ")
    doc.info(f"Каталог вложений: {directory}", "структура: <каталог>/{предмет}/{дата}/{файл}")
    probe = directory
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if not os.access(probe, os.W_OK | os.X_OK):
        doc.warn(
            f"Нет прав на запись в {probe}",
            "вложения не смогут сохраниться",
            "верните владельца пользователю демона: sudo chown -R <пользователь>: <каталог> "
            "или задайте MESH_ATTACH_DIR / отключите MESH_ATTACHMENTS=0",
        )
    else:
        try:
            free_mb = shutil.disk_usage(probe).free // (1024 * 1024)
            if free_mb < 200:
                doc.warn(f"На диске мало места: {free_mb} МБ", "вложения могут не поместиться")
            else:
                doc.ok(f"Каталог доступен для записи, свободно {free_mb} МБ")
        except OSError:
            pass
    try:
        index = json.loads((directory / ".attachments_index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        doc.info("Индекс вложений пока пуст (ничего ещё не скачивалось)")
        return
    files, failing = len(index.get("files") or {}), len(index.get("failures") or {})
    doc.info(f"Скачано файлов: {files}; с неудачными попытками: {failing}")
    until = index.get("cooldown_until")
    try:
        from datetime import datetime, timezone

        active = until and datetime.fromisoformat(until) > datetime.now(timezone.utc)
    except ValueError:
        active = False
    if active:
        doc.warn(
            f"Загрузка вложений на паузе до {until}",
            index.get("cooldown_reason") or "",
            "пауза включается при 429/403/странице защиты: сервер просил не торопиться — "
            "проверьте токен (python3 mesh_doctor.py) и не обходите паузу",
        )


def check_dns(doc: Doctor) -> dict[str, list[str]]:
    doc.section("DNS")
    resolved: dict[str, list[str]] = {}
    for host in HOSTS:
        try:
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            doc.fail(f"DNS не резолвит {host}", str(exc), "проверьте /etc/resolv.conf и DNS-сервер VPS")
            resolved[host] = []
            continue
        addrs = sorted({str(info[4][0]) for info in infos})
        resolved[host] = addrs
        v4 = [a for a in addrs if ":" not in a]
        v6 = [a for a in addrs if ":" in a]
        doc.ok(f"{host} → {', '.join(addrs)}", f"IPv4: {len(v4)}, IPv6: {len(v6)}")
    return resolved


def check_tcp(doc: Doctor, resolved: dict[str, list[str]]) -> None:
    doc.section("TCP-соединение (порт 443)")
    doc.info(
        "ya.ru — контрольный зонд: если он доступен, а school.mos.ru нет, "
        "то блокировка адресная (mos.ru/хостер), а не общая блокировка RU-сегмента",
    )
    for host in HOSTS:
        addrs = resolved.get(host) or []
        if not addrs:
            continue
        ok_addrs = []
        failed = []
        for addr in addrs:
            family = socket.AF_INET6 if ":" in addr else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(6)
            try:
                sock.connect((addr, 443))
                ok_addrs.append(addr)
            except OSError as exc:
                failed.append(f"{addr} ({type(exc).__name__})")
            finally:
                sock.close()
        if ok_addrs:
            doc.ok(f"{host}:443 доступен", ", ".join(ok_addrs))
        else:
            doc.fail(
                f"{host}:443 недоступен",
                ", ".join(failed),
                "порт 443 закрыт или packets дропаются — обычно это блокировка на стороне "
                "хостера/провайдера VPS или фильтрация по подсети. Проверьте маршрут: "
                f"mtr -T -P 443 -rwzc 10 {addrs[0]} ; решение — другой IP/провайдер "
                "или прокси с российским IP (MESH_PROXY)",
            )


def check_tls(doc: Doctor, resolved: dict[str, list[str]]) -> None:
    doc.section("TLS и сертификаты")
    for host in HOSTS:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert() or {}
                    not_after = cert.get("notAfter", "?")
                    issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "?")
                    doc.ok(
                        f"{host}: TLS {tls.version()}",
                        f"сертификат до {not_after}, издатель: {issuer}",
                    )
        except ssl.SSLCertVerificationError as exc:
            doc.fail(
                f"{host}: ошибка проверки сертификата",
                str(exc),
                "обновите системные сертификаты: "
                "apt update && apt install -y ca-certificates && update-ca-certificates "
                "(или задайте SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt)",
            )
        except ssl.SSLError as exc:
            doc.fail(
                f"{host}: TLS-ошибка",
                str(exc),
                "соединение до TCP есть, но TLS обрывается — чаще всего это DPI/фильтрация "
                "SNI на стороне хостера или блокировка подсети МЭШ. "
                "Проверить: curl -v --max-time 10 https://school.mos.ru/ ; "
                "помогает российский IP (MESH_PROXY) или VPN",
            )
        except OSError as exc:
            doc.warn(f"{host}: TLS-проверка не выполнена", str(exc))

    # По каждому IP отдельно: один битый адрес в DNS-балансировке лечится /etc/hosts
    for host in ("school.mos.ru", "login.mos.ru"):
        addrs = resolved.get(host) or []
        if not addrs:
            continue
        good: list[str] = []
        bad: list[str] = []
        for addr in addrs:
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((addr, 443), timeout=8) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as tls:
                        good.append(f"{addr} ({tls.version()})")
            except Exception as exc:  # noqa: BLE001
                bad.append(f"{addr} ({type(exc).__name__})")
        if good and bad:
            doc.warn(
                f"{host}: часть адресов не отвечает по TLS",
                f"работают: {', '.join(good)}; не работают: {', '.join(bad)}",
                "закрепите рабочий адрес в /etc/hosts: "
                f"echo '{good[0].split()[0]} {host}' >> /etc/hosts",
            )
        elif bad and not good:
            doc.fail(
                f"{host}: TLS не работает ни на одном адресе",
                ", ".join(bad),
                "подсеть МЭШ недоступна с этого IP — нужна смена адреса/провайдера "
                "или прокси с российским IP (MESH_PROXY)",
            )
        elif good:
            doc.ok(f"{host}: TLS работает на всех адресах", ", ".join(good))


def http_request(
    url: str,
    token: str | None,
    timeout: float = 15.0,
    verify: bool = True,
) -> dict[str, Any]:
    """HTTP-запрос средствами стандартной библиотеки (как curl, но без curl)."""
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "X-mes-subsystem": "familyweb",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    ctx = None
    if not verify:
        ctx = ssl._create_unverified_context()  # noqa: S323
    req = urllib.request.Request(url, headers=headers)
    if token:
        req.add_header("Cookie", f"aupd_token={token}")
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(200000).decode("utf-8", "replace")
            return {
                "status": resp.status,
                "headers": dict(resp.headers),
                "body": body,
                "elapsed": time.time() - started,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(200000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            pass
        return {
            "status": exc.code,
            "headers": dict(exc.headers or {}),
            "body": body,
            "elapsed": time.time() - started,
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": 0,
            "headers": {},
            "body": "",
            "elapsed": time.time() - started,
            "error": f"{type(exc).__name__}: {exc}",
        }


def check_http(doc: Doctor, token: str | None) -> dict[str, Any]:
    doc.section("HTTP-запрос к API МЭШ (как это делает клиент)")
    result = http_request(API_URL, token)
    if result["error"]:
        doc.fail(
            "Запрос к API не выполнился",
            result["error"],
            "проверьте сеть: curl -sS -o /dev/null -w '%{http_code}\\n' " + API_URL,
        )
        return result

    status = result["status"]
    headers = result["headers"]
    ctype = headers.get("Content-Type", "?")
    body = result["body"]
    doc.info(
        f"Ответ: HTTP {status}, {ctype}, {result['elapsed']:.2f} c",
        describe_body(body) if body else "(пустое тело)",
    )

    markers = looks_like_antibot(body)
    if markers:
        doc.fail(
            "API вернул антибот-заглушку вместо JSON",
            f"маркеры: {', '.join(markers[:6])}",
            "запрос заблокирован защитой (Raptor/Qrator) — для IP вашего VPS. "
            "Варианты: сменить IP/провайдера, пустить трафик через российский IP "
            "(MESH_PROXY=http://user:pass@host:port) или выполнять сбор на сервере в РФ.",
        )
    elif status == 200:
        doc.ok("API отвечает 200 и отдаёт JSON", "токен действителен")
    elif status == 401:
        if token:
            detail, hint = token_rejected_details()
            doc.fail("API вернул 401 — токен не принят", detail, hint)
        else:
            doc.info("API вернул 401: токена нет — это ожидаемо")
    elif status == 403 and is_token_revoked(body):
        detail, hint = token_rejected_details()
        doc.fail(
            "Токен отозван сервером (403 token_revoked)",
            "сервер отозвал токен: пару заменили новой или сессию завершили. " + detail,
            hint,
        )
    elif status == 403:
        doc.fail(
            "API вернул 403 — доступ запрещён",
            describe_body(body),
            "чаще всего это блокировка по IP/гео (антибот) либо нет прав на аккаунт. "
            "Проверьте curl с теми же заголовками; при антиботе поможет российский IP.",
        )
    elif status == 429:
        doc.warn("API вернул 429 — слишком много запросов", "снизьте частоту опроса")
    elif status >= 500:
        doc.warn(f"API вернул {status} — ошибка на стороне МЭШ", "попробуйте позже")
    else:
        doc.warn(f"Неожиданный статус {status}", describe_body(body))

    # расхождение часов
    date_header = headers.get("Date")
    if date_header:
        try:
            from email.utils import parsedate_to_datetime

            server_time = parsedate_to_datetime(date_header).timestamp()
            skew = abs(server_time - time.time())
            if skew > 60:
                doc.fail(
                    "Часы сервера расходятся с часами МЭШ",
                    f"расхождение {skew:.0f} c",
                    "включите NTP: timedatectl set-ntp true (или apt install ntpsec ntpsec-ntp "
                    "и systemctl enable --now ntpsec)",
                )
            else:
                doc.ok("Часы сервера синхронизированы", f"расхождение {skew:.0f} c")
        except Exception:  # noqa: BLE001
            pass
    return result


def check_curl(doc: Doctor, token: str | None) -> None:
    doc.section("Сравнение с curl")
    if not shutil.which("curl"):
        doc.info("curl не установлен — сравнение невозможно")
        return
    res = curl_probe(
        token,
        timeout=15,
        write_out="HTTP %{http_code} | %{content_type} | %{remote_ip} | %{time_total}s",
    )
    if res["error"] and not res["status"]:
        doc.fail("curl вернул ошибку", res["error"][:300])
        return
    doc.ok("curl отработал", res["out"])
    doc.info(
        "Подсказка",
        "если curl даёт 200/401, а Python — исключение, проблема в окружении Python "
        "(сертификаты, прокси, версия библиотеки), а не в сети",
    )


def check_aiohttp(doc: Doctor, token: str | None) -> None:
    doc.section("Проверка стека aiohttp (как в mosdiary)")
    try:
        import aiohttp
    except Exception as exc:  # noqa: BLE001
        doc.warn("aiohttp не установлен", repr(exc), "pip install aiohttp")
        return
    doc.ok(f"aiohttp {aiohttp.__version__}")

    import asyncio

    async def probe() -> dict[str, Any]:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/plain, */*",
            "X-mes-subsystem": "familyweb",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(headers=headers, timeout=timeout) as session:
            try:
                async with session.get(
                    API_URL, cookies={"aupd_token": token} if token else None
                ) as resp:
                    body = await resp.text()
                    return {"status": resp.status, "body": body, "error": None}
            except Exception as exc:  # noqa: BLE001
                return {"status": 0, "body": "", "error": f"{type(exc).__name__}: {exc}"}

    result = asyncio.run(probe())
    if result["error"]:
        doc.fail(
            "aiohttp не смог выполнить запрос",
            result["error"],
            "проверьте сертификаты (SSL_CERT_FILE), прокси (MESH_PROXY) и доступность school.mos.ru",
        )
        return
    status = result["status"]
    doc.ok(f"aiohttp получил HTTP {status}")
    markers = looks_like_antibot(result["body"])
    if markers:
        doc.fail(
            "aiohttp получил антибот-заглушку",
            f"маркеры: {', '.join(markers[:6])}",
            "тот же IP блокируется на уровне защиты; поможет российский IP (MESH_PROXY)",
        )
    if status == 401:
        doc.info("401 от aiohttp — это ожидаемо, если токен не передан или истёк")


def check_token_only(doc: Doctor, token: str | None) -> None:
    if not token:
        return
    doc.section("Авторизация")
    result = http_request(API_URL, token)
    if result["error"]:
        doc.fail("Проверка токена не выполнилась", result["error"])
        return
    status = result["status"]
    if status == 200:
        try:
            data = json.loads(result["body"])
        except ValueError:
            data = {}
        children = len((data.get("children") or []))
        doc.ok("Токен рабочий (HTTP 200)", f"профиль получен, детей в семье: {children}")
    elif status == 401:
        detail, hint = token_rejected_details()
        doc.fail("Токен отклонён (401)", detail, hint)
    elif status == 403 and is_token_revoked(result["body"]):
        detail, hint = token_rejected_details()
        doc.fail("Токен отозван сервером (403 token_revoked)", detail, hint)
    elif status == 403:
        doc.fail("Токен отклонён (403)", "блокировка или нет прав")
    else:
        doc.warn(f"Неожиданный ответ на проверку токена: {status}", describe_body(result["body"]))


# --- main -------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Диагностика окружения МЭШ (mosdiary + сеть + токен + прокси).",
    )
    parser.add_argument("--token", help="aupd_token для проверки авторизации")
    parser.add_argument("--json", action="store_true", help="вывести отчёт только в JSON")
    parser.add_argument("--no-color", action="store_true", help="без цветов")
    parser.add_argument(
        "--skip-network",
        action="store_true",
        help="только локальные проверки (окружение и конфигурация)",
    )
    args = parser.parse_args(argv)

    env_file, env_values = load_dotenv()
    # источник токена определяем до того, как .env попадёт в окружение, иначе значения из
    # .env выглядели бы как «переменная окружения»
    choice = choose_tokens(args.token, env_values)
    token_raw, token_source = choice.access_raw, choice.access_source
    refresh_raw, refresh_source = choice.refresh_raw, choice.refresh_source
    # как и клиент, очищаем вставленные значения от «Bearer», «aupd_token=», строки Cookie
    token = clean_token(token_raw)
    refresh = clean_token(refresh_raw, "aupd_refresh_token")
    for key, value in env_values.items():
        os.environ.setdefault(key, value)
    collect_secrets(token, env_values)  # с этого момента они вырезаются из любого вывода
    register_secret(token_raw)
    register_secret(refresh)
    register_secret(refresh_raw)
    doc = Doctor(
        use_color=not args.json and not args.no_color and sys.stdout.isatty(),
        quiet=args.json,
    )

    doc._print(
        "mesh_doctor: отчёт пригоден для публикации — токены, логины/пароли прокси "
        "и тела ответов скрыты."
    )

    check_python(doc)
    check_packages(doc)
    check_user(doc)
    proxy = check_config(
        doc, token, token_source, env_file, env_values, refresh, refresh_source,
        token_raw=token_raw, refresh_raw=refresh_raw, choice=choice,
    )

    check_port(doc)
    check_attachments(doc)

    proxy_ok = False
    if not args.skip_network:
        if proxy:
            # демон ходит именно через прокси — поэтому проверяем его первым
            proxy_ok = check_proxy(doc, proxy, token)
            doc.via_proxy = proxy_ok
            if proxy_ok:
                doc.section("Прямое соединение (мимо прокси, для справки)")
                doc.info(
                    "МЭШ доступен через прокси",
                    "недоступность школы напрямую не является ошибкой — демон ходит через MESH_PROXY",
                )
                doc.soft = True
        resolved = check_dns(doc)
        check_tcp(doc, resolved)
        check_tls(doc, resolved)
        check_http(doc, token)
        check_curl(doc, token)
        check_aiohttp(doc, token)
        if not proxy_ok:  # через прокси токен уже проверен выше
            check_token_only(doc, token)
        doc.soft = False

    if args.json:
        print(
            json.dumps(
                {
                    "findings": doc.findings,
                    "has_token": bool(token),
                    "has_refresh_token": bool(refresh),
                    "token_source": scrub(token_source),
                    "proxy": mask_proxy(proxy.url) if proxy else None,
                    "proxy_works": proxy_ok if proxy else None,
                    "python": platform.python_version(),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    return doc.summary(network_checked=not args.skip_network)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception:  # noqa: BLE001 — неожиданный сбой не должен показать секреты
        import traceback

        print("mesh_doctor: внутренняя ошибка (секреты в трассировке скрыты):", file=sys.stderr)
        print(scrub(traceback.format_exc()), file=sys.stderr)
        raise SystemExit(3)
