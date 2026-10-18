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

Код возврата: 0 — всё в порядке, 1 — есть критичные проблемы, 2 — есть предупреждения.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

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
    """Собирает результаты проверок и печатает их."""

    def __init__(self, use_color: bool = True) -> None:
        self.use_color = use_color
        self.findings: list[dict[str, Any]] = []
        self._section = ""

    # -- вывод --
    def _c(self, text: str, color: str) -> str:
        if not self.use_color:
            return text
        return f"{color}{text}{RESET}"

    def section(self, title: str) -> None:
        self._section = title
        print()
        print(self._c(f"── {title} " + "─" * max(0, 58 - len(title)), BOLD))

    def add(self, level: str, title: str, detail: str = "", hint: str = "") -> None:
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
        print(line)
        if hint:
            print(f"      → {self._c(hint, CYAN)}")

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
        print()
        print(self._c("═" * 62, BOLD))
        print(self._c("ИТОГ", BOLD))
        print(self._c("═" * 62, BOLD))
        if not fails and not warns:
            if network_checked:
                print(self._c("✔ Всё в порядке: окружение готово, API МЭШ отвечает.", GREEN))
            else:
                print(self._c("✔ Локальные проверки пройдены (сеть не проверялась).", GREEN))
            return 0
        if fails:
            print(self._c(f"✖ Критичных проблем: {len(fails)}", RED))
            for f in fails:
                print(f"  • {f['title']}")
                if f.get("hint"):
                    print(f"    → {f['hint']}")
        if warns:
            print(self._c(f"⚠ Предупреждений: {len(warns)}", YELLOW))
            for f in warns:
                print(f"  • {f['title']}")
                if f.get("hint"):
                    print(f"    → {f['hint']}")
        print()
        print("Подробности: python3 mesh_doctor.py --json")
        return 1 if fails else 2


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
    """Прочитать .env так же, как это делает демон (текущая папка → папка скрипта)."""
    values: dict[str, str] = {}
    for candidate in (Path(path), Path(__file__).resolve().parent / path):
        if not candidate.exists():
            continue
        try:
            for raw in candidate.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                values[key.strip()] = val.strip().strip('"').strip("'")
        except OSError:
            continue
        return candidate, values
    return None, {}


def parse_proxy(proxy_url: str) -> tuple[str, int] | None:
    """Достать host:port из URL прокси."""
    from urllib.parse import urlparse

    try:
        parsed = urlparse(proxy_url if "://" in proxy_url else f"http://{proxy_url}")
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return None
    if not host:
        return None
    return host, port


def read_token(explicit: str | None, env_values: dict[str, str] | None = None) -> tuple[str | None, str]:
    """Найти токен: явный аргумент -> env -> .env -> файл сессии."""
    if explicit:
        return explicit.strip(), "аргумент --token"
    for name in ("MESH_AUPD_TOKEN", "AUPD_TOKEN", "MOSDIARY_TOKEN"):
        value = os.getenv(name)
        if value and value.strip():
            return value.strip(), f"переменная {name}"
    for name in ("MESH_AUPD_TOKEN", "AUPD_TOKEN", "MOSDIARY_TOKEN"):
        value = (env_values or {}).get(name)
        if value and value.strip():
            return value.strip(), f"файл .env ({name})"
    session = Path(os.getenv("MESH_SESSION_FILE", str(Path.home() / ".mesh_session.json")))
    try:
        data = json.loads(session.read_text(encoding="utf-8"))
        token = data.get("aupd_token")
        if token:
            return str(token), f"файл {session}"
    except (OSError, ValueError):
        pass
    return None, ""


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
    from urllib.parse import urlparse

    raw = (url or "").strip()
    if not raw:
        return "(пусто)"
    try:
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    except ValueError:
        return "<скрыто>"
    if not parsed.hostname:
        return "<скрыто>"
    host = parsed.hostname
    if parsed.port:
        host = f"{host}:{parsed.port}"
    if parsed.username is None and parsed.password is None:
        return f"{parsed.scheme}://{host}"
    return f"{parsed.scheme}://***:***@{host}"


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


def check_config(
    doc: Doctor,
    token: str | None,
    token_source: str,
    env_file: Path | None,
    env_values: dict[str, str],
) -> str | None:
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

    if token:
        doc.ok("Токен найден", f"источник: {token_source}, значение: {mask_secret(token)}")
    else:
        doc.warn(
            "Токен не найден",
            "проверка авторизации будет пропущена",
            "передайте --token <aupd_token> или задайте MESH_AUPD_TOKEN, "
            "либо выполните: python3 mesh_client.py qr-login",
        )

    proxy = None
    for var in ("MESH_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        value = os.getenv(var) or env_values.get(var)
        if value and value.strip():
            proxy = value.strip()
            doc.info(f"{var}={mask_proxy(proxy)}", "логин/пароль скрыты")
            break
    for var in ("NO_PROXY", "no_proxy", "MESH_TRUST_ENV"):
        value = os.getenv(var) or env_values.get(var)
        if value:
            doc.info(f"{var}={value}")

    session = Path(os.getenv("MESH_SESSION_FILE", str(Path.home() / ".mesh_session.json")))
    if session.exists():
        try:
            data = json.loads(session.read_text(encoding="utf-8"))
            keys = ", ".join(sorted(data))
            doc.ok(f"Файл сессии {session}", f"поля: {keys}")
        except ValueError as exc:
            doc.warn(f"Файл сессии {session} повреждён", str(exc), f"rm {session} и войдите заново")
    else:
        doc.info(f"Файл сессии {session} отсутствует (это нормально, если есть env-переменные)")

    return proxy


def check_proxy(doc: Doctor, proxy_url: str) -> None:
    """Проверить, работает ли прокси и доходит ли через него МЭШ."""
    doc.section(f"Проверка через прокси ({mask_proxy(proxy_url)})")

    endpoint = parse_proxy(proxy_url)
    if endpoint is None:
        doc.fail("Не удалось разобрать адрес прокси", proxy_url, "формат: http://host:port или socks5://host:port")
        return
    host, port = endpoint
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(8)
    try:
        sock.connect((host, port))
        doc.ok(f"Прокси доступен: {host}:{port}")
    except OSError as exc:
        doc.fail(
            f"Прокси недоступен: {host}:{port}",
            f"{type(exc).__name__}: {exc}",
            "проверьте адрес/порт/логин прокси и то, что он разрешает CONNECT на 443",
        )
        return
    finally:
        sock.close()

    # HTTP через прокси (urllib) — так же, как это делает клиент с MESH_PROXY
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "X-mes-subsystem": "familyweb",
    }
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    req = urllib.request.Request(API_URL, headers=headers)
    try:
        with opener.open(req, timeout=25) as resp:
            body = resp.read(4000).decode("utf-8", "replace")
            doc.ok(f"Через прокси: HTTP {resp.status}", describe_body(body))
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(2000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            pass
        if exc.code == 401:
            doc.ok(
                "Через прокси: HTTP 401 — прокси работает, МЭШ отвечает",
                "нужен только валидный токен",
            )
        else:
            doc.warn(f"Через прокси: HTTP {exc.code}", describe_body(body))
    except Exception as exc:  # noqa: BLE001
        doc.fail(
            "Через прокси запрос не прошёл",
            f"{type(exc).__name__}: {exc}",
            "прокси не пускает CONNECT к school.mos.ru:443 — нужен другой прокси "
            "или российский IP (для socks5: MESH_PROXY=socks5://user:pass@host:port, "
            "в aiohttp socks5 поддерживается только с aiohttp-socks)",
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
        doc.fail(
            "API вернул 401 — токен не принят",
            "токен истёк или выдан для другого домена/устройства",
            "обновите токен: python3 mesh_client.py refresh (нужен aupd_refresh_token) "
            "или войдите заново: python3 mesh_client.py qr-login",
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
    import shutil
    import subprocess

    if not shutil.which("curl"):
        doc.info("curl не установлен — сравнение невозможно")
        return
    cmd = [
        "curl", "-sS", "-L", "--max-time", "15",
        "-o", "/dev/null",
        "-w", "HTTP %{http_code} | %{content_type} | %{remote_ip} | %{time_total}s",
        "-A", USER_AGENT,
    ]
    if token:
        cmd += ["-H", f"Authorization: Bearer {token}", "-H", f"Cookie: aupd_token={token}"]
    cmd.append(API_URL)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
    except subprocess.TimeoutExpired:
        doc.fail("curl завис на API-запросе", " ".join(cmd[:6]) + " ...", "проверьте доступность school.mos.ru")
        return
    if proc.returncode != 0:
        doc.fail("curl вернул ошибку", (proc.stderr or "").strip()[:300])
        return
    doc.ok("curl отработал", proc.stdout.strip())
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
        doc.fail("Токен отклонён (401)", "нужен новый aupd_token")
    elif status == 403:
        doc.fail("Токен отклонён (403)", "блокировка или нет прав")
    else:
        doc.warn(f"Неожиданный ответ на проверку токена: {status}", describe_body(result["body"]))


# --- main -------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Диагностика окружения МЭШ (mosdiary + сеть + токен).",
    )
    parser.add_argument("--token", help="aupd_token для проверки авторизации")
    parser.add_argument("--json", action="store_true", help="вывести отчёт в JSON")
    parser.add_argument("--no-color", action="store_true", help="без цветов")
    parser.add_argument(
        "--skip-network",
        action="store_true",
        help="только локальные проверки (окружение и конфигурация)",
    )
    args = parser.parse_args(argv)

    env_file, env_values = load_dotenv()
    for key, value in env_values.items():
        os.environ.setdefault(key, value)

    token, token_source = read_token(args.token, env_values)
    doc = Doctor(use_color=not args.json and not args.no_color and sys.stdout.isatty())

    if not args.json:
        print(
            "mesh_doctor: отчёт пригоден для публикации — токены, пароли прокси "
            "и тела ответов скрыты (показываются только длина и хеш)."
        )

    check_python(doc)
    check_packages(doc)
    proxy = check_config(doc, token, token_source, env_file, env_values)

    if not args.skip_network:
        resolved = check_dns(doc)
        check_tcp(doc, resolved)
        check_tls(doc, resolved)
        check_http(doc, token)
        check_curl(doc, token)
        check_aiohttp(doc, token)
        check_token_only(doc, token)
        if proxy:
            check_proxy(doc, proxy)

    if args.json:
        print(
            json.dumps(
                {
                    "findings": doc.findings,
                    "has_token": bool(token),
                    "token_source": token_source,
                    "python": platform.python_version(),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    return doc.summary(network_checked=not args.skip_network)


if __name__ == "__main__":
    raise SystemExit(main())
