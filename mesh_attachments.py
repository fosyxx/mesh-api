#!/usr/bin/env python3
"""mesh_attachments.py — вложения домашних заданий: поиск ссылок и аккуратное скачивание.

Что ожидает бот (в его папке проекта):

    homework.json                                   # список ДЗ: subject_name, date, homework, attachments (URL)
    attachments/{предмет}/{дата}/{имя_файла}        # скачанные файлы

Как достигается «незаметность» для МЭШ. Никаких обходов защиты — наоборот, вежливость:

  * ссылки берутся из уже полученного списка ДЗ: ни одного дополнительного запроса на поиск;
  * скачиваются только НОВЫЕ файлы. Лежащие на диске (и записанные в индексе) повторно не
    запрашиваются, никаких HEAD-проб;
  * строго по одному файлу, со случайными паузами (как человек, открывающий вложения по
    очереди), изредка — длинная пауза; лимиты за проход и за сутки, поэтому накопившийся
    «хвост» не качается пачкой;
  * на 429, 403 или страницу-заглушку — остановка и долгая пауза (хранится в индексе и
    переживает перезапуск). Ничего не «продавливается» и не обходится;
  * токен отправляется только на school.mos.ru и только по https. На сторонние хосты (файловое
    хранилище по редиректу) — без токена и cookie, поэтому редиректы обрабатываются вручную.

Модуль не зависит от mosdiary: сессию aiohttp и токен ему передаёт MeshClient.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import mimetypes
import os
import random
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

log = logging.getLogger("mesh_attachments")

BASE_URL = "https://school.mos.ru/"
REFERER = "https://school.mos.ru/"
# файл, прикреплённый к ответу ученика (адрес описан в клиентах МЭШ; строится по id вложения)
ANSWER_DOWNLOAD_URL = BASE_URL + "api/family/web/v1/homeworks/{entry}/attachment/{file_id}"
INDEX_NAME = ".attachments_index.json"
MAX_REDIRECTS = 5

# допустимые форматы вложений в МЭШ + частые прочие
FILE_EXTENSIONS = frozenset(
    ".pdf .doc .docx .rtf .odt .txt .xls .xlsx .csv .ods .ppt .pptx .pps .ppsx .jpeg .jpg .png "
    ".bmp .gif .tif .tiff .webp .heic .svg .zip .rar .7z .mp3 .wav .ogg .mp4 .mov .avi .mkv "
    ".djvu .epub .fb2 .odp".split()
)
# типы материалов, которые являются файлами (остальное — тесты, плееры, ссылки на библиотеку)
FILE_MATERIAL_TYPES = frozenset({"attachments", "attachment", "file", "files", "document", "documents"})
# типы ссылок «открыть в плеере/просмотрщике»: это не скачиваемый файл
PLAYER_URL_TYPES = frozenset({"player", "view", "preview"})
_FILE_ENDPOINT_RE = re.compile(r"/(attachments?|download|files?|filestorage)(/|$)", re.IGNORECASE)

_URL_KEYS = ("url", "link", "href", "download_url", "file_url", "path", "uri", "src")
_NAME_KEYS = ("file_name", "filename", "name", "title", "original_name", "display_name")
_SIZE_KEYS = ("file_size", "size")

_ANTIBOT_MARKERS = (
    "raptor", "captcha", "access denied", "доступ ограничен", "подозрительная активность",
    "вы не робот", "checking your browser", "qrator",
)


# ======================================================================================
#                                   разбор ссылок
# ======================================================================================


@dataclass(frozen=True)
class Attachment:
    """Одно вложение: куда идти и как назвать файл."""

    url: str  # абсолютный адрес
    name: str | None = None  # желаемое имя файла (из метаданных МЭШ)
    size: int | None = None
    origin: str = "attachments"  # attachments | materials
    kind: str | None = None  # тип материала в МЭШ

    @property
    def key(self) -> str:
        """Стабильный ключ: адрес без query (в подписанных ссылках query меняется)."""
        return _url_key(self.url)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"url": self.url, "origin": self.origin}
        if self.name:
            out["name"] = self.name
        if self.size:
            out["size"] = self.size
        if self.kind:
            out["kind"] = self.kind
        return out


def _url_key(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, "", ""))


def _abs_url(value: str | None) -> str | None:
    """Абсолютный http(s)-адрес или None (относительные — от school.mos.ru)."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.startswith("//"):
        text = "https:" + text
    elif text.startswith("/"):
        text = urljoin(BASE_URL, text)
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return text


def _looks_like_file_url(url: str) -> bool:
    path = urlsplit(url).path
    ext = os.path.splitext(unquote(path))[1].lower()
    return ext in FILE_EXTENSIONS or bool(_FILE_ENDPOINT_RE.search(path))


def _first_str(data: dict, keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _size_of(data: dict) -> int | None:
    for key in _SIZE_KEYS:
        value = data.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)) and value > 0:
            return int(value)
        if isinstance(value, str) and value.isdigit() and int(value) > 0:
            return int(value)
    return None


def _urls_in(data: dict, depth: int = 0) -> list[tuple[str, str | None]]:
    """Все (адрес, тип ссылки) в словаре: прямые поля, список urls[{url,type}], вложенный file."""
    found: list[tuple[str, str | None]] = []
    if depth > 2:
        return found
    for key in _URL_KEYS:
        value = data.get(key)
        if isinstance(value, str):
            found.append((value, None))
        elif isinstance(value, dict):
            found.extend(_urls_in(value, depth + 1))
    urls = data.get("urls")
    if isinstance(urls, list):
        for entry in urls:
            if isinstance(entry, str):
                found.append((entry, None))
            elif isinstance(entry, dict):
                url = _first_str(entry, ("url", "link", "href"))
                if url:
                    kind = entry.get("url_type") or entry.get("type")
                    found.append((url, str(kind).lower() if kind else None))
    nested = data.get("file")
    if isinstance(nested, dict):
        found.extend(_urls_in(nested, depth + 1))
    elif isinstance(nested, str):
        found.append((nested, None))
    return found


def extract_attachments(homework: dict, stats: Counter | None = None) -> list[Attachment]:
    """Найти в записи ДЗ ссылки на файлы (без обращений к сети).

    Источники: `attachments` (строки-URL, словари с url/link/path, а при наличии только id —
    адрес скачивания по id) и `materials` (материалы учителя: тип «attachments»/«file» либо
    ссылка, похожая на файл; тесты, плееры и ссылки на библиотеку пропускаются).
    """
    result: dict[str, Attachment] = {}

    def add(att: Attachment) -> None:
        result.setdefault(att.key, att)

    raw_attachments = homework.get("attachments")
    for item in raw_attachments if isinstance(raw_attachments, list) else []:
        if isinstance(item, str):
            url = _abs_url(item)
            if url:
                add(Attachment(url, origin="attachments"))
            elif stats is not None:
                stats["attachments: строка без адреса"] += 1
            continue
        if not isinstance(item, dict):
            continue
        name, size = _first_str(item, _NAME_KEYS), _size_of(item)
        urls = [u for u in (_abs_url(v) for v, _ in _urls_in(item)) if u]
        if urls:
            for url in urls[:1]:  # у одного вложения один файл
                add(Attachment(url, name, size, "attachments"))
            continue
        file_id, entry = item.get("id") or item.get("file_id"), homework.get("homework_entry_student_id")
        if file_id and entry and (name or size):
            add(Attachment(ANSWER_DOWNLOAD_URL.format(entry=entry, file_id=file_id), name, size, "attachments", "answer"))
        elif stats is not None:
            stats["attachments: запись без адреса (ключи: " + ",".join(sorted(map(str, item))[:6]) + ")"] += 1

    materials = homework.get("materials")
    for material in materials if isinstance(materials, list) else []:
        if not isinstance(material, dict):
            continue
        mtype = str(material.get("type") or "").lower()
        is_file_type = mtype in FILE_MATERIAL_TYPES
        entries: list[tuple[dict, str | None, int | None]] = [
            (material, _first_str(material, _NAME_KEYS), _size_of(material))
        ]
        for sub in material.get("items") if isinstance(material.get("items"), list) else []:
            if isinstance(sub, dict):
                entries.append((sub, _first_str(sub, _NAME_KEYS), _size_of(sub)))
        taken = False
        for data, name, size in entries:
            candidates: list[tuple[str, str | None]] = []
            for raw_url, url_type in _urls_in(data):
                url = _abs_url(raw_url)
                if url:
                    candidates.append((url, url_type))
            if not candidates:
                continue
            fileish = [
                (u, t) for u, t in candidates
                if _looks_like_file_url(u) or t in ("download", "file", "attachment", "attachments")
            ]
            if fileish:
                chosen = fileish
            elif is_file_type or size:
                chosen = [c for c in candidates if c[1] not in PLAYER_URL_TYPES][:1]
            else:
                chosen = []
            for url, _ in chosen:
                add(Attachment(url, name, size, "materials", mtype or None))
                taken = True
        if not taken and stats is not None:
            stats[f"materials: пропущен тип «{mtype or '?'}» (не файл)"] += 1
    return list(result.values())


def normalize_homework(items: Any) -> list[dict]:
    """Копия списка ДЗ в том виде, который ждёт бот: `attachments` — список URL.

    Рядом добавляются `attachments_meta` (url, имя, размер, откуда) и `attachments_raw` (то, что
    прислал МЭШ, если отличается), а также `homework_id`. Повторный вызов ничего не меняет.
    """
    out: list[dict] = []
    for item in items or []:
        if hasattr(item, "model_dump"):
            item = item.model_dump(mode="json")
        if not isinstance(item, dict):
            continue
        new = dict(item)
        if "homework_id" not in new and "id" in new:
            new["homework_id"] = new["id"]
        current = item.get("attachments")
        already = (
            "attachments_meta" in item
            and isinstance(current, list)
            and all(isinstance(x, str) for x in current)
        )
        if not already:
            attachments = extract_attachments(item)
            if current:
                new["attachments_raw"] = current
            new["attachments"] = [a.url for a in attachments]
            new["attachments_meta"] = [a.as_dict() for a in attachments]
        out.append(new)
    return out


def _attachments_of(item: dict) -> list[Attachment]:
    """Вложения записи: из attachments_meta (если ДЗ уже нормализовано) или разбором."""
    meta = item.get("attachments_meta")
    if isinstance(meta, list) and meta:
        found: list[Attachment] = []
        for entry in meta:
            if isinstance(entry, dict):
                url = _abs_url(entry.get("url"))
                if url:
                    found.append(
                        Attachment(
                            url, entry.get("name") or None, entry.get("size") or None,
                            entry.get("origin") or "attachments", entry.get("kind") or None,
                        )
                    )
        return found
    return extract_attachments(item)


_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _generalize_url(url: str) -> str:
    """Адрес без query, с обезличенными идентификаторами: хост + шаблон пути."""
    parts = urlsplit(url)
    path = _UUID_RE.sub("UUID", unquote(parts.path))
    path = re.sub(r"[0-9a-fA-F]{16,}", "HEX", path)
    path = re.sub(r"\d+", "N", path)
    return f"{parts.hostname}{path}"


def describe_shape(items: Any) -> list[dict]:
    """Структура вложений для диагностики: имена полей и обезличенные адреса, БЕЗ значений.

    Нужна, чтобы можно было безопасно показать, как МЭШ описывает вложения у вас, и подстроить
    разбор — в ней нет ни текстов ДЗ, ни имён файлов, ни токенов.
    """

    def shape(value: Any, depth: int = 0) -> Any:
        if isinstance(value, dict):
            if depth >= 3:
                return {"…": "dict"}
            return {str(k): shape(v, depth + 1) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
        if isinstance(value, list):
            return [shape(value[0], depth + 1)] if value else []
        if isinstance(value, str):
            if _abs_url(value):
                return "url:" + _generalize_url(_abs_url(value) or value)
            return "str"
        if isinstance(value, bool):
            return "bool"
        if isinstance(value, (int, float)):
            return "number"
        return "null" if value is None else type(value).__name__

    out: list[dict] = []
    for item in items or []:
        if hasattr(item, "model_dump"):
            item = item.model_dump(mode="json")
        if not isinstance(item, dict):
            continue
        raw_att = item.get("attachments_raw", item.get("attachments"))
        materials = item.get("materials")
        if not raw_att and not materials:
            continue
        stats: Counter = Counter()
        found = extract_attachments(
            {**item, "attachments": raw_att} if "attachments_raw" in item else item, stats
        )
        out.append(
            {
                "attachments": shape(raw_att if isinstance(raw_att, list) else []),
                "materials": shape(materials if isinstance(materials, list) else []),
                "найдено_файлов": len(found),
                "ссылки": sorted({_generalize_url(a.url) for a in found}),
                "пропущено": dict(stats),
            }
        )
    return out


# ======================================================================================
#                                   имена и пути
# ======================================================================================

_BAD_CHARS = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')


def safe_component(value: Any, default: str = "_", max_bytes: int = 150) -> str:
    """Безопасная часть пути: без разделителей, управляющих символов и «..»; кириллица сохраняется."""
    text = unicodedata.normalize("NFC", str(value if value is not None else ""))
    text = _BAD_CHARS.sub("_", text)
    text = re.sub(r"\s+", " ", text).strip(" .")
    if text in ("", ".", ".."):
        text = default
    while len(text.encode("utf-8")) > max_bytes:
        text = text[:-1]
    return text.strip(" .") or default


def safe_filename(name: Any, default: str = "file", max_bytes: int = 180) -> str:
    """Безопасное имя файла: расширение сохраняется при обрезке длинных имён."""
    base = safe_component(name, default, max_bytes=10_000)
    stem, ext = os.path.splitext(base)
    if len(ext) > 12:  # «расширение» похоже на кусок имени
        stem, ext = base, ""
    room = max_bytes - len(ext.encode("utf-8"))
    while len(stem.encode("utf-8")) > room and stem:
        stem = stem[:-1]
    return (stem.strip(" .") or default) + ext


def target_path(root: Path, subject: Any, day: Any, filename: str) -> Path:
    """root/{предмет}/{дата}/{файл}; путь гарантированно остаётся внутри root."""
    path = root / safe_component(subject, "Без предмета") / safe_component(day, "без даты") / safe_filename(filename)
    resolved_root = root.resolve()
    if not path.resolve().is_relative_to(resolved_root):
        raise ValueError("путь вложения выходит за пределы каталога")
    return path


def filename_from_disposition(value: str | None) -> str | None:
    """Имя файла из Content-Disposition (RFC 6266/5987) с починкой «кракозябр» UTF-8→latin-1."""
    if not value:
        return None
    match = re.search(r"filename\*\s*=\s*([^']*)'[^']*'([^;]+)", value, re.IGNORECASE)
    if match:
        try:
            return unquote(match.group(2).strip().strip('"'), encoding=match.group(1) or "utf-8", errors="replace")
        except LookupError:
            return unquote(match.group(2).strip().strip('"'), errors="replace")
    match = re.search(r'filename\s*=\s*"([^"]+)"', value, re.IGNORECASE) or re.search(
        r"filename\s*=\s*([^;]+)", value, re.IGNORECASE
    )
    if not match:
        return None
    name = match.group(1).strip()
    try:  # сервер отдал UTF-8 как latin-1: «Ð—Ð°Ð´Ð°Ð½Ð¸Ðµ» → «Задание»
        fixed = name.encode("latin-1").decode("utf-8")
        if fixed != name:
            return fixed
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass
    return name


def _name_from_url(url: str) -> str | None:
    base = os.path.basename(unquote(urlsplit(url).path).rstrip("/"))
    return base or None


def _has_known_ext(name: str | None) -> bool:
    return bool(name) and os.path.splitext(name)[1].lower() in FILE_EXTENSIONS  # type: ignore[arg-type]


def _ext_for_content_type(content_type: str | None) -> str:
    ctype = (content_type or "").split(";")[0].strip().lower()
    if not ctype or ctype in ("application/octet-stream", "binary/octet-stream"):
        return ""
    special = {"image/jpeg": ".jpg", "application/pdf": ".pdf", "text/plain": ".txt"}
    return special.get(ctype) or mimetypes.guess_extension(ctype) or ""


def choose_filename(att: Attachment, disposition_name: str | None = None, content_type: str | None = None) -> str:
    """Имя файла: метаданные МЭШ → Content-Disposition → хвост адреса; расширение добирается."""
    candidates = [att.name, disposition_name, _name_from_url(att.url)]
    chosen = next((c for c in candidates if c and c.strip()), None) or "file"
    if not _has_known_ext(chosen):
        donor = next((c for c in candidates if _has_known_ext(c)), None)
        if donor:
            chosen += os.path.splitext(donor)[1].lower()
        elif not os.path.splitext(chosen)[1]:
            chosen += _ext_for_content_type(content_type)
    return safe_filename(chosen)


# ======================================================================================
#                                   индекс и политика
# ======================================================================================


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class Index:
    """Что уже скачано, что не получилось и когда можно пробовать снова (хранится рядом с файлами)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.files: dict[str, dict[str, Any]] = {}
        self.failures: dict[str, dict[str, Any]] = {}
        self.cooldown_until: str | None = None
        self.cooldown_reason = ""
        self.day = ""
        self.day_count = 0
        self._saved = ""
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.files = dict(data.get("files") or {})
            self.failures = dict(data.get("failures") or {})
            self.cooldown_until = data.get("cooldown_until")
            self.cooldown_reason = data.get("cooldown_reason") or ""
            self.day = data.get("day") or ""
            self.day_count = int(data.get("day_count") or 0)
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        self._saved = self._serialize() if self.path.exists() else ""

    def _serialize(self) -> str:
        return json.dumps(
            {
                "version": 1,
                "files": self.files,
                "failures": self.failures,
                "cooldown_until": self.cooldown_until,
                "cooldown_reason": self.cooldown_reason,
                "day": self.day,
                "day_count": self.day_count,
            },
            ensure_ascii=False,
            indent=1,
        )

    def save(self) -> None:
        text = self._serialize()
        if text == self._saved:  # ничего не изменилось — диск не трогаем
            return
        try:
            _atomic_write(self.path, text)
            self._saved = text
        except OSError as exc:
            log.warning("Не удалось сохранить индекс вложений %s: %s", self.path, exc)

    def cooling_down(self, now: datetime) -> bool:
        until = _parse_time(self.cooldown_until)
        return until is not None and now < until

    def set_cooldown(self, now: datetime, seconds: float, reason: str) -> None:
        self.cooldown_until = (now + timedelta(seconds=seconds)).isoformat()
        self.cooldown_reason = reason

    def roll_day(self, now: datetime) -> None:
        today = now.astimezone().date().isoformat()
        if self.day != today:
            self.day, self.day_count = today, 0

    def retry_blocked(self, key: str, now: datetime) -> bool:
        info = self.failures.get(key)
        until = _parse_time(info.get("next_try")) if info else None
        return until is not None and now < until

    def record_failure(self, key: str, now: datetime, reason: str, hours: float | None = None) -> None:
        fails = int(self.failures.get(key, {}).get("fails", 0)) + 1
        if hours is None:  # 15 мин, 30 мин, 1 ч, 2 ч … не чаще раза в 24 ч после 5 неудач
            hours = 24.0 if fails >= 5 else min(6.0, 0.25 * 2 ** (fails - 1))
        self.failures[key] = {
            "fails": fails,
            "next_try": (now + timedelta(hours=hours)).isoformat(),
            "reason": reason,
        }


def _env_float(name: str, default: float) -> float:
    raw = (os.getenv(name) or "").strip()
    try:
        return float(raw) if raw else default
    except ValueError:
        return default


@dataclass
class Policy:
    """Правила «вежливой» работы: паузы, лимиты, размер."""

    delay_min: float = 3.0  # пауза между файлами, с
    delay_max: float = 9.0
    initial_delay: tuple[float, float] = (1.0, 4.0)  # пауза перед первым запросом
    long_pause_every: tuple[int, int] = (5, 8)  # после стольких файлов — длинная пауза
    long_pause: tuple[float, float] = (20.0, 45.0)
    max_per_run: int = 6  # файлов за один проход
    max_per_day: int = 30  # файлов за сутки
    max_bytes: int = 50 * 1024 * 1024
    request_timeout: float = 120.0
    auth_hosts: tuple[str, ...] = ("school.mos.ru",)  # только сюда уходят токен и cookie
    allow_insecure_auth: bool = False  # токен по http — только для тестов

    @classmethod
    def from_env(cls) -> "Policy":
        policy = cls()
        policy.delay_min = max(0.0, _env_float("MESH_ATTACH_DELAY_MIN", policy.delay_min))
        policy.delay_max = max(policy.delay_min, _env_float("MESH_ATTACH_DELAY_MAX", policy.delay_max))
        policy.max_per_run = max(1, int(_env_float("MESH_ATTACH_MAX_PER_RUN", policy.max_per_run)))
        policy.max_per_day = max(1, int(_env_float("MESH_ATTACH_MAX_PER_DAY", policy.max_per_day)))
        policy.max_bytes = int(max(1.0, _env_float("MESH_ATTACH_MAX_MB", 50.0)) * 1024 * 1024)
        hosts = [h.strip().lower() for h in (os.getenv("MESH_ATTACH_AUTH_HOSTS") or "").split(",") if h.strip()]
        if hosts:
            policy.auth_hosts = tuple(hosts)
        return policy


# ======================================================================================
#                                   скачивание
# ======================================================================================


class AuthExpired(Exception):
    """Сервер ответил 401 на запрос с токеном — нужно обновить токен и повторить."""


@dataclass
class _Outcome:
    status: str  # ok | fail | stop
    path: Path | None = None
    reason: str = ""
    hours: float | None = None  # когда пробовать снова (для fail)
    stop_seconds: float = 0.0  # длительность общей паузы (для stop)


def _retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
        return max(0.0, (when - datetime.now(when.tzinfo or timezone.utc)).total_seconds())
    except (TypeError, ValueError):
        return None


_PAGE_TYPES = {
    "text/html": (".html", ".htm"),
    "application/xhtml+xml": (".html", ".htm", ".xhtml"),
    "application/json": (".json",),
}


def _expected_ext(att: Attachment, disposition_name: str | None) -> str:
    """Какого файла мы ждём — только по метаданным и ссылке, но НЕ по Content-Type самого ответа
    (иначе страница входа «подтвердила» бы сама себя расширением .html)."""
    for candidate in (att.name, disposition_name, _name_from_url(att.url)):
        ext = os.path.splitext(candidate or "")[1].lower()
        if ext in FILE_EXTENSIONS or ext in (".html", ".htm", ".xhtml", ".json"):
            return ext
    return ""


def _is_unexpected_page(content_type: str | None, expected_ext: str) -> bool:
    """Пришла HTML-страница или JSON, а файл (pdf, jpg …) не ожидался таким — вход/заглушка/ошибка."""
    allowed = _PAGE_TYPES.get((content_type or "").split(";")[0].strip().lower())
    return allowed is not None and expected_ext not in allowed


async def _download_one(
    session: Any,
    att: Attachment,
    candidate: Path,
    index: Index,
    token: str | None,
    proxy: str | None,
    policy: Policy,
) -> _Outcome:
    import aiohttp

    url = att.url
    for _hop in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or not host:
            return _Outcome("fail", reason="некорректный адрес", hours=24.0)
        use_auth = bool(token) and host in policy.auth_hosts and (parts.scheme == "https" or policy.allow_insecure_auth)
        headers = {
            "Accept": "*/*",
            "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
            "Referer": REFERER,
        }
        cookies = None
        if use_auth:  # токен — только на свой хост и только по https
            headers["Authorization"] = f"Bearer {token}"
            headers["X-mes-subsystem"] = "familyweb"
            cookies = {"aupd_token": token}
        try:
            async with session.get(
                url,
                headers=headers,
                cookies=cookies,
                allow_redirects=False,  # редиректы — вручную, чтобы токен не уехал на чужой хост
                proxy=proxy,
                timeout=aiohttp.ClientTimeout(total=policy.request_timeout),
            ) as resp:
                status = resp.status
                if status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location")
                    if not location:
                        return _Outcome("fail", reason="редирект без Location")
                    url = urljoin(url, location)
                    continue
                if status == 401 and use_auth:
                    raise AuthExpired()
                if status == 429:
                    wait = _retry_after_seconds(resp.headers.get("Retry-After")) or 0.0
                    return _Outcome("stop", reason="HTTP 429", stop_seconds=min(3600.0, max(900.0, wait)))
                if status == 403:
                    if use_auth:  # свой хост: антибот или отозванный токен — не давим
                        return _Outcome("stop", reason="HTTP 403 (антибот или токен отозван)", stop_seconds=6 * 3600.0)
                    return _Outcome("fail", reason="HTTP 403 (ссылка устарела?)", hours=1.0)
                if status in (404, 410):
                    return _Outcome("fail", reason=f"HTTP {status}", hours=24.0)
                if status != 200:
                    return _Outcome("fail", reason=f"HTTP {status}")
                return await _save_response(resp, att, candidate, index, policy)
        except AuthExpired:
            raise
        except asyncio.TimeoutError:
            return _Outcome("fail", reason="таймаут")
        except aiohttp.ClientError as exc:
            return _Outcome("fail", reason=type(exc).__name__)
    return _Outcome("fail", reason="слишком много редиректов", hours=24.0)


async def _save_response(resp: Any, att: Attachment, candidate: Path, index: Index, policy: Policy) -> _Outcome:
    content_type = resp.headers.get("Content-Type")
    disposition_name = filename_from_disposition(resp.headers.get("Content-Disposition"))
    name = choose_filename(att, disposition_name, content_type)
    if _is_unexpected_page(content_type, _expected_ext(att, disposition_name)):
        # вместо файла пришла страница: вход, заглушка защиты или ошибка. Не сохраняем и не
        # повторяем сразу (иначе бот переслал бы «Войдите в систему» как вложение)
        head = (await resp.content.read(4096)).decode("utf-8", "replace").lower()
        if any(marker in head for marker in _ANTIBOT_MARKERS):
            return _Outcome("stop", reason="вместо файла пришла страница защиты", stop_seconds=6 * 3600.0)
        return _Outcome("fail", reason="вместо файла пришла страница/JSON (нужен вход?)", hours=24.0)
    length = resp.content_length
    if length is not None and length > policy.max_bytes:
        return _Outcome("fail", reason=f"файл слишком большой ({length // (1024 * 1024)} МБ)", hours=24.0 * 7)

    directory = candidate.parent
    directory.mkdir(parents=True, exist_ok=True)
    part = directory / (safe_filename(name, max_bytes=150) + ".part")
    total = 0
    try:
        with open(part, "wb") as handle:
            async for chunk in resp.content.iter_chunked(64 * 1024):
                total += len(chunk)
                if total > policy.max_bytes:
                    raise OverflowError
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
    except OverflowError:
        part.unlink(missing_ok=True)
        return _Outcome("fail", reason="файл больше допустимого размера", hours=24.0 * 7)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    if total == 0:
        part.unlink(missing_ok=True)
        return _Outcome("fail", reason="пустой ответ")
    if length is not None and not resp.headers.get("Content-Encoding") and total != length:
        part.unlink(missing_ok=True)
        return _Outcome("fail", reason="файл скачан не полностью")

    final = directory / name
    if final.exists():
        if final.stat().st_size == total:  # тот же файл (например, потерян индекс) — не плодим копии
            part.unlink(missing_ok=True)
            return _Outcome("ok", path=final)
        stem, ext = os.path.splitext(name)
        number = 2
        while (directory / f"{stem} ({number}){ext}").exists():
            number += 1
        final = directory / f"{stem} ({number}){ext}"
    os.replace(part, final)
    try:
        os.chmod(final, 0o644)
    except OSError:
        pass
    return _Outcome("ok", path=final)


def _item_label(item: dict) -> tuple[str, str, Any]:
    subject = item.get("subject_name") or item.get("subject") or "Без предмета"
    day = str(item.get("date") or item.get("date_prepared_for") or "без даты")
    hw_id = item.get("homework_id", item.get("id"))
    return str(subject), day, hw_id


async def download_homework_attachments(
    session: Any,
    homework: Any,
    save_dir: str | os.PathLike = "./attachments",
    *,
    token: str | None = None,
    proxy: str | None = None,
    policy: Policy | None = None,
    sleep: Callable[[float], Any] = asyncio.sleep,
    rng: random.Random | None = None,
) -> list[dict]:
    """Скачать вложения ДЗ в {save_dir}/{предмет}/{дата}/{файл} и вернуть список

        [{"subject": ..., "date": ..., "homework_id": ..., "files": ["/абсолютный/путь"]}]

    Только ДЗ, у которых есть хотя бы один файл на диске (скачан сейчас или раньше). Уже
    лежащие файлы повторно не запрашиваются. Что не успели (лимиты, пауза после 429/403, ошибки),
    будет скачано при следующих вызовах. `homework` — список записей из homework.json (или одна).
    """
    policy = policy or Policy.from_env()
    rng = rng or random.Random()
    items: list[dict] = []
    for item in [homework] if isinstance(homework, dict) else list(homework or []):
        if hasattr(item, "model_dump"):
            item = item.model_dump(mode="json")
        if isinstance(item, dict):
            items.append(item)

    root = Path(save_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    index = Index(root / INDEX_NAME)
    now = _utcnow()
    index.roll_day(now)

    present: dict[int, list[Path]] = {i: [] for i in range(len(items))}
    pending: list[tuple[int, Attachment, Path]] = []
    for i, item in enumerate(items):
        subject, day, _ = _item_label(item)
        for att in _attachments_of(item):
            known = index.files.get(att.key)
            if known:
                path = root / known.get("path", "")
                if path.is_file() and path.stat().st_size > 0:
                    present[i].append(path)
                    continue
            try:
                candidate = target_path(root, subject, day, choose_filename(att))
            except ValueError:
                continue
            if candidate.is_file() and candidate.stat().st_size > 0:  # файл уже есть — не качаем
                index.files[att.key] = {"path": str(candidate.relative_to(root)), "size": candidate.stat().st_size, "at": now.isoformat()}
                present[i].append(candidate)
            else:
                pending.append((i, att, candidate))

    downloaded = 0
    if pending:
        pending.sort(key=lambda p: _item_label(items[p[0]])[1])  # сначала ближайшие даты
        if index.cooling_down(now):
            log.debug("Вложения: пауза до %s (%s)", index.cooldown_until, index.cooldown_reason)
        else:
            allowance = min(policy.max_per_run, policy.max_per_day - index.day_count)
            next_long = rng.randint(*policy.long_pause_every)
            attempts = 0
            for i, att, candidate in pending:
                if allowance <= 0 or attempts >= allowance:
                    break
                if index.retry_blocked(att.key, now):
                    continue
                if attempts == 0:
                    await sleep(rng.uniform(*policy.initial_delay))
                else:  # как человек: пауза между файлами, изредка — подольше
                    pause = rng.uniform(policy.delay_min, policy.delay_max)
                    if attempts % next_long == 0:
                        pause += rng.uniform(*policy.long_pause)
                        next_long = rng.randint(*policy.long_pause_every)
                    await sleep(pause)
                attempts += 1
                outcome = await _download_one(session, att, candidate, index, token, proxy, policy)
                now = _utcnow()
                if outcome.status == "ok" and outcome.path is not None:
                    downloaded += 1
                    index.day_count += 1
                    index.failures.pop(att.key, None)
                    index.files[att.key] = {
                        "path": str(outcome.path.relative_to(root)),
                        "size": outcome.path.stat().st_size,
                        "at": now.isoformat(),
                    }
                    present[i].append(outcome.path)
                elif outcome.status == "stop":
                    index.set_cooldown(now, outcome.stop_seconds, outcome.reason)
                    index.save()
                    advice = (
                        "МЭШ просит не торопиться — жду"
                        if "429" in outcome.reason
                        else "проверьте токен: python3 mesh_doctor.py"
                    )
                    log.warning(
                        "Вложения: %s — остановка до %s, больше не давлю. %s",
                        outcome.reason, index.cooldown_until, advice,
                    )
                    break
                else:
                    index.record_failure(att.key, now, outcome.reason, outcome.hours)
                    log.debug("Вложения: не скачано (%s): %s", outcome.reason, _generalize_url(att.url))
                index.save()
    index.save()
    if downloaded:
        log.info("Вложения: скачано новых файлов — %d", downloaded)

    results: list[dict] = []
    for i, item in enumerate(items):
        files = sorted({str(p) for p in present[i]})
        if files:
            subject, day, hw_id = _item_label(item)
            results.append({"subject": subject, "date": day, "homework_id": hw_id, "files": files})
    return results


def export_app_index(
    homework: Any,
    save_dir: str | os.PathLike,
    *,
    school_dir: str | os.PathLike | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Export downloaded files for the app, without making any network request.

    The downloader's private index owns actual Content-Disposition filenames.
    Reconstructing paths from URL basenames would lose files behind /download
    endpoints and start a second unauthenticated download in the app. This
    public manifest intentionally contains no source URLs or auth metadata.
    """
    root = Path(save_dir).expanduser().resolve()
    school = Path(school_dir).expanduser().resolve() if school_dir is not None else root.parent
    if root == school or not root.is_relative_to(school):
        raise ValueError("каталог вложений должен находиться внутри папки школы")
    index = Index(root / INDEX_NAME)
    exported: dict[str, list[dict[str, Any]]] = {}
    seen: dict[str, set[str]] = {}
    items = [homework] if isinstance(homework, dict) else list(homework or [])
    for item in items:
        if hasattr(item, "model_dump"):
            item = item.model_dump(mode="json")
        if not isinstance(item, dict):
            continue
        homework_id = item.get("homework_id")
        if homework_id in (None, ""):
            homework_id = item.get("id")
        if homework_id in (None, ""):
            homework_id = item.get("homework_entry_id")
        if homework_id in (None, ""):
            continue
        hid = str(homework_id)
        for attachment in _attachments_of(item):
            known = index.files.get(attachment.key)
            if not isinstance(known, dict) or not isinstance(known.get("path"), str):
                continue
            try:
                # resolve before reading: both ../ entries and symlinks to a
                # different account's tree must fail the same boundary check.
                path = (root / known["path"]).resolve(strict=True)
                if not path.is_relative_to(root) or not path.is_relative_to(school):
                    continue
                if not path.is_file():
                    continue
                size = path.stat().st_size
                if size <= 0:
                    continue
                relative = path.relative_to(school).as_posix()
            except (OSError, ValueError, RuntimeError):
                continue
            if relative in seen.setdefault(hid, set()):
                continue
            seen[hid].add(relative)
            exported.setdefault(hid, []).append({
                "id": "att-" + hashlib.sha1(relative.encode("utf-8")).hexdigest()[:12],
                "name": path.name,
                "rel": relative,
                "mime": mimetypes.guess_type(path.name)[0] or "application/octet-stream",
                "size": size,
            })
    for files in exported.values():
        files.sort(key=lambda entry: entry["rel"])
    root.mkdir(parents=True, exist_ok=True)
    _atomic_write(root / "index.json", json.dumps(exported, ensure_ascii=False, indent=1))
    return exported


def plan_downloads(homework: Any, save_dir: str | os.PathLike = "./attachments") -> list[dict]:
    """Что будет скачано (без обращений к сети): для каждого файла — статус и целевой путь."""
    root = Path(save_dir).expanduser().resolve()
    index = Index(root / INDEX_NAME)
    plan: list[dict] = []
    for item in [homework] if isinstance(homework, dict) else list(homework or []):
        if hasattr(item, "model_dump"):
            item = item.model_dump(mode="json")
        if not isinstance(item, dict):
            continue
        subject, day, hw_id = _item_label(item)
        for att in _attachments_of(item):
            known = index.files.get(att.key)
            path = root / known["path"] if known and known.get("path") else None
            if path is None or not path.is_file():
                path = target_path(root, subject, day, choose_filename(att))
            plan.append(
                {
                    "subject": subject,
                    "date": day,
                    "homework_id": hw_id,
                    "file": str(path.relative_to(root)) if path.is_relative_to(root) else str(path),
                    "host": urlsplit(att.url).hostname,
                    "origin": att.origin,
                    "status": "уже скачан" if path.is_file() and path.stat().st_size > 0 else "будет скачан",
                }
            )
    return plan


def attachments_status(save_dir: str | os.PathLike) -> dict[str, Any]:
    """Сводка по каталогу вложений (для /status и доктора): без обращений к сети."""
    root = Path(save_dir).expanduser()
    index = Index(root / INDEX_NAME)
    now = _utcnow()
    blocked = sum(1 for key in index.failures if index.retry_blocked(key, now))
    return {
        "dir": str(root),
        "files": len(index.files),
        "failing": len(index.failures),
        "failing_waiting": blocked,
        "today": index.day_count if index.day == now.astimezone().date().isoformat() else 0,
        "cooldown_until": index.cooldown_until if index.cooling_down(now) else None,
        "cooldown_reason": index.cooldown_reason if index.cooling_down(now) else "",
    }
