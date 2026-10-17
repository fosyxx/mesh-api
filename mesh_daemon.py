"""mesh_daemon.py — автономный демон для МЭШ.

Сам по расписанию обновляет кэш:
  * ДЗ — каждый час (в активные часы)
  * Расписание уроков — раз в день (в указанное время)
  * Оценки — раз в день (в указанное время)

Результаты сохраняются в JSON-файлы (кэш), которые отдаёт HTTP API.
Клиент (.apk / браузер) читает кэш мгновенно, без ожидания МЭШ.

Запуск:
    python mesh_daemon.py

Переменные окружения (все опциональны, кроме MESH_AUPD_TOKEN):
    MESH_AUPD_TOKEN            — токен (обязателен)
    MESH_AUPD_REFRESH_TOKEN    — refresh-токен (опционально)
    MESH_STUDENT_ID            — ID ученика (опционально)
    MESH_CACHE_DIR             — каталог кэша (по умолчанию ./mesh_cache)
    MESH_LOG_FILE              — файл лога (по умолчанию ./mesh.log)
    MESH_PORT                  — порт HTTP API (по умолчанию 8000)
    MESH_HOMEWORK_INTERVAL_MIN — интервал ДЗ в минутах (по умолчанию 60)
    MESH_LESSONS_HOUR          — час обновления расписания (по умолчанию 6)
    MESH_MARKS_HOUR            — час обновления оценок (по умолчанию 18)
    MESH_ACTIVE_START          — начало активных часов для ДЗ (по умолчанию 7)
    MESH_ACTIVE_END            — конец активных часов для ДЗ (по умолчанию 22)
    MESH_HOMEWORK_DAYS         — на сколько дней вперёд ДЗ (по умолчанию 14)
    MESH_LESSONS_DAYS          — на сколько дней вперёд расписание (по умолчанию 7)
    MESH_MARKS_DAYS            — на сколько дней назад оценки (по умолчанию 30)
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import signal
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from mesh_client import MeshClient

# ---------- загрузка .env ----------
def _load_dotenv(path: str = ".env") -> None:
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val

_load_dotenv()

# ---------- конфиг ----------
CACHE_DIR = Path(os.getenv("MESH_CACHE_DIR", "./mesh_cache"))
BOT_DIR = os.getenv("MESH_BOT_DIR")  # папка бота для копирования кэша
if BOT_DIR:
    BOT_DIR = Path(BOT_DIR)
    BOT_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = os.getenv("MESH_LOG_FILE", "./mesh.log")
PORT = int(os.getenv("PORT", os.getenv("MESH_PORT", "8000")))

HOMEWORK_INTERVAL_MIN = int(os.getenv("MESH_HOMEWORK_INTERVAL_MIN", "60"))
LESSONS_HOUR = int(os.getenv("MESH_LESSONS_HOUR", "6"))
MARKS_HOUR = int(os.getenv("MESH_MARKS_HOUR", "18"))
ACTIVE_START = int(os.getenv("MESH_ACTIVE_START", "7"))
ACTIVE_END = int(os.getenv("MESH_ACTIVE_END", "22"))
JITTER_MIN = int(os.getenv("MESH_JITTER_MIN", "15"))

HOMEWORK_DAYS = int(os.getenv("MESH_HOMEWORK_DAYS", "14"))
LESSONS_DAYS = int(os.getenv("MESH_LESSONS_DAYS", "7"))
MARKS_DAYS = int(os.getenv("MESH_MARKS_DAYS", "30"))

TOKEN = os.getenv("MESH_AUPD_TOKEN")
REFRESH_TOKEN = os.getenv("MESH_AUPD_REFRESH_TOKEN")
STUDENT_ID = os.getenv("MESH_STUDENT_ID")
if STUDENT_ID is not None:
    try:
        STUDENT_ID = int(STUDENT_ID)
    except ValueError:
        STUDENT_ID = None

# ---------- логирование ----------
CACHE_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(),
    ],
)
log = logging.getLogger("mesh_daemon")

# ---------- состояние ----------
META_FILE = CACHE_DIR / "meta.json"
_last: dict[str, datetime | None] = {
    "homework": None,
    "lessons": None,
    "marks": None,
    "date_marks": None,
}
_offsets: dict[str, int] = {"lessons": 0, "marks": 0, "date": None}


def _load_meta() -> None:
    global _last, _offsets
    if META_FILE.exists():
        try:
            data = json.loads(META_FILE.read_text(encoding="utf-8"))
            for k in _last:
                v = data.get(k)
                if v:
                    _last[k] = datetime.fromisoformat(v)
            if "offsets" in data:
                _offsets.update(data["offsets"])
        except Exception as e:
            log.warning("Не удалось прочитать meta.json: %s", e)


def _save_meta() -> None:
    try:
        data = {k: (v.isoformat() if v else None) for k, v in _last.items()}
        data["offsets"] = _offsets
        META_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:
        log.warning("Не удалось записать meta.json: %s", e)


def _save_cache(name: str, data: Any) -> None:
    path = CACHE_DIR / name
    text = json.dumps(data, ensure_ascii=False, indent=2)
    path.write_text(text, encoding="utf-8")
    log.info("Кэш обновлён: %s (%s)", name, path)
    if BOT_DIR:
        try:
            (BOT_DIR / name).write_text(text, encoding="utf-8")
            log.info("Кэш скопирован в папку бота: %s", BOT_DIR / name)
        except Exception as e:
            log.warning("Не удалось скопировать кэш в папку бота: %s", e)


def _read_cache(name: str) -> Any | None:
    path = CACHE_DIR / name
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        log.warning("Ошибка чтения кэша %s: %s", name, e)
        return None


# ---------- задачи ----------
async def _run_with_retry(coro_factory, name: str, retries: int = 3):
    """Запуск задачи с повторами."""
    delay = 300  # 5 минут
    for attempt in range(1, retries + 1):
        try:
            return await coro_factory()
        except Exception as e:
            log.warning("%s: попытка %d/%d не удалась: %s", name, attempt, retries, e)
            if attempt < retries:
                await asyncio.sleep(delay)
                delay *= 2
            else:
                raise


async def job_homework() -> None:
    global _last
    log.info("Обновление ДЗ...")
    async with MeshClient(
        aupd_token=TOKEN,
        aupd_refresh_token=REFRESH_TOKEN,
        student_id=STUDENT_ID,
    ) as mesh:
        data = await _run_with_retry(
            lambda: mesh.get_homework(days=HOMEWORK_DAYS),
            "homework",
        )
    _save_cache("homework.json", data)
    _last["homework"] = datetime.now()
    _save_meta()
    log.info("ДЗ обновлено: %d записей", len(data) if isinstance(data, list) else 0)


async def job_lessons() -> None:
    global _last
    log.info("Обновление расписания...")
    async with MeshClient(
        aupd_token=TOKEN,
        aupd_refresh_token=REFRESH_TOKEN,
        student_id=STUDENT_ID,
    ) as mesh:
        data = await _run_with_retry(
            lambda: mesh.get_lessons(days=LESSONS_DAYS),
            "lessons",
        )
    _save_cache("lessons.json", data)
    _last["lessons"] = datetime.now()
    _save_meta()
    log.info("Расписание обновлено: %d дней", len(data) if isinstance(data, list) else 0)


async def job_marks() -> None:
    global _last
    log.info("Обновление оценок...")
    async with MeshClient(
        aupd_token=TOKEN,
        aupd_refresh_token=REFRESH_TOKEN,
        student_id=STUDENT_ID,
    ) as mesh:
        marks = await _run_with_retry(lambda: mesh.get_marks(), "marks")
        date_marks = await _run_with_retry(
            lambda: mesh.get_date_marks(days=MARKS_DAYS), "date_marks"
        )
    _save_cache("marks.json", marks)
    _save_cache("date_marks.json", date_marks)
    _last["marks"] = datetime.now()
    _last["date_marks"] = datetime.now()
    _save_meta()
    log.info("Оценки обновлены")


async def _maybe_run(name: str, coro, last_key: str, condition: bool) -> None:
    if not condition:
        return
    last = _last.get(last_key)
    if last is not None and (datetime.now() - last).total_seconds() < 60:
        return  # защита от двойного запуска
    try:
        await coro()
    except Exception as e:
        log.error("Задача %s завершилась с ошибкой: %s", name, e)


# ---------- планировщик ----------
async def scheduler() -> None:
    log.info("Планировщик запущен")
    while True:
        now = datetime.now()
        hour = now.hour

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
async def main() -> None:
    if not TOKEN:
        log.error("MESH_AUPD_TOKEN не задан. Завершение.")
        return

    _load_meta()
    log.info("Демон МЭШ запущен. Кэш: %s", CACHE_DIR)

    # Первый запуск: если кэша нет — обновить сразу
    if _read_cache("homework.json") is None:
        log.info("Кэша ДЗ нет — первичное обновление")
        try:
            await job_homework()
        except Exception as e:
            log.error("Первичное обновление ДЗ не удалось: %s", e)
    if _read_cache("lessons.json") is None:
        try:
            await job_lessons()
        except Exception as e:
            log.error("Первичное обновление расписания не удалось: %s", e)
    if _read_cache("marks.json") is None:
        try:
            await job_marks()
        except Exception as e:
            log.error("Первичное обновление оценок не удалось: %s", e)

    # HTTP сервер
    import uvicorn

    config = uvicorn.Config(app, host="0.0.0.0", port=PORT, log_level="warning")
    server = uvicorn.Server(config)

    await asyncio.gather(
        scheduler(),
        server.serve(),
    )


def _handle_signal(sig, frame):
    log.info("Получен сигнал %s, завершение...", sig)
    raise SystemExit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        log.info("Демон остановлен")
