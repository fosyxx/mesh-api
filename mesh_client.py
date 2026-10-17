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
import os
import sys
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from mosdiary import MOSDiaryClient
from mosdiary.types.profile import Family, FamilyChild
from mosdiary.types.homework import Homework
from mosdiary.types.lessons import LessonDay
from mosdiary.types.marks import Mark, SubjectMark
from mosdiary.types.schedule_events import ScheduleEvent

DEFAULT_SESSION_FILE = Path.home() / ".mesh_session.json"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


@dataclass
class MeshSession:
    aupd_token: str
    aupd_refresh_token: str | None = None
    student_id: int | None = None


def _env_token() -> str | None:
    for name in ("MESH_AUPD_TOKEN", "AUPD_TOKEN", "MOSDIARY_TOKEN"):
        value = os.getenv(name)
        if value:
            return value.strip()
    return None


def _env_refresh_token() -> str | None:
    for name in ("MESH_AUPD_REFRESH_TOKEN", "AUPD_REFRESH_TOKEN"):
        value = os.getenv(name)
        if value:
            return value.strip()
    return None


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
    ) -> None:
        self.session_file = Path(session_file) if session_file else DEFAULT_SESSION_FILE

        # 1) явный токен, 2) env, 3) файл сессии
        if aupd_token is None and auto_load_session and self.session_file.exists():
            try:
                data = json.loads(self.session_file.read_text(encoding="utf-8"))
                aupd_token = data.get("aupd_token")
                aupd_refresh_token = aupd_refresh_token or data.get("aupd_refresh_token")
                student_id = student_id if student_id is not None else data.get("student_id")
            except (OSError, ValueError):
                pass
        if aupd_token is None:
            aupd_token = _env_token()
        if aupd_refresh_token is None:
            aupd_refresh_token = _env_refresh_token()

        self._client = MOSDiaryClient(
            aupd_token=aupd_token,
            aupd_refresh_token=aupd_refresh_token,
            timeout=timeout,
            user_agent=user_agent or DEFAULT_USER_AGENT,
        )
        self.student_id = student_id
        self._family: Family | None = None
        self._base_info = None
        self._connected = False

    # ---------- lifecycle ----------

    async def connect(self) -> "MeshClient":
        await self._client.__aenter__()
        self._connected = True
        if self._client.aupd_token:
            await self._ensure_student()
        return self

    async def close(self) -> None:
        if self._connected:
            await self._client.__aexit__(None, None, None)
            self._connected = False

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
        except Exception:
            # не критично: возможно, токен невалиден
            pass
        # uid для schedule_events
        try:
            if self._client.uid is None:
                await self._client.get_base_info()
        except Exception:
            pass

    async def _call(self, coro_factory: Callable[[], Any]) -> Any:
        """Вызвать корутину с авто-рефрешем при TokenExpired."""
        from mosdiary.exceptions import TokenExpired
        try:
            return await coro_factory()
        except TokenExpired:
            await self.refresh()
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

    async def refresh(self) -> tuple[str, str]:
        """Обновить пару токенов. Возвращает (aupd_token, aupd_refresh_token)."""
        aupd, refresh = await self._client.refresh_session()
        self.save_session()
        return aupd, refresh

    async def start_qr_login(self, return_type: str = "link") -> tuple[Any, int]:
        """Начать QR-вход. return_type: 'link' | 'qr' | 'link&qr'.

        Возвращает (ссылка/bytes, expires_unix).
        """
        return await self._client.start_qr_login(return_type=return_type)

    async def wait_qr_login(
        self,
        expires: int,
        get_code: Callable[[], Any] | None = None,
        verification_method: str = "flash_call",
        trust_browser: bool = False,
        save: bool = True,
    ) -> tuple[str, str]:
        """Дождаться подтверждения QR-входа и получить токены."""
        aupd, refresh = await self._client.wait_qr_login(
            expires,
            get_code=get_code,
            verification_method=verification_method,
            trust_browser=trust_browser,
        )
        self._client.aupd_token = aupd
        self._client.aupd_refresh_token = refresh
        await self._ensure_student()
        if save:
            self.save_session()
        return aupd, refresh

    async def qr_login_interactive(self, print_fn: Callable[[str], None] = print) -> tuple[str, str]:
        """Удобный интерактивный QR-вход: печатает ссылку, ждёт подтверждения."""
        link, expires = await self.start_qr_login(return_type="link")
        print_fn(f"Откройте ссылку и подтвердите вход в приложении Mos ID:\n{link}")
        print_fn(f"QR истекает: {datetime.fromtimestamp(expires).isoformat()}")
        aupd, refresh = await self.wait_qr_login(expires)
        print_fn("Вход выполнен. Токены сохранены.")
        return aupd, refresh

    # ---------- session persistence ----------

    def save_session(self, path: str | os.PathLike | None = None) -> Path:
        path = Path(path) if path else self.session_file
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "aupd_token": self._client.aupd_token,
            "aupd_refresh_token": self._client.aupd_refresh_token,
            "student_id": self.student_id,
        }
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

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
        return to_dict(hw) if as_dict else hw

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

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="МЭШ: расписание, ДЗ и оценки через MOSDiary (без автологина)."
    )
    parser.add_argument("--token", help="aupd_token (или env MESH_AUPD_TOKEN)")
    parser.add_argument("--refresh-token", help="aupd_refresh_token")
    parser.add_argument("--student-id", type=int, help="ID ученика")
    parser.add_argument("--session-file", help="путь к JSON-сессии")
    parser.add_argument("--out", help="сохранить результат в JSON-файл")
    parser.add_argument("--pretty", action="store_true", help="красивый JSON")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("info", help="профиль пользователя")
    sub.add_parser("students", help="список детей/аккаунтов")
    p = sub.add_parser("select-student", help="выбрать ученика")
    p.add_argument("id", type=int)

    p = sub.add_parser("lessons", help="расписание уроков")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--from", dest="from_date")
    p.add_argument("--to", dest="to_date")

    p = sub.add_parser("homework", help="домашние задания")
    p.add_argument("--days", type=int, default=14)
    p.add_argument("--from", dest="from_date")
    p.add_argument("--to", dest="to_date")

    p = sub.add_parser("marks", help="оценки по предметам")

    p = sub.add_parser("date-marks", help="оценки за период")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--from", dest="from_date")
    p.add_argument("--to", dest="to_date")

    p = sub.add_parser("schedule-events", help="события расписания (с ДЗ/оценками)")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--from", dest="from_date")
    p.add_argument("--to", dest="to_date")

    sub.add_parser("all", help="всё сразу (расписание + ДЗ + оценки)")

    p = sub.add_parser("qr-login", help="интерактивный вход по QR-коду Mos ID")
    p.add_argument("--method", default="flash_call", choices=["flash_call", "sms", "email"])

    sub.add_parser("refresh", help="обновить токены")

    return parser


async def _run_cli(args: argparse.Namespace) -> Any:
    client = MeshClient(
        aupd_token=args.token,
        aupd_refresh_token=args.refresh_token,
        student_id=args.student_id,
        session_file=args.session_file,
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
            link, expires = await client.start_qr_login(return_type="link")
            print(f"Откройте ссылку и подтвердите вход в Mos ID:\n{link}")
            print(f"Истекает: {datetime.fromtimestamp(expires).isoformat()}")
            aupd, refresh = await client.wait_qr_login(
                expires, verification_method=args.method
            )
            print("Вход выполнен. Токены сохранены в", client.session_file)
            result = {"aupd_token": aupd, "aupd_refresh_token": refresh}
        elif cmd == "refresh":
            aupd, refresh = await client.refresh()
            result = {"aupd_token": aupd, "aupd_refresh_token": refresh}
        else:
            raise ValueError(f"Неизвестная команда: {cmd}")

        return result
    finally:
        await client.close()


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        result = asyncio.run(_run_cli(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1

    text = json.dumps(result, ensure_ascii=False, indent=2 if args.pretty else None)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"Сохранено в {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
