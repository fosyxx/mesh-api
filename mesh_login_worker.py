"""Private JSON-lines QR worker. Invoked only by MeshManager, never an HTTP API.

stdout contains account-scoped UI events; provider tokens and codes stay inside
this process and the encrypted session store. Every operation owns SessionLock.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import sys
import time

from mesh_worker_lifecycle import bind_to_parent
bind_to_parent()

from mesh_client import MeshClient, install_secret_filter
from mesh_session import SessionLock, validate_key
from mosdiary.exceptions import QRLoginExpiredException, VerificationCodeExpiredException


def emit(**event):
    print(json.dumps(event, ensure_ascii=False), flush=True)


def qr_image(link: str) -> str | None:
    try:
        import qrcode
        import qrcode.image.svg
        image = qrcode.make(link, image_factory=qrcode.image.svg.SvgPathImage)
        stream = io.BytesIO()
        image.save(stream)
        return "data:image/svg+xml;base64," + base64.b64encode(stream.getvalue()).decode("ascii")
    except ImportError:
        return None


def public_student(student: dict) -> dict | None:
    # Only the authenticated family's children, or a self student profile.
    role = str(student.get("role") or "").lower()
    if role != "student" and not role.endswith(".student"):
        return None
    try:
        sid = int(student["id"])
    except (TypeError, ValueError, KeyError):
        return None
    if sid <= 0:
        return None
    return {"id": sid, "name": str(student.get("name") or "Ученик")[:200],
            "class_name": str(student.get("class_name") or "")[:50], "role": "student"}


async def run():
    if os.environ.get("MESH_ISOLATED") != "1" or os.environ.get("MESH_SESSION_ENCRYPTED") != "1":
        emit(state="error", error="login_failed")
        return 1
    validate_key(os.environ.get("ACCOUNTS_KEY"))
    session = os.environ["MESH_SESSION_FILE"]
    codes: asyncio.Queue[str] = asyncio.Queue(maxsize=1)
    selections: asyncio.Queue[int] = asyncio.Queue(maxsize=1)
    cancelled = asyncio.Event()

    async def commands():
        reader = asyncio.StreamReader(limit=4096)
        protocol = asyncio.StreamReaderProtocol(reader)
        transport, _ = await asyncio.get_running_loop().connect_read_pipe(lambda: protocol, sys.stdin)
        try:
            while not cancelled.is_set():
                raw = await reader.readline()
                if not raw:
                    cancelled.set()
                    return
                try:
                    value = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(value, dict):
                    continue
                action = value.get("action")
                if action == "cancel":
                    cancelled.set()
                    return
                if action == "code":
                    code = value.get("code")
                    if isinstance(code, str) and code.isdigit() and len(code) == 4 and codes.empty():
                        await codes.put(code)
                elif action == "select":
                    try:
                        sid = int(value.get("student_id"))
                    except (ValueError, TypeError):
                        continue
                    if selections.empty():
                        await selections.put(sid)
        finally:
            transport.close()

    deadline = time.time() + 300
    hard_deadline = time.time() + 900

    async def code():
        nonlocal deadline
        deadline = min(time.time() + 300, hard_deadline)
        emit(state="needs_code", expires_at=deadline, code_length=4)
        return await codes.get()

    command_task = asyncio.create_task(commands())
    try:
        with SessionLock(session):
            async with MeshClient(aupd_token="", aupd_refresh_token="", session_file=session,
                                  auto_load_session=False, session_encrypted=True,
                                  session_lock_held=True) as client:
                link, expires = await client.start_qr_login(return_type="link")
                if not isinstance(link, str):
                    raise ValueError("invalid provider link")
                emit(state="waiting", url=link, qr_image=qr_image(link), expires_at=expires)
                deadline = min(float(expires), hard_deadline)
                login_task = asyncio.create_task(client.wait_qr_login(expires, get_code=code, save=False))
                cancel_task = asyncio.create_task(cancelled.wait())
                done = set()
                # The provider may ask for a second factor after the QR was
                # scanned. Its bounded input deadline replaces the QR deadline.
                while time.time() < deadline and not done:
                    done, _ = await asyncio.wait({login_task, cancel_task}, timeout=min(1.0, max(0, deadline - time.time())),
                                                 return_when=asyncio.FIRST_COMPLETED)
                if login_task not in done:
                    login_task.cancel()
                    cancel_task.cancel()
                    await asyncio.gather(login_task, cancel_task, return_exceptions=True)
                    emit(state="cancelled" if cancelled.is_set() else "expired", error="expired")
                    return 1
                cancel_task.cancel()
                await asyncio.gather(cancel_task, return_exceptions=True)
                await login_task
                family = await client.list_students()
                students = [entry for entry in (public_student(s) for s in family if isinstance(s, dict)) if entry]
                if not students:
                    emit(state="error", error="no_students")
                    return 1
                emit(state="select_student", students=students, expires_at=time.time() + 300)
                selection = asyncio.create_task(selections.get())
                cancel_task = asyncio.create_task(cancelled.wait())
                done, _ = await asyncio.wait({selection, cancel_task}, timeout=300, return_when=asyncio.FIRST_COMPLETED)
                if selection not in done:
                    selection.cancel()
                    cancel_task.cancel()
                    await asyncio.gather(selection, cancel_task, return_exceptions=True)
                    emit(state="cancelled" if cancelled.is_set() else "expired", error="expired")
                    return 1
                cancel_task.cancel()
                await asyncio.gather(cancel_task, return_exceptions=True)
                sid = await selection
                selected = next((s for s in students if s["id"] == sid), None)
                if selected is None:
                    emit(state="error", error="login_failed")
                    return 1
                await client.select_student(sid)
                client.save_session()
                emit(state="ready", student=selected)
                return 0
    finally:
        command_task.cancel()
        await asyncio.gather(command_task, return_exceptions=True)


def main():
    install_secret_filter()
    try:
        return asyncio.run(run())
    except KeyboardInterrupt:
        emit(state="cancelled")
    except (QRLoginExpiredException, VerificationCodeExpiredException):
        emit(state="expired", error="expired")
    except Exception:
        # The provider's exceptions can carry login cookies or verification URLs.
        # Keep them out of both the HTTP response and the worker's stdout/stderr.
        emit(state="error", error="login_failed")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
