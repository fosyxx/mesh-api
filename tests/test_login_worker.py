"""QR worker protocol tests with a fake provider and in-memory stdin transport."""
import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.fernet import Fernet
from mesh_session import SessionBusy, SessionLock, read_session, write_session


class LoginWorkerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.session = Path(self.temporary.name) / "session.enc"
        self.key = Fernet.generate_key().decode("ascii")
        self.environment = {"MESH_ISOLATED": "1", "MESH_SESSION_ENCRYPTED": "1",
                            "MESH_SESSION_FILE": str(self.session), "ACCOUNTS_KEY": self.key}
        self.events = []
        self.instances = []
        self.sent_tasks = []
        self.connected = asyncio.Event()
        self.provider_wait = asyncio.Event()
        self.protocol = None
        self.cancel_at = None
        self.eof_at = None
        self.selected_id = 22
        self.require_code = False
        self.qr_expiry = time.time() + 60
        self.provider_error = None
        self.family = [
            {"id": 8, "name": "Parent", "role": "parent", "private_token": "never-publish"},
            {"id": 11, "name": "First child", "role": "student", "class_name": "7А"},
            {"id": 22, "name": "Second child", "role": "student", "class_name": "9Б"},
        ]
        case = self

        class Provider:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.selected = None
                self.saved = False
                self.closed = False
                self.cancelled = False
                self.code = None
                case.instances.append(self)

            async def __aenter__(self):
                await asyncio.sleep(0)  # Let the command reader attach.
                return self

            async def __aexit__(self, *exc):
                self.closed = True

            async def start_qr_login(self, return_type="link"):
                case.assertEqual(return_type, "link")
                return "https://login.mos.ru/qr?challenge=account-scoped", case.qr_expiry

            async def wait_qr_login(self, expires, get_code=None, save=True):
                case.assertFalse(save, "Unselected provider tokens must not be persisted")
                if case.provider_error:
                    raise case.provider_error
                if case.cancel_at == "waiting" or case.eof_at == "waiting":
                    try:
                        await case.provider_wait.wait()
                    except asyncio.CancelledError:
                        self.cancelled = True
                        raise
                if case.require_code:
                    self.code = await get_code()
                return "provider-access-secret", "provider-refresh-secret"

            async def list_students(self):
                return case.family

            async def select_student(self, sid):
                self.selected = sid

            def save_session(self):
                # The worker must still own the session throughout selection
                # and persistence, before the daemon can be launched.
                with case.assertRaises(SessionBusy):
                    SessionLock(case.session).acquire()
                write_session(case.session, {"aupd_token": "provider-access-secret",
                                             "aupd_refresh_token": "provider-refresh-secret",
                                             "student_id": self.selected},
                              encrypted=True, key=case.key)
                self.saved = True

        client_module = types.ModuleType("mesh_client")
        client_module.MeshClient = Provider
        client_module.install_secret_filter = lambda: None
        lifecycle = types.ModuleType("mesh_worker_lifecycle")
        lifecycle.bind_to_parent = lambda: None
        exceptions = types.ModuleType("mosdiary.exceptions")
        for name in ("QRLoginExpiredException", "VerificationCodeExpiredException"):
            setattr(exceptions, name, type(name, (TimeoutError,), {}))
        package = types.ModuleType("mosdiary")
        package.exceptions = exceptions
        self.exceptions = exceptions
        patcher = mock.patch.dict(sys.modules, {"mesh_client": client_module,
                                               "mesh_worker_lifecycle": lifecycle,
                                               "mosdiary": package, "mosdiary.exceptions": exceptions})
        patcher.start()
        self.addCleanup(patcher.stop)
        spec = importlib.util.spec_from_file_location(
            "_mesh_login_worker_offline", Path(__file__).resolve().parents[1] / "mesh_login_worker.py",
        )
        self.worker = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = self.worker
        spec.loader.exec_module(self.worker)
        self.worker.emit = self.emit
        self.worker.qr_image = lambda link: "data:image/svg+xml;base64,fixture"

    async def feed(self, command=None, *, eof=False):
        await self.connected.wait()
        if eof:
            self.protocol.eof_received()
        else:
            self.protocol.data_received(json.dumps(command).encode("utf-8") + b"\n")

    def emit(self, **event):
        self.events.append(event)
        state = event["state"]
        if state == self.cancel_at:
            self.sent_tasks.append(asyncio.create_task(self.feed({"action": "cancel"})))
        elif state == self.eof_at:
            self.sent_tasks.append(asyncio.create_task(self.feed(eof=True)))
        elif state == "needs_code":
            # A malformed pre-submission cannot fill the queue or consume the
            # expected four-digit provider callback.
            self.sent_tasks.append(asyncio.create_task(self.feed({"action": "code", "code": "123"})))
            self.sent_tasks.append(asyncio.create_task(self.feed({"action": "code", "code": "1234"})))
        elif state == "select_student":
            self.sent_tasks.append(asyncio.create_task(self.feed({"action": "select", "student_id": self.selected_id})))

    async def run_worker(self):
        case = self

        class Transport:
            def close(self):
                pass

        async def connect_read_pipe(factory, pipe):
            protocol = factory()
            case.protocol = protocol
            case.connected.set()
            return Transport(), protocol

        loop = asyncio.get_running_loop()
        with mock.patch.dict(os.environ, self.environment, clear=True), \
             mock.patch.object(loop, "connect_read_pipe", new=connect_read_pipe):
            try:
                result = await asyncio.wait_for(self.worker.run(), timeout=2)
            finally:
                if self.sent_tasks:
                    await asyncio.gather(*self.sent_tasks, return_exceptions=True)
        # A finished login must release process ownership, including errors.
        with SessionLock(self.session):
            pass
        return result

    async def test_success_saves_only_confirmed_selected_child_and_no_public_tokens(self):
        self.assertEqual(await self.run_worker(), 0)
        provider = self.instances[0]
        self.assertEqual(provider.selected, 22)
        self.assertTrue(provider.saved)
        self.assertTrue(provider.closed)
        selected_event = next(event for event in self.events if event["state"] == "select_student")
        self.assertEqual({s["id"] for s in selected_event["students"]}, {11, 22})
        data = read_session(self.session, encrypted=True, key=self.key)
        self.assertEqual(data["student_id"], 22)
        public = json.dumps(self.events)
        for secret in ("provider-access-secret", "provider-refresh-secret", "never-publish"):
            self.assertNotIn(secret, public)
            self.assertNotIn(secret.encode(), self.session.read_bytes())
        self.assertEqual(provider.kwargs["aupd_token"], "")
        self.assertEqual(provider.kwargs["aupd_refresh_token"], "")
        self.assertTrue(provider.kwargs["session_lock_held"])
        self.assertTrue(provider.kwargs["session_encrypted"])
        self.assertFalse(provider.kwargs["auto_load_session"])

    async def test_spoofed_student_id_is_not_persisted(self):
        self.selected_id = 999
        self.assertEqual(await self.run_worker(), 1)
        self.assertFalse(self.instances[0].saved)
        self.assertIsNone(self.instances[0].selected)
        self.assertFalse(self.session.exists())
        self.assertEqual(self.events[-1], {"state": "error", "error": "login_failed"})

    async def test_parent_profile_cannot_be_selected(self):
        self.selected_id = 8
        self.assertEqual(await self.run_worker(), 1)
        self.assertFalse(self.session.exists())

    async def test_no_verified_students_does_not_create_session(self):
        self.family = self.family[:1]
        self.assertEqual(await self.run_worker(), 1)
        self.assertEqual(self.events[-1], {"state": "error", "error": "no_students"})
        self.assertFalse(self.session.exists())

    async def test_cancel_while_waiting_closes_provider_without_saving_tokens(self):
        self.cancel_at = "waiting"
        self.assertEqual(await self.run_worker(), 1)
        self.assertEqual(self.events[-1]["state"], "cancelled")
        self.assertTrue(self.instances[0].closed)
        self.assertFalse(self.session.exists())

    async def test_eof_from_supervisor_cancels_login(self):
        self.eof_at = "waiting"
        self.assertEqual(await self.run_worker(), 1)
        self.assertEqual(self.events[-1]["state"], "cancelled")
        self.assertFalse(self.session.exists())

    async def test_cancel_before_student_selection_never_persists_pair(self):
        self.cancel_at = "select_student"
        self.assertEqual(await self.run_worker(), 1)
        self.assertEqual(self.events[-1]["state"], "cancelled")
        self.assertFalse(self.session.exists())

    async def test_expired_qr_never_persists_pair(self):
        self.qr_expiry = time.time() - 1
        self.assertEqual(await self.run_worker(), 1)
        self.assertEqual(self.events[-1]["state"], "expired")
        self.assertFalse(self.session.exists())

    async def test_second_factor_receives_four_digits_and_has_its_own_deadline(self):
        self.require_code = True
        self.qr_expiry = time.time() + 2
        self.assertEqual(await self.run_worker(), 0)
        self.assertEqual(self.instances[0].code, "1234")
        waiting = next(e for e in self.events if e["state"] == "waiting")
        code = next(e for e in self.events if e["state"] == "needs_code")
        self.assertEqual(code["code_length"], 4)
        self.assertGreater(code["expires_at"], waiting["expires_at"])
        self.assertNotIn('"code":', json.dumps(self.events))

    async def test_provider_error_releases_lock_and_does_not_persist(self):
        self.provider_error = self.exceptions.VerificationCodeExpiredException("provider-private-cookie")
        with self.assertRaises(self.exceptions.VerificationCodeExpiredException):
            await self.run_worker()
        with SessionLock(self.session):
            pass
        self.assertFalse(self.session.exists())
        self.assertNotIn("provider-private-cookie", json.dumps(self.events))

    def test_main_reports_expired_provider_exceptions_without_their_messages(self):
        for cls in (self.exceptions.QRLoginExpiredException, self.exceptions.VerificationCodeExpiredException):
            with self.subTest(exception=cls.__name__):
                self.events.clear()
                with mock.patch.object(self.worker, "run", new=mock.AsyncMock(side_effect=cls("private-provider-data"))):
                    self.assertEqual(self.worker.main(), 1)
                self.assertEqual(self.events, [{"state": "expired", "error": "expired"}])


if __name__ == "__main__":
    unittest.main()
