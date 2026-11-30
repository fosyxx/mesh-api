"""Offline token-rotation tests; no MOSDiary installation or live account needed."""
import asyncio
import importlib.util
import os
import sys
import tempfile
import types
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.fernet import Fernet
from mesh_session import SessionBusy, SessionLock, SessionStorageError, read_session, write_session


def fake_mosdiary_modules():
    package = types.ModuleType("mosdiary")
    package.MOSDiaryClient = type("MOSDiaryClient", (), {})
    exceptions = types.ModuleType("mosdiary.exceptions")
    exceptions.TokenExpired = type("TokenExpired", (Exception,), {})
    exceptions.AuthenticationRequiredException = type("AuthenticationRequiredException", (Exception,), {})

    class APIHTTPException(Exception):
        def __init__(self, status_code):
            self.status_code = status_code
            super().__init__(f"HTTP {status_code}")

    exceptions.APIHTTPException = APIHTTPException
    package.exceptions = exceptions
    modules = {"mosdiary": package, "mosdiary.exceptions": exceptions, "mosdiary.types": types.ModuleType("mosdiary.types")}
    for suffix, names in {
        "profile": ("Family", "FamilyChild"), "homework": ("Homework",),
        "lessons": ("LessonDay",), "marks": ("Mark", "SubjectMark"),
        "schedule_events": ("ScheduleEvent",),
    }.items():
        module = types.ModuleType("mosdiary.types." + suffix)
        for name in names:
            setattr(module, name, type(name, (), {}))
        modules[module.__name__] = module
    return modules


class FakeClient:
    def __init__(self):
        self.aupd_token = "old-access"
        self.aupd_refresh_token = "old-refresh"
        self.calls = 0
        self.id = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    def _ensure_session(self):
        return self

    async def refresh_session(self):
        self.calls += 1
        await asyncio.sleep(0.01)
        return "new-access", "new-refresh"


class RefreshTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "session.enc"
        self.key = Fernet.generate_key()
        self.modules = fake_mosdiary_modules()
        patcher = mock.patch.dict(sys.modules, self.modules)
        patcher.start()
        self.addCleanup(patcher.stop)
        spec = importlib.util.spec_from_file_location(
            "_mesh_client_offline_test", Path(__file__).resolve().parents[1] / "mesh_client.py",
        )
        self.module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = self.module
        spec.loader.exec_module(self.module)
        self.fake = FakeClient()
        patcher = mock.patch.object(self.module, "_build_mosdiary_client", return_value=self.fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = self.module.MeshClient(
            aupd_token="old-access", aupd_refresh_token="old-refresh", student_id=11,
            session_file=self.path, session_encrypted=True, session_key=self.key,
        )
        self.addAsyncCleanup(self.client.close)

    async def test_concurrent_explicit_refresh_rotates_once(self):
        results = await asyncio.gather(self.client.refresh(), self.client.refresh())
        self.assertEqual(results, [("new-access", "new-refresh")] * 2)
        self.assertEqual(self.fake.calls, 1)
        data = read_session(self.path, encrypted=True, key=self.key)
        self.assertEqual(data["aupd_refresh_token"], "new-refresh")
        self.assertNotIn(b"new-refresh", self.path.read_bytes())

    async def test_data_and_attachment_requests_share_one_refresh(self):
        waiting = 0
        ready = asyncio.Event()

        async def barrier():
            nonlocal waiting
            waiting += 1
            if waiting == 2:
                ready.set()
            await ready.wait()

        async def request():
            if self.fake.aupd_token == "old-access":
                await barrier()
                raise self.modules["mosdiary.exceptions"].TokenExpired()
            return "data"

        attachments = types.ModuleType("mesh_attachments")
        attachments.AuthExpired = type("AuthExpired", (Exception,), {})

        async def download(*args, token=None, **kwargs):
            if token == "old-access":
                await barrier()
                raise attachments.AuthExpired()
            return [{"files": ["fixture.pdf"]}]

        attachments.download_homework_attachments = download
        with mock.patch.dict(sys.modules, {"mesh_attachments": attachments}):
            result = await asyncio.gather(
                self.client._call(request), self.client.download_homework_attachments([]),
            )
        self.assertEqual(result[0], "data")
        self.assertEqual(result[1], [{"files": ["fixture.pdf"]}])
        self.assertEqual(self.fake.calls, 1)

    async def test_late_failure_uses_new_generation_instead_of_rotating_again(self):
        generation = self.client._token_generation
        await self.client.refresh()
        await self.client.refresh(expected_generation=generation)
        self.assertEqual(self.fake.calls, 1)

    async def test_rejected_refresh_is_not_sent_twice(self):
        async def fail():
            self.fake.calls += 1
            await asyncio.sleep(0)
            raise self.modules["mosdiary.exceptions"].APIHTTPException(403)
        self.fake.refresh_session = fail
        results = await asyncio.gather(self.client.refresh(), self.client.refresh(), return_exceptions=True)
        self.assertTrue(all(isinstance(r, self.modules["mosdiary.exceptions"].TokenExpired) for r in results))
        self.assertEqual(self.fake.calls, 1)

    async def test_persistence_failure_is_visible(self):
        with mock.patch.object(self.client, "save_session", side_effect=OSError("full disk")):
            with self.assertRaises(SessionStorageError):
                await self.client.refresh()
        self.assertEqual(self.client.aupd_refresh_token, "new-refresh")

    async def test_cli_cannot_read_or_rotate_daemon_owned_pair(self):
        args = Namespace(command="refresh", token=None, refresh_token=None, student_id=None,
                         session_file=str(self.path), timeout=30)
        with self.assertRaises(SessionBusy):
            await self.module._run_cli(args)
        self.assertEqual(self.fake.calls, 0)

    async def test_external_worker_lock_is_not_released_by_client_close(self):
        other = self.path.with_name("external.enc")
        with SessionLock(other):
            client = self.module.MeshClient(
                aupd_token="access", aupd_refresh_token="refresh", student_id=11,
                session_file=other, session_encrypted=True, session_key=self.key,
                session_lock_held=True,
            )
            client.save_session()
            await client.close()
            with self.assertRaises(SessionBusy):
                SessionLock(other).acquire()

    async def test_client_loads_encrypted_pair_and_selected_student(self):
        other = self.path.with_name("saved.enc")
        write_session(other, {"aupd_token": "saved-access", "aupd_refresh_token": "saved-refresh",
                              "student_id": 44}, encrypted=True, key=self.key)
        with mock.patch.object(self.module, "_build_mosdiary_client", return_value=FakeClient()) as builder:
            client = self.module.MeshClient(session_file=other, session_encrypted=True, session_key=self.key)
            await client.close()
        self.assertEqual(builder.call_args.kwargs["aupd_token"], "saved-access")
        self.assertEqual(builder.call_args.kwargs["aupd_refresh_token"], "saved-refresh")
        self.assertEqual(client.student_id, 44)

    async def test_isolated_client_ignores_owner_dotenv_and_env_aliases(self):
        dotenv = self.path.parent / ".env"
        dotenv.write_text("MESH_AUPD_TOKEN=owner-file-token\n")
        environment = {"MESH_ISOLATED": "1", "MESH_AUPD_TOKEN": "owner-access",
                       "AUPD_TOKEN": "owner-alias", "MOSDIARY_TOKEN": "owner-second-alias",
                       "MESH_AUPD_REFRESH_TOKEN": "owner-refresh", "AUPD_REFRESH_TOKEN": "owner-refresh-alias"}
        other = self.path.with_name("isolated.enc")
        with mock.patch.dict(os.environ, environment, clear=True):
            self.assertIsNone(self.module.load_dotenv(str(dotenv)))
            self.assertEqual(self.module.env_tokens(), (None, None))
            with mock.patch.object(self.module, "_build_mosdiary_client", return_value=FakeClient()) as builder:
                client = self.module.MeshClient(session_file=other, auto_load_session=False,
                                                session_encrypted=True, session_key=self.key)
                await client.close()
            self.assertIsNone(builder.call_args.kwargs["aupd_token"])
            self.assertIsNone(builder.call_args.kwargs["aupd_refresh_token"])


if __name__ == "__main__":
    unittest.main()
