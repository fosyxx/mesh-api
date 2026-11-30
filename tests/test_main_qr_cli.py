"""Main server QR login supplies Mos ID's second-factor callback, offline."""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import unittest

from test_refresh import fake_mosdiary_modules
from mesh_session import SessionBusy, SessionLock, read_session


class MainQrCliTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        patcher = mock.patch.dict(sys.modules, fake_mosdiary_modules())
        patcher.start(); self.addCleanup(patcher.stop)
        spec = importlib.util.spec_from_file_location("_main_qr_cli_test", Path(__file__).resolve().parents[1] / "mesh_client.py")
        self.module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = self.module
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(self.module)

    async def test_flash_call_accepts_four_phone_digits_and_does_not_echo_them(self):
        output = io.StringIO()
        with mock.patch("getpass.getpass", side_effect=["12345678", " 3491 "]) as prompt, contextlib.redirect_stdout(output):
            value = await self.module._read_verification_code()
        self.assertEqual(value, "3491")
        self.assertIn("входящего звонка", prompt.call_args.args[0])
        self.assertNotIn("3491", output.getvalue())
        self.assertNotIn("12345678", output.getvalue())

    async def test_sms_uses_six_digit_code(self):
        with mock.patch("getpass.getpass", return_value="845193") as prompt:
            self.assertEqual(await self.module._read_verification_code("sms"), "845193")
        self.assertIn("6 цифр", prompt.call_args.args[0])

    async def test_cli_waits_for_second_factor_and_preserves_selected_session_path(self):
        case = self
        with tempfile.TemporaryDirectory() as tmp:
            session = Path(tmp) / "existing-main-session.json"
            class Provider:
                def __init__(self, **kwargs):
                    self.session_file = kwargs["session_file"]
                    self.closed = False
                    case.assertEqual(self.session_file, str(session))
                    case.assertFalse(kwargs["auto_load_session"])
                    case.assertEqual(kwargs["aupd_token"], "")
                    case.assertEqual(kwargs["aupd_refresh_token"], "")
                async def connect(self): pass
                async def close(self): self.closed = True
                async def start_qr_login(self, return_type, *, timeout):
                    case.assertEqual(timeout, 30.0)
                    return "https://login.mos.ru/fixture-only", int(time.time()) + 60
                async def wait_qr_login(self, expiry, *, verification_method, get_code):
                    case.assertEqual(verification_method, "flash_call")
                    case.assertEqual(await get_code(), "3491")
                    session.write_text("fixture provider session")
                    return "fixture-access-secret", "fixture-refresh-secret"
            args = self.module._build_parser().parse_args(["qr-login", "--session-file", str(session)])
            output = io.StringIO()
            with mock.patch.object(self.module, "MeshClient", Provider), mock.patch("getpass.getpass", return_value="3491"), \
                 mock.patch.object(self.module, "_print_terminal_qr"), contextlib.redirect_stdout(output):
                result = await self.module._run_cli(args)
            self.assertTrue(session.is_file())
            self.assertEqual(result["saved_to"], str(session))
            self.assertNotIn("fixture-access-secret", repr(result) + output.getvalue())
            self.assertNotIn("3491", output.getvalue())

    async def test_real_client_qr_then_students_reuses_and_releases_session_lock(self):
        """Exercise the real wrapper/storage; replace only the remote provider."""
        case = self
        with tempfile.TemporaryDirectory() as tmp:
            session = Path(tmp) / "existing-main-session.json"
            session.write_text(json.dumps({"aupd_token": "expired-fixture-access", "aupd_refresh_token": "expired-fixture-refresh"}))
            instances = []
            class Provider:
                def __init__(self, **kwargs):
                    self.aupd_token = kwargs["aupd_token"]
                    self.aupd_refresh_token = kwargs["aupd_refresh_token"]
                    self.uid = self.id = None
                    self.closed = False
                    instances.append(self)
                async def __aenter__(self):
                    with case.assertRaises(SessionBusy):
                        SessionLock(session).acquire()
                    return self
                async def __aexit__(self, *exc):
                    self.closed = True
                async def start_qr_login(self, return_type):
                    case.assertFalse(self.aupd_token)
                    case.assertFalse(self.aupd_refresh_token)
                    return "https://login.mos.ru/fixture-only", int(time.time()) + 60
                async def wait_qr_login(self, expiry, *, verification_method, get_code, trust_browser):
                    case.assertEqual(await get_code(), "3491")
                    return "fixture-new-access", "fixture-new-refresh"
                async def get_family_info(self):
                    return SimpleNamespace(children=[], profile=SimpleNamespace(
                        id=11, last_name="Fixture", first_name="Student", role="student"))
                async def get_base_info(self):
                    self.uid = "fixture-uid"
                    return {}
            output = io.StringIO()
            with mock.patch.dict(os.environ, {"MESH_SESSION_ENCRYPTED": "0"}), \
                 mock.patch.object(self.module, "_build_mosdiary_client", side_effect=Provider), \
                 mock.patch("getpass.getpass", return_value="3491"), \
                 mock.patch.object(self.module, "_print_terminal_qr"), contextlib.redirect_stdout(output):
                args = self.module._build_parser().parse_args(["qr-login", "--session-file", str(session)])
                result = await self.module._run_cli(args)
                self.assertEqual(result["saved_to"], str(session))
                self.assertTrue(instances[-1].closed)
                with SessionLock(session):
                    pass
                data = read_session(session, encrypted=False)
                self.assertEqual(data["aupd_refresh_token"], "fixture-new-refresh")
                args = self.module._build_parser().parse_args(["students", "--session-file", str(session)])
                students = await self.module._run_cli(args)
                self.assertEqual(students[0]["id"], 11)
                self.assertEqual(instances[-1].aupd_token, "fixture-new-access")
                self.assertTrue(instances[-1].closed)
                with SessionLock(session):
                    pass
            self.assertNotIn("fixture-new-refresh", output.getvalue())
            self.assertNotIn("3491", output.getvalue())

    async def test_qr_initialization_deadline_cancels_provider_and_releases_session(self):
        import asyncio
        cancelled = asyncio.Event()
        class Provider:
            aupd_token = aupd_refresh_token = None
            async def __aenter__(self): return self
            async def __aexit__(self, *args): pass
            async def start_qr_login(self, **kwargs):
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.dict(os.environ, {"MESH_SESSION_ENCRYPTED": "0"}), \
             mock.patch.object(self.module, "_build_mosdiary_client", return_value=Provider()):
            path = Path(tmp) / "main.json"
            async with self.module.MeshClient(session_file=path, auto_load_session=False) as client:
                with self.assertRaisesRegex(TimeoutError, "Не удалось получить QR"):
                    await client.start_qr_login(timeout=0.01)
                self.assertTrue(cancelled.is_set())
            with SessionLock(path):
                pass

    async def test_require_proxy_rejects_missing_explicit_proxy_before_connecting(self):
        args = self.module._build_parser().parse_args(["qr-login", "--require-proxy"])
        with mock.patch.dict(os.environ, {"MESH_PROXY": "", "MESH_TRUST_ENV": "1", "HTTPS_PROXY": "http://fixture-proxy:3128"}), \
             mock.patch.object(self.module, "MeshClient") as client:
            with self.assertRaisesRegex(ValueError, "MESH_PROXY"):
                await self.module._run_cli(args)
            client.assert_not_called()

    def test_explicit_env_file_is_loaded_instead_of_default_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old-parser.env"
            path.write_text("MESH_PROXY=http://fixture-user:fixture-password@127.0.0.1:3128\n")
            output = io.StringIO()
            env = {key: value for key, value in os.environ.items() if key not in {"MESH_PROXY", "MESH_ISOLATED"}}
            def run(coroutine):
                coroutine.close()
                self.assertEqual(self.module._proxy(), "http://fixture-user:fixture-password@127.0.0.1:3128")
                return {}
            with mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(self.module.asyncio, "run", side_effect=run), contextlib.redirect_stdout(output):
                self.assertEqual(self.module.main(["qr-login", "--env-file", str(path), "--require-proxy"]), 0)
            self.assertIn(str(path), output.getvalue())
            self.assertNotIn("fixture-password", output.getvalue())

    def test_utf8_bom_does_not_hide_proxy_assignment(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env"
            path.write_text("MESH_PROXY=http://fixture-proxy:3128\nMESH_REQUIRE_PROXY=1\n", encoding="utf-8-sig")
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(self.module.load_dotenv(str(path)), path)
                self.assertEqual(self.module._proxy(), "http://fixture-proxy:3128")
                self.assertTrue(self.module._require_proxy())

    def test_missing_explicit_env_file_prevents_network(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(self.module.asyncio, "run") as run, \
             mock.patch.object(self.module, "error_hint", return_value=None), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.module.main(["qr-login", "--env-file", str(Path(tmp) / "missing.env")]), 1)
            run.assert_not_called()

    def test_required_proxy_setting_blocks_all_client_construction_without_network(self):
        with mock.patch.dict(os.environ, {"MESH_REQUIRE_PROXY": "1", "MESH_PROXY": ""}), \
             mock.patch.object(self.module, "MOSDiaryClient") as provider:
            with self.assertRaisesRegex(ValueError, "MESH_REQUIRE_PROXY"):
                self.module._build_mosdiary_client(aupd_token="fixture-token")
            provider.assert_not_called()

    def test_terminal_qr_works_with_existing_qrcode_dependency_without_segno(self):
        output = io.StringIO()
        with mock.patch.dict(sys.modules, {"segno": None}), contextlib.redirect_stdout(output):
            self.module._print_terminal_qr("https://login.mos.ru/fixture-only")
        self.assertGreater(len(output.getvalue().splitlines()), 10)


if __name__ == "__main__":
    unittest.main()
