"""Offline parser integration: encrypted state, lock lifetime and public exports."""
import asyncio
import importlib.util
import json
import logging
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mesh_session import SessionBusy, SessionLock, write_session


class DaemonAccountTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = Fernet.generate_key().decode()
        self.env = mock.patch.dict(os.environ, {
            "MESH_ISOLATED": "1", "MESH_SESSION_ENCRYPTED": "1", "ACCOUNTS_KEY": self.key,
            "MESH_SESSION_FILE": str(self.root / "session.enc"),
            "MESH_CACHE_DIR": str(self.root / "cache"), "MESH_BOT_DIR": str(self.root / "school"),
            "MESH_LOG_FILE": str(self.root / "mesh.log"), "MESH_HTTP": "0", "MESH_STUDENT_ID": "202",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        client = types.ModuleType("mesh_client")
        client.MeshClient = object
        client.env_tokens = lambda: (None, None)
        client.error_hint = lambda *a: ""
        client.install_secret_filter = lambda: None
        client.is_proxy_config_error = lambda *a: False
        client.jwt_times = lambda *a: (None, None)
        client.load_dotenv = lambda: None
        lifecycle = types.ModuleType("mesh_worker_lifecycle")
        lifecycle.bind_to_parent = lambda: None
        spec = importlib.util.spec_from_file_location("_mesh_daemon_account_tests", Path(__file__).resolve().parents[1] / "mesh_daemon.py")
        self.module = importlib.util.module_from_spec(spec)
        root_logger = logging.getLogger()
        handlers_before, level_before = list(root_logger.handlers), root_logger.level
        with mock.patch.dict(sys.modules, {"mesh_client": client, "mesh_worker_lifecycle": lifecycle}):
            spec.loader.exec_module(self.module)

        def restore_logging():
            for handler in self.module._log_handlers:
                if handler not in handlers_before:
                    root_logger.removeHandler(handler)
                    handler.close()
            root_logger.setLevel(level_before)

        self.addCleanup(restore_logging)
        self.addAsyncCleanup(self.module._reset_client)

    async def test_daemon_reads_encrypted_session_and_exports_meta_without_tokens(self):
        write_session(self.root / "session.enc", {"aupd_token": "private-access", "aupd_refresh_token": "private-refresh", "student_id": 202})
        self.assertEqual(self.module._session_tokens(), ("private-access", "private-refresh"))
        self.module._last["homework"] = self.module._now()
        self.module._save_meta()
        self.module._save_worker_status("active")
        self.assertEqual(json.loads((self.root / "cache/meta.json").read_text()),
                         json.loads((self.root / "school/meta.json").read_text()))
        public = (self.root / "school/worker_status.json").read_text()
        self.assertEqual(json.loads(public)["state"], "active")
        self.assertNotIn("private-access", public)
        self.assertNotIn("private-refresh", public)

    async def test_missing_or_wrong_key_is_needs_reauth_not_owner_fallback(self):
        write_session(self.root / "session.enc", {"aupd_token": "private-access", "aupd_refresh_token": "private-refresh"})
        with mock.patch.dict(os.environ, {"ACCOUNTS_KEY": Fernet.generate_key().decode()}):
            with self.assertRaises(SystemExit):
                await self.module.main()
        result = json.loads((self.root / "school/worker_status.json").read_text())
        self.assertEqual(result["state"], "needs_reauth")
        self.assertEqual(result["error"], "session_unreadable")
        with SessionLock(self.root / "session.enc"):
            pass  # main releases process ownership even if startup fails.

    async def test_main_locks_before_reading_session_and_releases_after_return(self):
        checked = []

        async def fake_main():
            with self.assertRaises(SessionBusy):
                SessionLock(self.root / "session.enc").acquire()
            checked.append(True)

        with mock.patch.object(self.module, "_main", fake_main):
            await self.module.main()
        self.assertEqual(checked, [True])
        with SessionLock(self.root / "session.enc"):
            pass

    async def test_auth_failure_cannot_be_hidden_by_concurrent_success(self):
        self.module._auth_block["until"] = self.module._now()
        self.module._save_worker_status("active")
        result = json.loads((self.root / "school/worker_status.json").read_text())
        self.assertEqual(result["state"], "needs_reauth")

    async def test_reset_cancels_attachment_user_before_closing_shared_client(self):
        events = []

        async def attachment():
            try:
                await asyncio.Event().wait()
            finally:
                events.append("attachment_finished")

        class Client:
            async def close(self):
                events.append("client_closed")

        self.module._attach_task = asyncio.create_task(attachment())
        await asyncio.sleep(0)
        self.module._client = Client()
        await self.module._reset_client()
        self.assertEqual(events, ["attachment_finished", "client_closed"])


if __name__ == "__main__":
    unittest.main()
