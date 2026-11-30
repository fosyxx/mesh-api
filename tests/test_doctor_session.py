"""Diagnostics must understand encrypted managed sessions without exposing them."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mesh_session import write_session


class DoctorSessionTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("_doctor_session_test", Path(__file__).resolve().parents[1] / "mesh_doctor.py")
        self.doctor = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.doctor)

    def test_encrypted_session_and_rotation_are_readable_but_secrets_are_scrubbed(self):
        with tempfile.TemporaryDirectory() as temporary:
            session = Path(temporary) / "session.enc"
            old, primary = Fernet.generate_key().decode(), Fernet.generate_key().decode()
            write_session(session, {"aupd_token": "private-access-cookie", "aupd_refresh_token": "private-refresh-cookie"}, encrypted=True, key=old, previous_keys=())
            with mock.patch.dict(os.environ, {"MESH_ISOLATED": "1", "MESH_SESSION_ENCRYPTED": "1",
                                             "MESH_SESSION_FILE": str(session), "ACCOUNTS_KEY": primary,
                                             "ACCOUNTS_PREVIOUS_KEYS": old}):
                self.assertEqual(self.doctor.read_session_tokens(), ("private-access-cookie", "private-refresh-cookie", session))
                self.doctor.collect_secrets(None, {})
                public = self.doctor.scrub(" ".join([old, primary, "private-access-cookie", "private-refresh-cookie"]))
                for secret in (old, primary, "private-access-cookie", "private-refresh-cookie"):
                    self.assertNotIn(secret, public)
                self.assertEqual(self.doctor.load_dotenv(), (None, {}))
                self.assertEqual(self.doctor._env_lookup(("MESH_AUPD_TOKEN",), {"MESH_AUPD_TOKEN": "owner"}), (None, ""))


if __name__ == "__main__":
    unittest.main()
