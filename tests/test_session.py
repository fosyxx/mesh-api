"""Offline checks for token persistence and shared process ownership."""
import os
import errno
import hashlib
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.fernet import Fernet
from mesh_session import (SessionBusy, SessionLock, SessionStorageError, key_id, read_session,
                          session_key_id, validate_key, write_session)


class SessionStorageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "private" / "session.enc"
        self.key = Fernet.generate_key()
        self.data = {"aupd_token": "access-secret-1", "aupd_refresh_token": "refresh-secret-1", "student_id": 22}

    def test_encrypted_round_trip_and_permissions(self):
        write_session(self.path, self.data, encrypted=True, key=self.key)
        self.assertEqual(read_session(self.path, encrypted=True, key=self.key), self.data)
        payload = self.path.read_bytes()
        self.assertNotIn(b"access-secret-1", payload)
        self.assertNotIn(b"refresh-secret-1", payload)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(list(self.path.parent.glob("*.tmp")), [])

    def test_invalid_or_missing_key_fails_before_writing(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            for key in (None, "bad key"):
                with self.subTest(key=key):
                    with self.assertRaises(SessionStorageError):
                        write_session(self.path, self.data, encrypted=True, key=key)
        self.assertFalse(self.path.exists())

    def test_wrong_key_or_plaintext_cannot_downgrade(self):
        write_session(self.path, self.data, encrypted=True, key=self.key)
        with self.assertRaises(SessionStorageError):
            read_session(self.path, encrypted=True, key=Fernet.generate_key())
        with self.assertRaises(SessionStorageError):
            read_session(self.path, encrypted=False)
        write_session(self.path, self.data, encrypted=False)
        with self.assertRaises(SessionStorageError):
            read_session(self.path, encrypted=True, key=self.key)

    def test_legacy_plaintext_is_explicitly_supported(self):
        write_session(self.path, self.data, encrypted=False)
        self.assertEqual(read_session(self.path, encrypted=False), self.data)

    def test_failed_replace_keeps_previous_pair_and_cleans_temporary(self):
        write_session(self.path, self.data, encrypted=True, key=self.key)
        with mock.patch("mesh_session.os.replace", side_effect=OSError("disk unavailable")):
            with self.assertRaises(OSError):
                write_session(self.path, {"aupd_token": "new"}, encrypted=True, key=self.key)
        self.assertEqual(read_session(self.path, encrypted=True, key=self.key), self.data)
        self.assertEqual(list(self.path.parent.glob("*.tmp")), [])

    def test_same_session_has_one_owner_and_lock_is_reusable(self):
        first = SessionLock(self.path).acquire()
        self.addCleanup(first.release)
        with self.assertRaises(SessionBusy):
            SessionLock(self.path).acquire()
        first.release()
        with SessionLock(self.path):
            with SessionLock(self.path.with_name("other.enc")):
                pass
        self.assertTrue(self.path.with_name("session.enc.lock").exists())

    def test_busy_error_identifies_live_owner_even_when_note_is_stale(self):
        with SessionLock(self.path) as owner:
            owner.path.write_text("pid 999999999\n")
            with self.assertRaises(SessionBusy) as error:
                SessionLock(self.path).acquire()
            self.assertIn(str(owner.path.absolute()), str(error.exception))
            self.assertIn(f"PID {os.getpid()}", str(error.exception))
            self.assertNotIn("999999999", str(error.exception))

    def test_flock_failure_is_not_reported_as_another_running_process(self):
        with mock.patch("fcntl.flock", side_effect=OSError(errno.ENOLCK, "No locks available")):
            with self.assertRaises(SessionStorageError) as error:
                SessionLock(self.path).acquire()
        self.assertNotIsInstance(error.exception, SessionBusy)
        self.assertIn(f"errno={errno.ENOLCK}", str(error.exception))
        self.assertIn(str(self.path) + ".lock", str(error.exception))
        # A failed acquire closes its fd and doesn't prevent a later attempt.
        with SessionLock(self.path):
            pass

    def test_rotation_reads_previous_key_and_writes_only_primary_key(self):
        old, new = self.key, Fernet.generate_key()
        write_session(self.path, self.data, encrypted=True, key=old, previous_keys=())
        self.assertEqual(read_session(self.path, encrypted=True, key=new, previous_keys=(old,)), self.data)
        write_session(self.path, self.data, encrypted=True, key=new, previous_keys=(old,))
        payload = self.path.read_bytes()
        self.assertTrue(payload.startswith(b"MESH-SESSION-FERNET-2\n"))
        self.assertEqual(payload.split(b"\n", 2)[1].decode(), hashlib.sha256(new).hexdigest()[:12])
        self.assertEqual(read_session(self.path, encrypted=True, key=new, previous_keys=()), self.data)
        with self.assertRaises(SessionStorageError):
            read_session(self.path, encrypted=True, key=old, previous_keys=())

    def test_v1_ciphertext_survives_key_rotation(self):
        self.path.parent.mkdir(parents=True)
        ciphertext = Fernet(self.key).encrypt(json.dumps(self.data).encode())
        self.path.write_bytes(b"MESH-SESSION-FERNET-1\n" + ciphertext)
        self.assertEqual(read_session(self.path, encrypted=True, key=Fernet.generate_key(),
                                      previous_keys=(self.key,)), self.data)

    def test_previous_key_csv_from_env_and_explicit_empty_override(self):
        write_session(self.path, self.data, encrypted=True, key=self.key, previous_keys=())
        new = Fernet.generate_key()
        with mock.patch.dict(os.environ, {"ACCOUNTS_PREVIOUS_KEYS": " " + self.key.decode() + " , "}):
            self.assertEqual(read_session(self.path, encrypted=True, key=new), self.data)
            with self.assertRaises(SessionStorageError):
                read_session(self.path, encrypted=True, key=new, previous_keys=())

    def test_every_previous_key_is_validated_on_read_write_and_validation(self):
        write_session(self.path, self.data, encrypted=True, key=self.key, previous_keys=())
        previous = (Fernet.generate_key(), "invalid-previous-key")
        with self.assertRaises(SessionStorageError):
            validate_key(self.key, previous_keys=previous)
        with self.assertRaises(SessionStorageError):
            read_session(self.path, encrypted=True, key=self.key, previous_keys=previous)
        original = self.path.read_bytes()
        with self.assertRaises(SessionStorageError):
            write_session(self.path, self.data, encrypted=True, key=self.key, previous_keys=previous)
        self.assertEqual(self.path.read_bytes(), original)
        with mock.patch.dict(os.environ, {"ACCOUNTS_PREVIOUS_KEYS": "invalid-previous-key"}):
            with self.assertRaises(SessionStorageError):
                validate_key(self.key)
            validate_key(self.key, previous_keys=())

    def test_key_id_is_nonsecret_and_does_not_change_session_dict(self):
        expected = hashlib.sha256(self.key).hexdigest()[:12]
        self.assertEqual(session_key_id(self.key, previous_keys=()), expected)
        self.assertEqual(key_id(self.key, previous_keys=()), expected)
        write_session(self.path, self.data, encrypted=True, key=self.key, previous_keys=())
        self.assertEqual(read_session(self.path, encrypted=True, key=self.key, previous_keys=()), self.data)

    def test_malformed_v2_header_is_not_treated_as_plaintext_or_legacy(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"MESH-SESSION-FERNET-2\ninvalid-header\nopaque")
        with self.assertRaises(SessionStorageError):
            read_session(self.path, encrypted=True, key=self.key, previous_keys=())


if __name__ == "__main__":
    unittest.main()
