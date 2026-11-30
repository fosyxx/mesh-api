"""Offline account/worker lifecycle tests. Provider and network are not used."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from cryptography.fernet import Fernet

from mesh_accounts import MeshError, MeshManager


PARSER = Path(__file__).resolve().parents[1]


class MeshManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fake = self.root / "parser"
        self.fake.mkdir()
        self.key = Fernet.generate_key().decode()
        prefix = f"import sys\nsys.path.insert(0, {str(PARSER)!r})\n"
        self.fake.joinpath("mesh_login_worker.py").write_text(prefix + '''
import json, os, time
from pathlib import Path
from mesh_session import SessionLock, write_session
def emit(**event): print(json.dumps(event), flush=True)
with SessionLock(os.environ['MESH_SESSION_FILE']):
    emit(state='waiting',url='https://login.mos.ru/test',expires_at=time.time()+60,
         qr_image='data:image/svg+xml;base64,PHN2Zy8+',token='must-never-escape')
    emit(state='needs_code')
    for raw in sys.stdin:
        value=json.loads(raw)
        if value.get('action')=='code': break
    emit(state='select_student',students=[{'id':101,'name':'Первый','role':'student'},
                                        {'id':202,'name':'Второй','role':'student'}])
    for raw in sys.stdin:
        value=json.loads(raw)
        if value.get('action')=='select': break
    sid=int(value['student_id'])
    write_session(os.environ['MESH_SESSION_FILE'],{'aupd_token':'private-access-'+str(sid),
                  'aupd_refresh_token':'private-refresh-'+str(sid),'student_id':sid})
    emit(state='ready',student={'id':sid,'name':'Выбранный','role':'student'},
         token='must-never-escape')
''', encoding="utf-8")
        self.fake.joinpath("mesh_daemon.py").write_text(prefix + '''
import json, os, time
from pathlib import Path
from mesh_session import SessionLock, read_session
with SessionLock(os.environ['MESH_SESSION_FILE']):
    session=read_session(os.environ['MESH_SESSION_FILE'])
    sid=int(os.environ['MESH_STUDENT_ID'])
    assert session['student_id']==sid
    assert os.environ.get('MESH_ISOLATED')=='1'
    assert os.environ.get('MESH_HTTP')=='0'
    school=Path(os.environ['MESH_BOT_DIR'])
    (school/'homework.json').write_text(json.dumps([{'id':7,'student_id':sid}]))
    (school/'meta.json').write_text(json.dumps({'homework':'2026-11-07T12:00:00+03:00'}))
    (school/'worker_status.json').write_text(json.dumps({'at':time.time(), 'state':'active'}))
    (school/'environment.json').write_text(json.dumps(sorted(os.environ)))
    while True: time.sleep(.1)
''', encoding="utf-8")
        self.manager = MeshManager(self.root / "state", self.fake, key=self.key, poll_interval=.1)
        self.addCleanup(self.manager.stop)

    def until(self, check, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = check()
            if result:
                return result
            time.sleep(.02)
        self.fail("condition did not become true")

    def link(self, account="a", sid=202):
        self.manager.start_login(account)
        self.until(lambda: self.manager.login_status(account)["login"]["state"] == "needs_code")
        self.manager.submit_code(account, "1234")
        self.until(lambda: self.manager.login_status(account)["login"]["state"] == "select_student")
        self.manager.select_student(account, sid)
        self.until(lambda: self.manager.status(account)["login"]["state"] == "complete")
        self.until(lambda: self.manager.status(account)["state"] == "active")
        return self.manager.status(account)

    def test_missing_or_invalid_key_fails_before_creating_login_process(self):
        for value in ("", "not-a-key"):
            manager = MeshManager(self.root / ("key-" + str(len(value))), self.fake, key=value)
            with mock.patch("mesh_accounts.subprocess.Popen") as popen:
                with self.assertRaises(MeshError) as caught:
                    manager.start_login("a")
                self.assertEqual(caught.exception.code, "key_not_configured")
                popen.assert_not_called()
            self.assertFalse(manager.status("a")["configured"])
            manager.stop()

    def test_default_local_key_is_persistent_and_not_regenerated_over_old_sessions(self):
        state = self.root / "local-key"
        with mock.patch.dict(os.environ, {"ACCOUNTS_KEY": "", "ACCOUNTS_PREVIOUS_KEYS": ""}):
            first = MeshManager(state, self.fake)
            self.addCleanup(first.stop)
            self.assertTrue(first.status("a")["configured"])
            path = state / ".session-key"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            original = path.read_bytes()
            second = MeshManager(state, self.fake)
            self.addCleanup(second.stop)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(first._environment("1" * 32)["ACCOUNTS_KEY"], second._environment("1" * 32)["ACCOUNTS_KEY"])
            old = self.root / "lost-old-key"
            (old / "connections" / "existing").mkdir(parents=True)
            (old / "connections" / "existing" / "session.enc").write_bytes(b"old encrypted session must survive")
            missing = MeshManager(old, self.fake)
            self.addCleanup(missing.stop)
            self.assertFalse(missing.status("a")["configured"])
            self.assertFalse((old / ".session-key").exists())

    def test_legacy_registration_never_starts_or_moves_external_daemon(self):
        school = self.root / "owner-school"
        school.mkdir()
        homework = school / "homework.json"
        homework.write_text('[{"id":17}]')
        with mock.patch("mesh_accounts.subprocess.Popen") as popen:
            result = self.manager.register_legacy_owner("owner", school)
            self.manager.start()
            self.manager._reconcile()
            self.assertTrue(result["legacy"])
            self.assertEqual(self.manager.school_dir("owner"), school)
            self.manager.disable("owner")
            self.assertIsNone(self.manager.school_dir("owner"))
            self.manager.delete("owner")
            popen.assert_not_called()
        self.assertEqual(homework.read_text(), '[{"id":17}]')

    def test_two_accounts_are_isolated_with_persistent_selected_students(self):
        with mock.patch.dict(os.environ, {"MESH_AUPD_TOKEN": "OWNER-ACCESS", "AUPD_TOKEN": "OWNER-ALIAS",
                                           "MESH_STUDENT_ID": "999", "PYTHONPATH": "/owner/code"}):
            first = self.link("a", 101)
            second = self.link("b", 202)
        a = self.manager.school_dir("a")
        b = self.manager.school_dir("b")
        self.assertNotEqual(a, b)
        self.assertNotEqual(first["connection_id"], second["connection_id"])
        self.assertEqual(json.loads((a / "homework.json").read_text())[0]["student_id"], 101)
        self.assertEqual(json.loads((b / "homework.json").read_text())[0]["student_id"], 202)
        keys = json.loads((b / "environment.json").read_text())
        self.assertNotIn("AUPD_TOKEN", keys)
        self.assertNotIn("PYTHONPATH", keys)
        with mock.patch.dict(os.environ, {"MESH_PROXY": "http://fixture-proxy:3128", "MESH_REQUIRE_PROXY": "1"}):
            env = self.manager._environment(second["connection_id"], 202)
        self.assertEqual(env["MESH_REQUIRE_PROXY"], "1")
        self.assertEqual(env["MESH_PROXY"], "http://fixture-proxy:3128")
        self.assertEqual(env["MESH_AUPD_TOKEN"], "")
        self.assertEqual(env["MESH_STUDENT_ID"], "202")
        self.assertEqual(env["MESH_SESSION_ENCRYPTED"], "1")
        session = b.parent / "session.enc"
        self.assertNotIn(b"private-access", session.read_bytes())
        self.assertNotIn(b"private-refresh", session.read_bytes())
        self.assertNotIn("must-never-escape", json.dumps(self.manager.status("b")))
        self.assertNotIn("private-access", (self.root / "state" / "mesh.sqlite3").read_bytes().decode("latin1"))
        self.manager.stop()
        resumed = MeshManager(self.root / "state", self.fake, key=self.key, poll_interval=.1)
        self.addCleanup(resumed.stop)
        resumed.start()
        self.until(lambda: resumed.status("b")["state"] == "active")
        self.assertEqual(resumed.status("b")["student"]["id"], 202)
        self.assertEqual(resumed.school_dir("b"), b)

    def test_unconfirmed_student_is_rejected_without_persisting_any_session(self):
        self.manager.start_login("a")
        self.until(lambda: self.manager.status("a")["login"]["state"] == "needs_code")
        self.manager.submit_code("a", "1234")
        self.until(lambda: self.manager.status("a")["login"]["state"] == "select_student")
        with self.assertRaises(MeshError) as caught:
            self.manager.select_student("a", 999)
        self.assertEqual(caught.exception.status, 403)
        self.assertIsNone(self.manager.school_dir("a"))
        self.assertEqual(list((self.root / "state").rglob("session.enc")), [])
        with self.assertRaises(MeshError):
            self.manager.select_student("b", 101)

    def test_cancel_and_expiry_remove_pending_secrets_and_links(self):
        self.manager.start_login("a")
        self.until(lambda: self.manager.status("a")["login"]["state"] == "needs_code")
        attempt = self.manager._logins["a"]
        self.manager.cancel_login("a")
        self.assertIsNotNone(attempt.process.poll())
        self.assertFalse(attempt.folder.exists())
        self.assertIsNone(self.manager.status("a")["login"]["url"])
        self.manager.start_login("a")
        with self.manager._guard:
            attempt = self.manager._logins["a"]
            attempt.expires_at = time.time() - 1
            self.manager.status("a")
        self.assertEqual(self.manager.status("a")["login"]["state"], "expired")
        self.assertFalse(attempt.folder.exists())

    def test_disable_stops_only_owned_worker_and_delete_removes_its_state(self):
        self.link("a", 101)
        self.link("b", 202)
        old = self.manager.school_dir("a")
        self.manager.disable("a")
        self.assertIsNone(self.manager.school_dir("a"))
        self.assertEqual(self.manager.status("a")["state"], "disabled")
        self.assertEqual(self.manager.status("b")["state"], "active")
        self.manager.delete("a")
        self.assertFalse(old.parent.exists())
        self.assertEqual(self.manager.status("a")["state"], "unlinked")
        self.assertTrue(self.manager.school_dir("b").is_dir())

    def test_rebind_changes_connection_only_after_provider_and_student_confirmation(self):
        first = self.link("a", 101)
        old = self.manager.school_dir("a")
        self.manager.rebind("a")
        self.until(lambda: self.manager.status("a")["login"]["state"] == "needs_code")
        self.assertEqual(self.manager.school_dir("a"), old)
        self.manager.cancel_login("a")
        self.assertEqual(self.manager.status("a")["connection_id"], first["connection_id"])
        second = self.link("a", 202)
        self.assertNotEqual(first["connection_id"], second["connection_id"])
        self.assertEqual(second["student"]["id"], 202)
        self.assertNotIn(first["connection_id"], self.manager._workers)

    def test_second_manager_cannot_supervise_same_registry(self):
        self.manager.start()
        second = MeshManager(self.root / "state", self.fake, key=self.key)
        self.addCleanup(second.stop)
        with self.assertRaises(MeshError) as caught:
            second.start()
        self.assertEqual(caught.exception.code, "manager_busy")

    def test_crashed_worker_restarts_with_same_connection_and_student(self):
        linked = self.link("a", 202)
        cid = linked["connection_id"]
        process = self.manager._workers[cid].process
        process.kill()
        process.wait(timeout=3)
        self.manager._reconcile()
        self.assertEqual(self.manager.status("a")["state"], "error")
        self.manager._retry[cid] = (1, 0)
        self.manager._reconcile()
        self.until(lambda: self.manager.status("a")["state"] == "active")
        self.assertNotEqual(self.manager._workers[cid].process.pid, process.pid)
        self.assertEqual(self.manager.status("a")["student"]["id"], 202)

    def test_unreadable_session_exit_is_terminal_needs_reauth(self):
        linked = self.link("a", 202)
        cid = linked["connection_id"]
        school = self.manager.school_dir("a")
        with self.manager._guard:
            (school / "worker_status.json").write_text(json.dumps({
                "at": time.time(), "state": "needs_reauth", "error": "session_unreadable"}))
            process = self.manager._workers[cid].process
            process.kill()
            process.wait(timeout=3)
            self.manager._reconcile()
            self.manager._retry[cid] = (1, 0)
            self.manager._reconcile()
        self.assertNotIn(cid, self.manager._workers)
        self.assertEqual(self.manager.status("a")["state"], "needs_reauth")
        self.assertEqual(self.manager.school_dir("a"), school)

    def test_designated_main_connection_overrides_external_folder(self):
        """12.11: главный, назначенный в приложении: хранится в базе и живёт, пока связь активна."""
        self.link("a")
        folder = Path(self.manager.connection_snapshot("a")[1])
        self.assertIsNone(self.manager.main_connection_account())
        self.manager.set_main_connection("a")
        self.assertEqual(self.manager.main_connection_account(), "a")
        self.assertEqual(Path(self.manager.connection_snapshot("a")[1]), folder)
        # назначение переживает перезапуск менеджера (тот же каталог состояния)
        second = MeshManager(self.root / "state", self.fake, key=self.key, poll_interval=.1)
        self.addCleanup(second.stop)
        self.assertEqual(second.main_connection_account(), "a")
        # отключённая связь главным быть не может — тихо возвращаемся к внешнему демону
        self.manager.disable("a")
        self.assertIsNone(self.manager.main_connection_account())
        # назначение без активной связи отклоняется
        with self.assertRaises(MeshError):
            self.manager.set_main_connection("ghost")
        # снятие
        self.manager.set_main_connection(None)

    def test_connection_snapshot_is_one_binding_and_disabled_path_is_absent(self):
        linked = self.link("a", 202)
        snapshot = self.manager.connection_snapshot("a")
        self.assertEqual(snapshot, (linked["connection_id"], self.manager.school_dir("a")))
        self.manager.disable("a")
        self.assertEqual(self.manager.connection_snapshot("a"), (linked["connection_id"], None))
        self.assertTrue(snapshot[1].is_dir())
        self.assertEqual(self.manager.connection_snapshot("missing"), (None, None))

    def test_key_rotation_reads_old_session_and_new_login_writes_primary(self):
        old = self.link("a", 202)
        self.manager.stop()
        next_key = Fernet.generate_key().decode()
        rotated = MeshManager(self.root / "state", self.fake, key=next_key, previous_keys=[self.key], poll_interval=.1)
        self.addCleanup(rotated.stop)
        self.manager = rotated
        rotated.start()
        self.until(lambda: rotated.status("a")["state"] == "active")
        before = rotated.status("a")
        self.assertNotEqual(before["key_id"], before["session_key_id"])
        self.assertEqual(before["session_key_id"], old["key_id"])
        self.assertEqual(rotated._environment(old["connection_id"], 202)["ACCOUNTS_PREVIOUS_KEYS"], self.key)
        new = self.link("a", 101)
        self.assertEqual(new["key_id"], new["session_key_id"])
        public = json.dumps(new)
        self.assertNotIn(self.key, public)
        self.assertNotIn(next_key, public)
        invalid = MeshManager(self.root / "invalid-previous", self.fake, key=next_key, previous_keys=["bad"])
        self.addCleanup(invalid.stop)
        self.assertFalse(invalid.status("a")["configured"])


if __name__ == "__main__":
    unittest.main()
