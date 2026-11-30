"""The app consumes a public file manifest, not the downloader's private index."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mesh_attachments as ma


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.school = Path(self.temporary.name) / "school"
        self.root = self.school / "attachments"
        self.root.mkdir(parents=True)
        self.url = "https://school.mos.ru/api/files/123/download?signature=private-signed-value"
        self.raw = {"id": 10, "subject_name": "Алгебра", "date": "2026-11-07",
                    "attachments": [{"url": self.url, "file_name": "Задание.pdf"}]}
        self.homework = ma.normalize_homework([self.raw])
        self.relative = "Алгебра/2026-11-07/Задание.pdf"
        self.actual = self.root / self.relative
        self.actual.parent.mkdir(parents=True)
        self.actual.write_bytes(b"%PDF-1.4 offline fixture")
        self.index = ma.Index(self.root / ma.INDEX_NAME)
        self.key = ma._attachments_of(self.homework[0])[0].key
        self.index.files[self.key] = {"path": self.relative, "size": self.actual.stat().st_size,
                                      "at": "2026-11-07T00:00:00+00:00"}
        self.index.set_cooldown(ma._utcnow(), 3600, "private-provider-state")
        self.index.save()

    def test_export_download_endpoint_actual_filename_without_network(self):
        with mock.patch.object(ma, "_download_one", side_effect=AssertionError("network forbidden")) as download:
            exported = ma.export_app_index(self.homework, self.root)
            again = ma.export_app_index(self.homework, self.root)
        download.assert_not_called()
        relative = "attachments/" + self.relative
        expected = {"id": "att-" + hashlib.sha1(relative.encode()).hexdigest()[:12],
                    "name": "Задание.pdf", "rel": relative, "mime": "application/pdf",
                    "size": self.actual.stat().st_size}
        self.assertEqual(exported, {"10": [expected]})
        self.assertEqual(again, exported)
        self.assertEqual(json.loads((self.root / "index.json").read_text()), exported)
        public = (self.root / "index.json").read_text()
        self.assertNotIn("https://", public)
        self.assertNotIn("private-signed-value", public)
        self.assertNotIn("private-provider-state", public)
        self.assertNotIn("cooldown", public)

    def test_raw_input_and_homework_id_fallback_export_same_file_once(self):
        raw = dict(self.raw, homework_id=None)
        raw["attachments"] = raw["attachments"] * 2
        exported = ma.export_app_index([raw, raw], self.root, school_dir=self.school)
        self.assertEqual(len(exported["10"]), 1)
        explicit = dict(self.homework[0], homework_id=99)
        self.assertEqual(set(ma.export_app_index([explicit], self.root)), {"99"})

    def test_new_signature_for_same_file_does_not_require_new_download(self):
        updated = ma.normalize_homework([dict(self.raw, attachments=[{
            "url": self.url.replace("private-signed-value", "rotated-signature"),
            "file_name": "Задание.pdf",
        }])])
        self.assertEqual(len(ma.export_app_index(updated, self.root)["10"]), 1)

    def test_traversal_and_external_symlink_are_not_published(self):
        external = self.school / "private.txt"
        external.write_text("must never be exposed")
        for malicious in ("../private.txt", str(external)):
            with self.subTest(path=malicious):
                self.index.files[self.key]["path"] = malicious
                self.index.save()
                self.assertEqual(ma.export_app_index(self.homework, self.root), {})
        symlink = self.root / "link.pdf"
        symlink.symlink_to(external)
        self.index.files[self.key]["path"] = "link.pdf"
        self.index.save()
        self.assertEqual(ma.export_app_index(self.homework, self.root), {})

    def test_zero_size_missing_and_malformed_index_entries_are_skipped(self):
        self.actual.write_bytes(b"")
        self.assertEqual(ma.export_app_index(self.homework, self.root), {})
        self.actual.unlink()
        self.assertEqual(ma.export_app_index(self.homework, self.root), {})
        self.index.files[self.key] = {"path": 11}
        self.index.save()
        self.assertEqual(ma.export_app_index(self.homework, self.root), {})
        self.index.files[self.key] = "malformed"
        self.index.save()
        self.assertEqual(ma.export_app_index(self.homework, self.root), {})

    def test_empty_homework_removes_stale_public_entries(self):
        self.assertTrue(ma.export_app_index(self.homework, self.root))
        self.assertEqual(ma.export_app_index([], self.root), {})
        self.assertEqual(json.loads((self.root / "index.json").read_text()), {})

    def test_attachment_root_outside_school_is_rejected(self):
        other = Path(self.temporary.name) / "another-account"
        with self.assertRaises(ValueError):
            ma.export_app_index(self.homework, self.root, school_dir=other)


if __name__ == "__main__":
    unittest.main()
