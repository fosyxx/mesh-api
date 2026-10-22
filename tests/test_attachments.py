"""Тесты вложений ДЗ (mesh_attachments). Сеть не нужна: используется локальный сервер aiohttp.

Запуск из корня проекта:   python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import aiohttp  # noqa: E402
from aiohttp import web  # noqa: E402

import mesh_attachments as ma  # noqa: E402


def hw(hid, subject, day, attachments=None, materials=None, entry=7):
    return {
        "id": hid, "subject_name": subject, "date": day, "homework": f"ДЗ {hid}",
        "attachments": attachments or [], "materials": materials or [], "homework_entry_student_id": entry,
    }


def file_material(url, title=None, mtype="attachments", url_type="download"):
    return {"type": mtype, "title": title or "", "urls": [{"url": url, "type": url_type}]}


class ExtractTests(unittest.TestCase):
    def test_file_materials_are_found_and_players_are_skipped(self):
        item = hw(1, "Русский язык", "2026-10-23", materials=[
            file_material("https://school.mos.ru/files/1.pdf", "Упражнения"),
            file_material("https://uchebnik.mos.ru/player/9", "Тест", mtype="TestSpecification", url_type="player"),
        ])
        found = ma.extract_attachments(item)
        self.assertEqual([a.url for a in found], ["https://school.mos.ru/files/1.pdf"])
        self.assertEqual(found[0].name, "Упражнения")

    def test_mobile_items_and_answer_attachments(self):
        item = hw(2, "Алгебра", "2026-10-24", entry=99,
                  materials=[{"type": "attachments", "items": [
                      {"title": "Схема", "file_size": 2048, "urls": [{"url": "/api/f/5/download", "url_type": "download"}]}]}],
                  attachments=[{"id": 55, "file_name": "Ответ.png", "file_size": 10}, {"foo": 1}, "https://x.ru/a.docx"])
        urls = [a.url for a in ma.extract_attachments(item)]
        self.assertIn("https://school.mos.ru/api/f/5/download", urls)
        self.assertIn("https://school.mos.ru/api/family/web/v1/homeworks/99/attachment/55", urls)
        self.assertIn("https://x.ru/a.docx", urls)
        self.assertEqual(len(urls), 3)

    def test_foreign_schemes_are_ignored(self):
        item = hw(3, "Х", "2026-10-25", attachments=["javascript:alert(1)", "file:///etc/passwd", "ftp://h/a.pdf", "data:text/plain,1"])
        self.assertEqual(ma.extract_attachments(item), [])

    def test_normalize_is_idempotent_and_keeps_raw(self):
        raw = [{"id": 1, "file_name": "a.png", "file_size": 5}]
        once = ma.normalize_homework([hw(1, "Х", "2026-10-23", attachments=raw)])
        self.assertTrue(all(isinstance(u, str) for u in once[0]["attachments"]))
        self.assertEqual(once[0]["attachments_raw"], raw)
        self.assertEqual(once[0]["homework_id"], 1)
        self.assertEqual(ma.normalize_homework(once), once)


class PathSafetyTests(unittest.TestCase):
    def test_paths_stay_inside_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for subject, day, name in [("Алгебра/геометрия", "2026-10-23", "../../etc/passwd"), ("..", "..", ".."),
                                       ("Физика", "2026-10-23", "a" * 400 + ".pdf"), ("Лит\x00ра", "д", 'x<>:"|?*.txt')]:
                path = ma.target_path(root, subject, day, name)
                self.assertTrue(path.resolve().is_relative_to(root.resolve()), (subject, name))
                self.assertLessEqual(len(path.name.encode()), 200)
            self.assertTrue(ma.target_path(root, "Физика", "d", "a" * 400 + ".pdf").name.endswith(".pdf"))


class DownloadTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.seen = []  # (host, path, Authorization, Cookie)

        async def record(request):
            self.seen.append((request.host.split(":")[0], request.path, request.headers.get("Authorization"), request.headers.get("Cookie")))

        async def direct(request):
            await record(request)
            return web.Response(body=b"%PDF" + b"x" * 100, content_type="application/pdf",
                                headers={"Content-Disposition": "attachment; filename*=UTF-8''%D0%97%D0%B0%D0%B4.pdf"})

        async def redirect(request):
            await record(request)
            raise web.HTTPFound(f"http://localhost:{self.port}/blob?sig=SECRET")

        async def blob(request):
            await record(request)
            return web.Response(body=b"%PDF" + b"y" * 200, content_type="application/pdf")

        async def page(request):
            await record(request)
            return web.Response(text="<html>Войдите в систему</html>", content_type="text/html")

        async def limited(request):
            await record(request)
            return web.Response(status=429, headers={"Retry-After": "120"})

        app = web.Application()
        app.add_routes([web.get("/f/direct/{n}", direct), web.get("/f/redir", redirect), web.get("/blob", blob),
                        web.get("/f/page", page), web.get("/f/limited", limited)])
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.session = aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())
        self.tmp = tempfile.TemporaryDirectory()
        self.save = Path(self.tmp.name) / "attachments"
        self.policy = ma.Policy(delay_min=0, delay_max=0.01, initial_delay=(0, 0), long_pause=(0, 0),
                                auth_hosts=("127.0.0.1",), allow_insecure_auth=True)

    async def asyncTearDown(self):
        await self.session.close()
        await self.runner.cleanup()
        self.tmp.cleanup()

    async def run_dl(self, items, **kw):
        return await ma.download_homework_attachments(
            self.session, ma.normalize_homework(items), self.save, token="TOKEN123", policy=kw.pop("policy", self.policy), **kw)

    async def test_contract_and_no_redownload(self):
        items = [hw(1, "Русский язык", "2026-10-23", attachments=[f"{self.base}/f/direct/1"]), hw(2, "Физика", "2026-10-24")]
        result = await self.run_dl(items)
        self.assertEqual(len(result), 1)  # ДЗ без файлов в результат не попадает
        self.assertEqual(set(result[0]), {"subject", "date", "homework_id", "files"})
        self.assertEqual((result[0]["subject"], result[0]["date"], result[0]["homework_id"]), ("Русский язык", "2026-10-23", 1))
        file = Path(result[0]["files"][0])
        self.assertTrue(file.is_absolute() and file.is_file())
        self.assertEqual(file.relative_to(self.save.resolve()).parts[:2], ("Русский язык", "2026-10-23"))
        self.assertEqual(file.name, "Зад.pdf")  # имя из Content-Disposition (RFC 5987)
        requests_before = len(self.seen)
        self.assertEqual(await self.run_dl(items), result)
        self.assertEqual(len(self.seen), requests_before, "уже скачанный файл запрошен повторно")

    async def test_token_goes_only_to_own_host_not_after_redirect(self):
        await self.run_dl([hw(1, "Х", "2026-10-23", attachments=[f"{self.base}/f/redir"])])
        by_host = {host: auth for host, _path, auth, _cookie in self.seen}
        self.assertEqual(by_host["127.0.0.1"], "Bearer TOKEN123")
        self.assertIsNone(by_host["localhost"], "токен уехал на сторонний хост после редиректа")
        self.assertTrue(all(cookie is None for host, _p, _a, cookie in self.seen if host == "localhost"))
        self.assertNotIn("SECRET", (self.save / ".attachments_index.json").read_text(encoding="utf-8"))

    async def test_html_page_is_not_saved_as_a_file(self):
        """Регресс: страница входа когда-то сохранялась как html.html (расширение бралось из самого ответа)."""
        result = await self.run_dl([hw(1, "Х", "2026-10-23", attachments=[f"{self.base}/f/page"])])
        self.assertEqual(result, [])
        self.assertEqual([p for p in self.save.rglob("*") if p.is_file() and not p.name.startswith(".")], [])
        before = len(self.seen)
        await self.run_dl([hw(1, "Х", "2026-10-23", attachments=[f"{self.base}/f/page"])])
        self.assertEqual(len(self.seen), before, "повторная попытка сразу же")

    async def test_429_stops_the_run_and_sets_a_persistent_pause(self):
        items = [hw(1, "А", "2026-10-23", attachments=[f"{self.base}/f/limited"]),
                 hw(2, "Б", "2026-10-24", attachments=[f"{self.base}/f/direct/2"])]
        self.assertEqual(await self.run_dl(items), [])
        self.assertEqual([p for _h, p, _a, _c in self.seen], ["/f/limited"], "после 429 пошли новые запросы")
        index = json.loads((self.save / ".attachments_index.json").read_text(encoding="utf-8"))
        self.assertTrue(index["cooldown_until"])
        before = len(self.seen)
        await self.run_dl(items)
        self.assertEqual(len(self.seen), before, "запросы во время паузы")

    async def test_per_run_limit(self):
        items = [hw(1, "А", "2026-10-23", attachments=[f"{self.base}/f/direct/{n}" for n in range(5)])]
        policy = ma.Policy(delay_min=0, delay_max=0.01, initial_delay=(0, 0), long_pause=(0, 0), max_per_run=2,
                           auth_hosts=("127.0.0.1",), allow_insecure_auth=True)
        counts = []
        for _ in range(3):
            before = len(self.seen)
            await self.run_dl(items, policy=policy)
            counts.append(len(self.seen) - before)
        self.assertEqual(counts, [2, 2, 1])


if __name__ == "__main__":
    unittest.main()
