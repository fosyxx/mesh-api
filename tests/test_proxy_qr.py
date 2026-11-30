"""Real mosdiary QR requests through a loopback CONNECT proxy; no external IO."""
import asyncio
import datetime
import importlib.util
import os
from pathlib import Path
import ssl
import sys
import tempfile
import time
import unittest
from unittest import mock

from aiohttp import ClientSession, TCPConnector, web
from aiohttp.abc import AbstractResolver
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mosdiary.exceptions import APIException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class DenyExternalDNS(AbstractResolver):
    def __init__(self):
        self.attempts = []

    async def resolve(self, host, port=0, family=0):
        self.attempts.append(host)
        raise AssertionError(f"Direct DNS is forbidden in this fixture: {host}")

    async def close(self):
        pass


class ProxyQrTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        spec = importlib.util.spec_from_file_location(
            "_proxy_qr_client_test", Path(__file__).resolve().parents[1] / "mesh_client.py")
        self.module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = self.module
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(self.module)
        self.resolver = DenyExternalDNS()
        self.requests, self.tunnels = [], []
        self.reject_proxy = False
        self.connections = set()

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback MESH fixture")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName("school.mos.ru"), x509.DNSName("login.mos.ru")]), critical=False)
                .sign(key, hashes.SHA256()))
        certificate = self.folder / "fixture.pem"
        private_key = self.folder / "fixture-key.pem"
        certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        private_key.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                 serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(certificate, private_key)
        self.client_tls = ssl.create_default_context(cafile=str(certificate))
        app = web.Application()
        app.router.add_route("*", "/{path:.*}", self.origin)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        self.addAsyncCleanup(self.runner.cleanup)
        site = web.TCPSite(self.runner, "127.0.0.1", 0, ssl_context=server_tls)
        await site.start()
        self.origin_port = site._server.sockets[0].getsockname()[1]
        self.proxy = await asyncio.start_server(self.tunnel, "127.0.0.1", 0)
        self.addAsyncCleanup(self.close_proxy)
        port = self.proxy.sockets[0].getsockname()[1]
        self.proxy_url = f"http://127.0.0.1:{port}"

    async def close_proxy(self):
        self.proxy.close()
        await self.proxy.wait_closed()
        for task in tuple(self.connections):
            task.cancel()
        await asyncio.gather(*tuple(self.connections), return_exceptions=True)

    async def origin(self, request):
        self.requests.append((request.host, request.path))
        if request.path == "/v3/auth/sudir/login":
            return web.Response(text='<meta content="url=https://login.mos.ru/entry">', content_type="text/html")
        if request.path == "/entry":
            raise web.HTTPFound("https://login.mos.ru/redirected")
        if request.path == "/redirected":
            return web.Response(text="fixture login")
        if request.path == "/sps/login/methods/headless/qrCode/pull":
            return web.json_response({"command": "showQRCode", "link": "https://login.mos.ru/fixture-only",
                                      "expires": int(time.time()) + 60})
        raise web.HTTPNotFound()

    async def tunnel(self, reader, writer):
        task = asyncio.current_task()
        self.connections.add(task)
        upstream = None
        pumps = []
        try:
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            method, target, _ = header.split(b"\r\n", 1)[0].decode("ascii").split()
            self.assertEqual(method, "CONNECT")
            self.assertIn(target, {"school.mos.ru:443", "login.mos.ru:443"})
            self.tunnels.append(target)
            if self.reject_proxy:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            incoming, upstream = await asyncio.open_connection("127.0.0.1", self.origin_port)
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()

            async def relay(source, destination):
                while data := await source.read(65536):
                    destination.write(data)
                    await destination.drain()

            pumps = [asyncio.create_task(relay(reader, upstream)), asyncio.create_task(relay(incoming, writer))]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            for connection in (upstream, writer):
                if connection is not None:
                    connection.close()
                    await connection.wait_closed()
            self.connections.discard(task)

    async def qr(self, **environment):
        def local_session(**kwargs):
            kwargs["connector"] = TCPConnector(ssl=self.client_tls, resolver=self.resolver)
            return ClientSession(**kwargs)

        env = {"MESH_PROXY": self.proxy_url, "MESH_SESSION_ENCRYPTED": "0", **environment}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch("aiohttp.ClientSession", side_effect=local_session):
            async with self.module.MeshClient(session_file=self.folder / "session.json",
                                              auto_load_session=False, timeout=1) as client:
                return await asyncio.wait_for(client.start_qr_login(), 5)

    def assert_proxy_route(self):
        self.assertEqual(self.requests, [
            ("school.mos.ru", "/v3/auth/sudir/login"),
            ("login.mos.ru", "/entry"),
            ("login.mos.ru", "/redirected"),
            ("login.mos.ru", "/sps/login/methods/headless/qrCode/pull"),
        ])
        self.assertEqual(set(self.tunnels), {"school.mos.ru:443", "login.mos.ru:443"})
        self.assertEqual(self.resolver.attempts, [])

    async def test_qr_initialization_and_redirects_use_explicit_proxy(self):
        link, expiry = await self.qr()
        self.assertEqual(link, "https://login.mos.ru/fixture-only")
        self.assertGreater(expiry, time.time())
        self.assert_proxy_route()

    async def test_explicit_proxy_wins_over_environment_proxy_and_no_proxy(self):
        await self.qr(MESH_TRUST_ENV="1", HTTPS_PROXY="http://127.0.0.1:1",
                      https_proxy="http://127.0.0.1:1", NO_PROXY="school.mos.ru,login.mos.ru",
                      no_proxy="school.mos.ru,login.mos.ru")
        self.assert_proxy_route()

    async def test_failed_proxy_does_not_fall_back_to_direct_connection(self):
        self.reject_proxy = True
        with self.assertRaises(APIException):
            await self.qr()
        self.assertEqual(self.tunnels, ["school.mos.ru:443"])
        self.assertEqual(self.requests, [])
        self.assertEqual(self.resolver.attempts, [])


if __name__ == "__main__":
    unittest.main()
