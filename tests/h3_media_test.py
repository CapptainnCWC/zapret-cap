"""Integration tests with a local TLS-authenticated HTTP/3 server and the public CLI."""
import asyncio
import gzip
import json
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
from urllib.parse import urlsplit
import tempfile
import unittest

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = 8 * 1024 * 1024
SIZE = SAMPLE * 3


class MetadataTest(unittest.TestCase):
    def test_dns_failure_is_reported_before_quic_without_leaking_url(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "yt-dlp").write_text(
                "import sys\n"
                "print(\"ERROR: Failed to resolve www.youtube.com for \""
                "'https://media.test/?signature=fixture-secret', file=sys.stderr)\n"
                "sys.exit(1)\n"
            )
            proc = subprocess.run(["python3", "-I", ROOT / "lib/h3_media.py", "--ytdlp-dir", directory, "--json"],
                                  capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual((report["stage"], report["protocol"], report["bytes"]), ("metadata", None, 0))
        self.assertIn("DNS", report["error"])
        self.assertNotIn("fixture-secret", proc.stdout + proc.stderr)


class Server(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)

    def quic_event_received(self, event):
        for item in self.http.handle_event(event):
            if not isinstance(item, HeadersReceived):
                continue
            headers = dict(item.headers)
            if headers[b":method"] == b"HEAD":
                self.http.send_headers(item.stream_id, [(b":status", b"403")], end_stream=True)
                self.transmit()
                continue
            start, end = map(int, re.fullmatch(rb"bytes=(\d+)-(\d+)", headers[b"range"]).groups())
            stream = item.stream_id
            mode = headers[b":path"].split(b"?", 1)[0]
            status = b"200" if mode == b"/ignores-range" else b"206"
            actual_start = start + 1 if mode == b"/wrong-range" else start
            self.http.send_headers(stream, [
                (b":status", status), (b"content-type", b"text/html" if mode == b"/html" else b"audio/mp4"),
                (b"content-range", f"bytes {actual_start}-{end}/{SIZE}".encode())])
            amount = end - start + 1
            if mode == b"/short":
                amount = 18000
            if mode == b"/pause":
                self.http.send_data(stream, b"A" * 18000, end_stream=False)
                asyncio.get_running_loop().call_later(2.3, self.finish, stream, amount - 18000)
            else:
                self.finish(stream, amount)

    def finish(self, stream, amount):
        self.http.send_data(stream, b"A" * amount, end_stream=True)
        self.transmit()


class MediaTest(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory()
        cls.root = Path(cls.workspace.name)
        cls.cert = cls.root / "cert.pem"
        cls.key = cls.root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-keyout", cls.key, "-out", cls.cert, "-subj", "/CN=media.test",
                        "-addext", "subjectAltName=DNS:media.test"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @classmethod
    def tearDownClass(cls):
        cls.workspace.cleanup()

    async def asyncSetUp(self):
        config = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
        config.load_cert_chain(self.cert, self.key)
        self.server = await serve("127.0.0.1", 0, configuration=config, create_protocol=Server)
        self.port = self.server._transport.get_extra_info("sockname")[1]

    async def asyncTearDown(self):
        self.server.close()

    async def measure(self, path="good", *, trust=True, qlog=None):
        info = self.root / "info.json"
        info.write_text(json.dumps({"url": f"https://media.test:{self.port}/{path}?signature=fixture-secret",
                                    "filesize": SIZE}))
        cmd = [ROOT / "zapret", "test", "h3", "--json", "--ip", "127.0.0.1", "--info-json", info]
        if trust:
            cmd += ["--ca-file", self.cert]
        if qlog:
            cmd += ["--qlog", qlog]
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE)
        stdout, _ = await asyncio.wait_for(proc.communicate(), 45)
        result = json.loads(stdout)
        self.assertEqual(result["ok"], proc.returncode == 0)
        return result

    async def test_reachability_checks_headers_without_downloading_video(self):
        sys.path.insert(0, str(ROOT / "lib"))
        try:
            from h3_media import transfer
        finally:
            sys.path.pop(0)
        report = {"ok": False, "headers_only": True, "bytes": 0, "max_gap_ms": 0}
        await asyncio.wait_for(transfer(urlsplit(f"https://media.test:{self.port}/"), None, None, None,
                                        SimpleNamespace(ip="127.0.0.1", ca_file=self.cert), report, None), 5)
        self.assertTrue(report["ok"])
        self.assertEqual((report["http_status"], report["bytes"]), ("403", 0))

    async def test_fresh_authenticated_streams(self):
        ids = []
        for i in range(2):
            qlog = self.root / f"pass-{i}.qlog.gz"
            report = await self.measure(qlog=qlog)
            self.assertTrue(report["ok"], report)
            self.assertEqual((report["bytes"], report["protocol"], report["session_resumed"]),
                             (SAMPLE, "h3", False))
            self.assertLessEqual(report["range_start"], SIZE - SAMPLE)
            self.assertGreater(report["bytes_per_second"], 0)
            self.assertEqual(qlog.stat().st_mode & 0o777, 0o600)
            with gzip.open(qlog, "rt") as f:
                trace = f.read()
            self.assertNotIn("fixture-secret", trace)
            ids.append(json.loads(trace)["traces"][0]["common_fields"]["ODCID"])
        self.assertNotEqual(ids[0], ids[1])

    async def test_wrong_or_ignored_range(self):
        for path in ("wrong-range", "ignores-range"):
            with self.subTest(path=path):
                self.assertFalse((await self.measure(path))["ok"])

    async def test_html_instead_of_media(self):
        result = await self.measure("html")
        self.assertFalse(result["ok"])
        self.assertIn("тип содержимого", result["error"])

    async def test_short_download(self):
        result = await self.measure("short")
        self.assertFalse(result["ok"])
        self.assertEqual(result["bytes"], 18000)

    async def test_complete_but_stalled(self):
        result = await self.measure("pause")
        self.assertFalse(result["ok"])
        self.assertEqual(result["bytes"], SAMPLE)
        self.assertGreater(result["max_gap_ms"], 2000)

    async def test_certificate_rejected(self):
        result = await self.measure(trust=False)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "handshake")


if __name__ == "__main__":
    unittest.main(verbosity=2)
