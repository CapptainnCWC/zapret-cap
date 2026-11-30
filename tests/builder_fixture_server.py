"""Local TLS and HTTP/3 origins for the four-namespace builder tests."""
import asyncio
import http.server
from pathlib import Path
import re
import signal
import ssl
import sys
import threading
import time

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

ROOT = Path(sys.argv[1])
ADDRESS = "0.0.0.0"
SAMPLE = 1024 * 1024 * 12


def representation(path, interval):
    if path == "/__down":
        return 200, b"application/octet-stream", b"x" * (8 * 1024 * 1024), {}
    if path == "/player":
        return 200, b"text/html", b'<video src="/clip.webm" autoplay muted playsinline></video>', {}
    if path == "/clip.webm":
        media = (ROOT / "clip.webm").read_bytes()
    elif path == "/sample":
        media = b"x" * SAMPLE
    else:
        return 200, b"application/octet-stream", b"x" * 65536, {}
    mime = b"video/webm"
    match = re.fullmatch(r"bytes=(\d+)-(\d*)", interval or "")
    if not match:
        return 200, mime, media, {}
    start = int(match[1])
    end = min(int(match[2]) if match[2] else len(media) - 1, len(media) - 1)
    if start > end:
        return 416, mime, b"", {}
    return 206, mime, media[start:end + 1], {"Content-Range": f"bytes {start}-{end}/{len(media)}"}


class HTTPS(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(8)
        self.request.do_handshake()
        super().setup()

    def do_GET(self):
        status, mime, body, headers = representation(self.path, self.headers.get("Range"))
        self.send_response(status)
        self.send_header("Content-Type", mime.decode())
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Accept-Ranges", "bytes")
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        try:
            if self.path == "/":
                for offset in range(0, len(body), 8192):
                    self.wfile.write(body[offset:offset + 8192])
                    time.sleep(0.01)
            else:
                self.wfile.write(body)
        except (ConnectionError, ssl.SSLError):
            pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.do_GET()


class TLSOrigin(http.server.ThreadingHTTPServer):
    def handle_error(self, request, address):
        if not isinstance(sys.exc_info()[1], (TimeoutError, ConnectionError, ssl.SSLError)):
            super().handle_error(request, address)


class H3(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)

    def quic_event_received(self, event):
        for item in self.http.handle_event(event):
            if not isinstance(item, HeadersReceived):
                continue
            headers = dict(item.headers)
            status, mime, body, extra = representation(headers[b":path"].split(b"?")[0].decode(),
                                                        headers.get(b"range", b"").decode())
            reply = [(b":status", str(status).encode()), (b"content-type", mime),
                     (b"content-length", str(len(body)).encode()), (b"accept-ranges", b"bytes")]
            reply.extend((key.lower().encode(), value.encode()) for key, value in extra.items())
            self.http.send_headers(item.stream_id, reply)
            self.http.send_data(item.stream_id, body, end_stream=True)
            self.transmit()


async def main():
    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    config.load_cert_chain(ROOT / "cert.pem", ROOT / "key.pem")
    quic = await serve(ADDRESS, 443, configuration=config, create_protocol=H3)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ROOT / "cert.pem", ROOT / "key.pem")
    tls = TLSOrigin((ADDRESS, 443), HTTPS)
    tls.daemon_threads = True
    tls.socket = context.wrap_socket(tls.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=tls.serve_forever, daemon=True).start()
    done = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, done.set)
    (ROOT / "ready").touch()
    try:
        await done.wait()
    finally:
        quic.close()
        tls.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
