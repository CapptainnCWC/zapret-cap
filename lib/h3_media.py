"""Measure one fresh HTTPS media range over HTTP/3. No TCP fallback or session store."""
import argparse
import asyncio
import gzip
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

SAMPLE = 8 * 1024 * 1024
DEADLINE = 20
MAX_GAP = 2
VIDEO = "https://www.youtube.com/watch?v=aqz-KE-bpKQ"


class ProbeError(Exception):
    pass


def metadata_error(stderr):
    details = stderr.decode(errors="replace").casefold()
    errors = [line for line in details.splitlines() if line.startswith("error:")]
    failure = errors[-1] if errors else details
    if any(message in failure for message in ("failed to resolve", "name or service not known",
                                               "temporary failure in name resolution", "nodename nor servname")):
        return "Не удалось получить метаданные YouTube: системный DNS не разрешил имя сервера."
    if "sign in to confirm" in failure:
        return "Не удалось получить метаданные YouTube: сервер запросил вход или подтверждение."
    if "no supported javascript runtime" in details or "challenge solving failed" in details:
        return "Не удалось получить метаданные YouTube: yt-dlp не смог выполнить JavaScript-проверку."
    if "requested format is not available" in failure:
        return "Не удалось получить метаданные YouTube: тестовый формат недоступен."
    return "yt-dlp не смог получить метаданные ролика."


def media_info(args):
    if args.info_json:
        with args.info_json.open(encoding="utf-8") as stream:
            return json.load(stream)
    local = Path(args.ytdlp_dir) / "yt-dlp"
    with tempfile.TemporaryDirectory() as work:
        installed = shutil.which("yt-dlp")
        if local.is_file():
            cmd = [sys.executable, "-I", str(local.resolve())]
        elif installed:
            cmd = [installed]
        else:
            # Reuse the release checksum check, with a user-owned cache and scratch directory.
            cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "zapret-cap/yt-dlp"
            root = Path(__file__).resolve().parents[1]
            fetch = subprocess.run(["bash", "-c", 'Z_HOME=$1; . "$1/lib/common.sh"; . "$1/lib/tests.sh"; '
                                    'RUN_DIR=$2; YTDLP_DIR=$3; ytdlp_fetch', "_", root, work, cache],
                                   cwd=work, stdout=subprocess.DEVNULL,
                                   env={"HOME": work, "PATH": os.defpath})
            if fetch.returncode:
                raise ProbeError("Не удалось получить проверенную копию yt-dlp.")
            cmd = [sys.executable, "-I", str(cache / "yt-dlp")]
        cmd += ["--ignore-config", "--no-cache-dir", "--no-playlist", "--no-plugin-dirs"]
        timeout = getattr(args, "metadata_timeout", 60)
        if timeout < 60:
            cmd += ["--socket-timeout", "15", "--extractor-retries", "1"]
        cmd += ["-f", getattr(args, "media_format", "140/251/ba[protocol=https]"),
                "-J", getattr(args, "video_url", VIDEO)]
        result = subprocess.run(cmd, cwd=work, env={"HOME": work, "PATH": os.defpath},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if result.returncode:
        raise ProbeError(metadata_error(result.stderr))
    return json.loads(result.stdout)


def media_range(info):
    size = info.get("filesize") or info.get("filesize_approx") or SAMPLE
    if type(size) is not int or size <= 0:
        size = SAMPLE
    url = urlsplit(info.get("url", ""))
    if url.scheme != "https" or not url.hostname or url.username or url.password:
        raise ProbeError("Нужна прямая HTTPS-ссылка на медиапоток.")
    chunk = min(SAMPLE, size)
    start = secrets.randbelow(max(1, size - chunk + 1))
    return url, start, size


def protocol_class():
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, StreamReset

    class MediaClient(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.http = H3Connection(self._quic)
            self.done = asyncio.get_running_loop().create_future()
            self.stream = None
            self.handshake = None
            self.local_address = None

        def connection_made(self, transport):
            super().connection_made(transport)
            self.local_address = transport.get_extra_info("sockname")

        def request(self, url, start, size, report, user_agent):
            self.report = report
            self.stream = self._quic.get_next_available_stream_id()
            self.start = self.last = time.monotonic()
            self.expected = f"bytes {start}-{start + SAMPLE - 1}/{size}".encode() if size is not None else None
            self.expected_status = b"206" if self.expected is not None else b"200"
            target = url.path or "/"
            if url.query:
                target += "?" + url.query
            headers = [(b":method", b"HEAD" if report.get("headers_only") else b"GET"), (b":scheme", b"https"),
                       (b":authority", url.netloc.encode("ascii")), (b":path", target.encode("ascii")),
                       (b"cache-control", b"no-cache, no-store"), (b"accept-encoding", b"identity")]
            if self.expected is not None:
                headers.append((b"range", f"bytes={start}-{start + SAMPLE - 1}".encode()))
            if user_agent:
                headers.append((b"user-agent", user_agent.encode("ascii")))
            self.http.send_headers(stream_id=self.stream, headers=headers, end_stream=True)
            self.transmit()

        def quic_event_received(self, event):
            if isinstance(event, HandshakeCompleted):
                self.handshake = event
            if self.done.done():
                return
            if isinstance(event, ConnectionTerminated) or (
                    isinstance(event, StreamReset) and event.stream_id == self.stream):
                self.done.set_result("Соединение завершилось до получения диапазона.")
                return
            for item in self.http.handle_event(event):
                if getattr(item, "stream_id", None) != self.stream or self.stream is None:
                    continue
                if not isinstance(item, (HeadersReceived, DataReceived)):
                    continue
                now = time.monotonic()
                if isinstance(item, HeadersReceived):
                    headers = dict(item.headers)
                    if b":status" in headers:
                        status = headers[b":status"]
                        if status.startswith(b"1"):
                            continue
                        self.report["http_status"] = status.decode("ascii", "replace")
                        if self.report.get("headers_only"):
                            self.done.set_result(None if len(status) == 3 and b"200" <= status <= b"599" else "Некорректный HTTP-статус.")
                            return
                        if (status != self.expected_status or headers.get(b"content-range") != self.expected or
                                headers.get(b"content-encoding", b"identity") != b"identity"):
                            self.done.set_result("Сервер не подтвердил запрошенный диапазон.")
                            return
                        mime = headers.get(b"content-type", b"").split(b";", 1)[0].strip().lower()
                        if not mime.startswith((b"audio/", b"video/")) and mime != b"application/octet-stream":
                            self.done.set_result("Сервер вернул другой тип содержимого вместо медиапотока.")
                            return
                elif item.data:
                    if not self.report["bytes"]:
                        self.report["first_body_ms"] = round(1000 * (now - self.start))
                    else:
                        self.report["max_gap_ms"] = max(self.report["max_gap_ms"],
                                                        round(1000 * (now - self.last)))
                    self.last = now
                    self.report["bytes"] += len(item.data)
                    if self.report["bytes"] > SAMPLE:
                        self.done.set_result("Получено больше байтов, чем запрошено.")
                        return
                if item.stream_ended:
                    if self.report.get("http_status") != self.expected_status.decode() or self.report["bytes"] != SAMPLE:
                        self.done.set_result("Медиапоток закончился раньше подтверждённого диапазона.")
                    else:
                        self.done.set_result(None)
                    return

    return MediaClient


async def transfer(url, start, size, user_agent, args, report, logger):
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration

    port = url.port or 443
    if args.ip:
        address = str(args.ip)
    else:
        records = await asyncio.get_running_loop().getaddrinfo(url.hostname, port, type=socket.SOCK_DGRAM)
        address = records[0][4][0]
    report.update(server=url.hostname, ip=address, range_start=start, stage="handshake")
    config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=url.hostname,
                               verify_mode=ssl.CERT_REQUIRED, quic_logger=logger, idle_timeout=DEADLINE)
    if args.ca_file:
        config.load_verify_locations(cafile=args.ca_file)
    before = time.monotonic()
    async with connect(address, port, configuration=config, create_protocol=protocol_class()) as client:
        if getattr(args, "socket_metrics", False):
            local = client.local_address
            if local:
                report["socket"] = {"src": local[0].removeprefix("::ffff:"), "port": local[1]}
        hs = client.handshake
        if not hs or hs.alpn_protocol != "h3" or hs.early_data_accepted or hs.session_resumed:
            raise ProbeError("Не подтверждено новое соединение HTTP/3.")
        report.update(protocol=hs.alpn_protocol, handshake_ms=round(1000 * (time.monotonic() - before)),
                      session_resumed=hs.session_resumed, stage="body")
        client.request(url, start, size, report, user_agent)
        try:
            error = await client.done
        finally:
            now = time.monotonic()
            elapsed = now - client.start
            report["elapsed_ms"] = round(1000 * elapsed)
            report["bytes_per_second"] = round(report["bytes"] / elapsed) if elapsed else 0
            if report["bytes"]:
                report["max_gap_ms"] = max(report["max_gap_ms"], round(1000 * (now - client.last)))
        if error:
            raise ProbeError(error)
        if report["max_gap_ms"] > MAX_GAP * 1000:
            raise ProbeError("Перерыв в поступлении данных превысил 2 секунды.")
        report.update(stage="complete", ok=True)


def save_qlog(stream, logger):
    # HTTP frame events include signed request URLs. Only keep transport measurements.
    data = logger.to_dict()
    for trace in data["traces"]:
        trace["events"] = [e for e in trace["events"] if e["name"].startswith(("transport:", "recovery:"))]
    with gzip.GzipFile(fileobj=stream, mode="wb") as gz:
        gz.write(json.dumps(data, separators=(",", ":")).encode())


def main():
    parser = argparse.ArgumentParser(description="Загрузка 8 МиБ тестового ролика по HTTP/3.")
    parser.add_argument("--json", action="store_true", help="вывести результат в JSON")
    parser.add_argument("--ip", type=ipaddress.ip_address, help="закрепить адрес сервера")
    parser.add_argument("--info-json", type=Path, help="метаданные выбранного HTTPS-формата из yt-dlp -J")
    parser.add_argument("--qlog", type=Path, help="новый файл журнала транспорта .qlog.gz")
    parser.add_argument("--ca-file", help="файл доверенного центра сертификации для тестового сервера")
    parser.add_argument("--ytdlp-dir", required=True, help=argparse.SUPPRESS)
    args = parser.parse_args()
    report = dict(ok=False, protocol=None, stage="prepare", bytes=0, max_gap_ms=0)
    try:
        if os.geteuid() == 0:
            raise ProbeError("Запустите диагностику HTTP/3 от обычного пользователя.")
        from aioquic.quic.logger import QuicLogger
        logger = QuicLogger() if args.qlog else None
        report["stage"] = "metadata"
        info = media_info(args)
        report["stage"] = "media_range"
        url, start, size = media_range(info)
        agent = (info.get("http_headers") or {}).get("User-Agent")
        stream = None
        if args.qlog:
            stream = open(args.qlog, "xb", opener=lambda p, flags: os.open(p, flags, 0o600))
        try:
            report["stage"] = "resolve"
            asyncio.run(asyncio.wait_for(transfer(url, start, size, agent, args, report, logger), DEADLINE))
        finally:
            if stream:
                with stream:
                    save_qlog(stream, logger)
    except ImportError:
        report["error"] = "Требуется библиотека aioquic для Python (в Debian/Ubuntu — python3-aioquic)."
    except ProbeError as exc:
        report["error"] = str(exc)
    except FileExistsError:
        report["error"] = "Файл журнала уже существует."
    except (TimeoutError, asyncio.TimeoutError, subprocess.TimeoutExpired):
        report["error"] = "Истекло время проверки."
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        report["error"] = f"Ошибка на этапе {report['stage']} ({type(exc).__name__})."
    if "error" in report:
        report["ok"] = False
    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    elif report["ok"]:
        print(f"HTTP/3 · {report['bytes']} байт · {report['bytes_per_second'] / 1e6:.2f} МБ/с · "
              f"рукопожатие {report['handshake_ms']} мс · наибольшая пауза {report['max_gap_ms']} мс")
    else:
        print(f"{report['error']} Получено {report['bytes']} байт.")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
