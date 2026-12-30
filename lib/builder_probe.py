"""Unprivileged TCP probes for the configuration builder."""
import asyncio
import base64
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

DEADLINE = 20
CONNECT = 5
MAX_GAP = 2
DPI_TIMEOUT = 5
DPI_BYTES = 65536
MEDIA_BYTES = 8 * 1024 * 1024
DISCORD_GIF_MIN_BYTES = 200 * 1024
DISCORD_GIF_MAX_BYTES = 512 * 1024


def resolve(hosts):
    addresses = {}
    for host in hosts:
        try:
            records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            addresses[host] = list(dict.fromkeys(row[4][0] for row in records))
        except socket.gaierror:
            addresses[host] = []
    return addresses


def has_media_route(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((address, 443))
    except OSError:
        return False
    return True


DOH = (("cloudflare", "cloudflare-dns.com", "1.1.1.1", "/dns-query"),
       ("google", "dns.google", "8.8.8.8", "/resolve"))


def doh_resolve(hosts):
    results = {}
    for host in hosts:
        results[host] = {}
        for name, server, ip, route in DOH:
            url = f"https://{server}{route}"
            addresses = []
            for record in ("A", "AAAA"):
                response = subprocess.run(["curl", "-qfsS", "--noproxy", "*", "--max-time", "3", "--resolve", f"{server}:443:{ip}",
                                           "-H", "Accept: application/dns-json", "--get", "--data-urlencode",
                                           f"name={host}", "--data-urlencode", f"type={record}", url],
                                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                if response.returncode:
                    continue
                try:
                    answers = json.loads(response.stdout).get("Answer", [])
                    for answer in answers:
                        if answer["type"] == (1 if record == "A" else 28):
                            addresses.append(str(ipaddress.ip_address(answer["data"])))
                except (KeyError, TypeError, ValueError):
                    continue
            results[host][name] = sorted(set(addresses))
    return results


def split_tls(context, sock, host):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    connection = context.wrap_bio(incoming, outgoing, server_side=False, server_hostname=host)
    split = True
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    while True:
        try:
            connection.do_handshake()
            pending = outgoing.read()
            if pending:
                sock.sendall(pending)
            return
        except ssl.SSLWantReadError:
            pending = outgoing.read()
            if pending and split:
                position = pending.find(host.encode("ascii"))
                if position < 0:
                    raise ssl.SSLError("ClientHello does not contain the expected SNI")
                halfway = position + max(1, len(host) // 2)
                sock.sendall(pending[:halfway])
                time.sleep(0.075)
                sock.sendall(pending[halfway:])
                split = False
            elif pending:
                sock.sendall(pending)
            received = sock.recv(65536)
            if not received:
                raise ConnectionResetError("peer closed during TLS handshake")
            incoming.write(received)


def alternate_tls(host, address):
    outcomes = {}
    for label, sni in (("real", host), ("without_sni", None), ("reference_sni", "www.example.com"), ("split", host)):
        try:
            # Only compare handshake behavior. Application probes verify the certificate.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((address, 443), CONNECT) as sock:
                if label == "split":
                    split_tls(context, sock, host)
                    outcomes[label] = "connected"
                else:
                    with context.wrap_socket(sock, server_hostname=sni):
                        outcomes[label] = "connected"
        except TimeoutError:
            outcomes[label] = "timeout"
        except ConnectionResetError:
            outcomes[label] = "reset"
        except ssl.SSLError:
            outcomes[label] = "tls_alert"
        except OSError:
            outcomes[label] = "connection_error"
    return outcomes


def websocket(host, address, path):
    result = {"ok": False}
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    expected = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
    ).digest()).decode("ascii")
    started = time.monotonic()
    with socket.create_connection((address, 443), CONNECT) as sock:
        with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
            result["handshake"] = time.monotonic() - started
            request = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\n"
                       f"Upgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
            tls.sendall(request.encode("ascii"))
            response = http.client.HTTPResponse(tls)
            try:
                response.begin()
                result["ttfb"] = time.monotonic() - started
                result["code"] = response.status
                connection = response.getheader("Connection", "").lower().split(",")
                result["ok"] = (response.status == 101 and "upgrade" in {v.strip() for v in connection}
                                and response.getheader("Upgrade", "").lower() == "websocket"
                                and response.getheader("Sec-WebSocket-Accept") == expected)
            finally:
                response.close()
    return result


def parse_response_headers(raw):
    for block in reversed(re.split(rb"\r?\n\r?\n", raw)):
        status, _, lines = block.partition(b"\n")
        if status.startswith(b"HTTP/"):
            return http.client.parse_headers(io.BytesIO(lines + b"\r\n"))
    return {}


def gif_body_check(headers, size, code):
    mime = headers.get("Content-Type", "").strip().lower()
    encoding = headers.get("Content-Encoding", "identity").strip().lower()
    if code != 200 or mime != "image/gif" or encoding != "identity":
        return "invalid_gif_response"
    expected = headers.get("Content-Length", "").strip()
    if not expected.isdecimal() and (
        expected or headers.get("Transfer-Encoding", "").strip().lower() != "chunked"
    ):
        return "missing_gif_length"
    if size < DISCORD_GIF_MIN_BYTES or (expected and int(expected) != size):
        return "incomplete_gif"
    return None


def curl_probe(host, address, path, kind, work, media=None, attachment=None, ca_file=None):
    ip = ipaddress.ip_address(address)
    fixed = f"[{ip}]" if ip.version == 6 else str(ip)
    plain = kind in {"http", "http-case"}
    port = 80 if plain else 443
    metrics = "%{stderr}%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{size_upload} %{speed_download} %{local_ip} %{local_port}"
    deadline = DPI_TIMEOUT if kind == "dpi" else (20 if media is not None else 8)
    connect_timeout = 3 if kind == "dpi" else CONNECT
    if kind == "dpi":
        metrics += " %{time_total}"
    argv = ["curl", "-q", "--noproxy", "*", "--http1.1", "--no-sessionid", "--no-keepalive",
            "--silent", "--no-tcp-fastopen", "--connect-timeout", str(connect_timeout), "--max-time", str(deadline),
            "--resolve", f"{host}:{port}:{fixed}", "--header", "Connection: close",
            "--header", "Cache-Control: no-cache, no-store", "--write-out", metrics]
    if kind == "http-case":
        argv += ["--header", f"Host: {host.upper()}"]
    if ca_file:
        argv += ["--cacert", ca_file]
    if kind == "dpi":
        argv += ["--range", f"0-{DPI_BYTES - 1}", "--data-binary", f"@{work}/payload"]
    gif = kind == "discord-gif"
    if gif:
        argv += ["--header", "Accept-Encoding: identity", "--max-filesize", str(DISCORD_GIF_MAX_BYTES)]
    if media is not None:
        chunk_size = min(MEDIA_BYTES, media["filesize"])
        start = secrets.randbelow(max(1, media["filesize"] - chunk_size + 1))
        last_byte = start + chunk_size - 1
        argv += ["--range", f"{start}-{last_byte}", "--header", "Accept-Encoding: identity"]
        agent = (media.get("http_headers") or {}).get("User-Agent")
        if agent:
            argv += ["--user-agent", agent]
        private_url = media["url"]
    elif attachment:
        private_url = attachment
    else:
        scheme = "http" if plain else "https"
        argv.append(f"{scheme}://{host}{path}")
        private_url = None
    size = 0
    gap = 0.0
    # A file for headers/metrics keeps curl from blocking on a full secondary pipe.
    with tempfile.TemporaryFile() as stats, tempfile.TemporaryFile() as headers, tempfile.TemporaryFile() as config:
        descriptors = ()
        if private_url is not None or gif:
            descriptors = (headers.fileno(),)
            argv[2:2] = ["--dump-header", f"/proc/self/fd/{headers.fileno()}"]
        if private_url is not None:
            if any(ord(character) < 32 for character in private_url):
                raise ValueError("invalid media URL")
            config.write(f"url = {json.dumps(private_url, ensure_ascii=False)}\n".encode())
            config.seek(0)
            descriptors += (config.fileno(),)
            argv[2:2] = ["--config", f"/proc/self/fd/{config.fileno()}"]
        with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=stats, pass_fds=descriptors) as process:
            last = None
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                started = time.monotonic()
                while time.monotonic() - started <= deadline + 1:
                    if not selector.select(0.2):
                        if kind != "dpi" and last is not None and time.monotonic() - last > MAX_GAP:
                            gap = time.monotonic() - last
                            process.kill()
                            break
                        continue
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    now = time.monotonic()
                    if last is not None:
                        gap = max(gap, now - last)
                    last = now
                    size += len(chunk)
                    if gif and size > DISCORD_GIF_MAX_BYTES:
                        process.kill()
                        break
                else:
                    process.kill()
            rc = process.wait()
        stats.seek(0)
        output = stats.read().decode().split()
        headers.seek(0)
        media_headers = parse_response_headers(headers.read(65536)) if descriptors else None
    result = {"ok": False, "exit": rc, "bytes": size, "gap": round(gap, 3)}
    if gif and (rc == 63 or size > DISCORD_GIF_MAX_BYTES):
        result["error"] = "gif_too_large"
        return result
    if kind == "dpi":
        result["dpi_status"] = "failed"
        if len(output) < 8:
            return result
        elapsed = float(output.pop())
    if len(output) >= 6:
        code, connect, handshake, ttfb, upload, speed = map(float, output[:6])
        if len(output) == 8:
            result["socket"] = {"src": output[6], "port": int(output[7])}
        result.update(code=int(code), connect=connect, handshake=handshake, ttfb=ttfb, speed=speed)
        if kind in {"https", "http", "http-case"}:
            status = 200 <= code < 600
        else:
            status = 200 <= code < 400
        if kind == "dpi":
            outcome = "ok" if rc == 0 and code > 0 else "failed"
            if rc != 0 and upload > 0 and size == 0 and elapsed >= DPI_TIMEOUT:
                outcome = "likely_blocked"
            result.update(ok=outcome == "ok", dpi_status=outcome, uploaded=int(upload), elapsed=elapsed)
            return result
        if kind in {"control", "reference"}:
            status = 200 <= code < 300 and size >= (65536 if kind == "reference" else 1)
        if attachment:
            mime = media_headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            status = code == 200 and size > 0 and bool(mime) and mime != "text/html"
        if gif:
            error = gif_body_check(media_headers, size, code)
            if error:
                result["error"] = error
            status = error is None
        if media is not None:
            mime = media_headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            expected = f'bytes {start}-{last_byte}/{media["filesize"]}'
            status = (code == 206 and size == chunk_size and media_headers.get("Content-Range") == expected
                      and media_headers.get("Content-Encoding", "identity").lower() == "identity"
                      and (mime.startswith(("audio/", "video/")) or mime == "application/octet-stream"))
        result["ok"] = rc == 0 and status and gap <= MAX_GAP
    return result


def h3_module():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import h3_media
    return h3_media


def media_metadata(request):
    h3 = h3_module()
    try:
        from aioquic.quic.logger import QuicLogger
    except ImportError:
        quic_available = False
    else:
        quic_available = QuicLogger is not None
    media = []
    for video in request["videos"]:
        try:
            info = h3.media_info(SimpleNamespace(
                info_json=None, ytdlp_dir=request["ytdlp_dir"],
                metadata_timeout=35 if request.get("first_only") else 60,
                media_format="140/251/ba[protocol=https]/bv[protocol=https]",
                video_url="https://www.youtube.com/watch?v=" + video,
            ))
            url, _, _ = h3.media_range(info)
            if url.port in (None, 443) and (url.hostname == "googlevideo.com" or url.hostname.endswith(".googlevideo.com")):
                media.append({"id": video, "url": info["url"], "filesize": info.get("filesize") or MEDIA_BYTES,
                              "http_headers": info.get("http_headers", {})})
                if request.get("first_only"):
                    break
        except (h3.ProbeError, OSError, ValueError, subprocess.SubprocessError):
            continue
    return {"media": media, "quic": quic_available}


def quic_probe(address, media, qlog, *, benchmark=None, ca_file=None):
    h3 = h3_module()
    from aioquic.quic.logger import QuicLogger

    report = {"ok": False, "bytes": 0, "max_gap_ms": 0}
    logger = QuicLogger()
    if benchmark:
        url, start, size, agent = urlsplit(benchmark), None, None, None
    else:
        url, start, size = h3.media_range(media)
        agent = (media.get("http_headers") or {}).get("User-Agent")
    try:
        asyncio.run(asyncio.wait_for(h3.transfer(url, start, size, agent,
                                                SimpleNamespace(ip=address, ca_file=ca_file, socket_metrics=True), report, logger),
                                     h3.DEADLINE))
    except (h3.ProbeError, TimeoutError, OSError) as error:
        report.update(error=str(error) if isinstance(error, h3.ProbeError) else type(error).__name__)
    finally:
        if qlog:
            with open(qlog, "xb") as stream:
                h3.save_qlog(stream, logger)
    # Keep signed URLs and cache offsets out of the report.
    handshake = report.get("handshake_ms", 0) / 1000
    return {"ok": report["ok"], "bytes": report["bytes"], "handshake": handshake,
            "ttfb": handshake + report.get("first_body_ms", 0) / 1000, "gap": report["max_gap_ms"] / 1000,
            "protocol": report.get("protocol"), "http_status": report.get("http_status"),
            "speed": report.get("bytes_per_second", 0),
            "error": report.get("error"), "socket": report.get("socket", {})}


def domain_reachable(host, address, family):
    """Check only the response headers on this transport, including redirects/errors."""
    address = str(ipaddress.ip_address(address))
    if family == "quic":
        h3 = h3_module()
        report = {"ok": False, "headers_only": True, "bytes": 0, "max_gap_ms": 0}
        try:
            asyncio.run(asyncio.wait_for(h3.transfer(urlsplit(f"https://{host}/"), None, None, None,
                        SimpleNamespace(ip=address, ca_file=None, socket_metrics=True), report, None), 5))
        except (TimeoutError, OSError, h3.ProbeError):
            pass
        return {"ok": report["ok"], "socket": report.get("socket", {})}
    scheme, port = ("http", 80) if family == "http" else ("https", 443)
    fixed = f"[{address}]" if ":" in address else address
    proc = subprocess.run(["curl", "-q", "--noproxy", "*", "--silent", "--head", "--max-time", "5",
                           "--connect-timeout", "3", "--resolve", f"{host}:{port}:{fixed}", "-o", os.devnull,
                           "-w", "%{http_code} %{local_ip} %{local_port}", f"{scheme}://{host}/"],
                          capture_output=True, text=True, timeout=7)
    fields = proc.stdout.split()
    return {"ok": bool(proc.returncode == 0 and fields and "200" <= fields[0] <= "599"),
            "socket": {"src": fields[1], "port": fields[2]} if len(fields) == 3 else {}}


def quic_initial(host, address):
    from aioquic.buffer import Buffer
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.packet import pull_quic_header

    ip = ipaddress.ip_address(address)
    outcomes = {}
    for mode, sni in (("real", host), ("without_sni", None), ("reference_sni", "www.example.com")):
        config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=sni)
        connection = QuicConnection(configuration=config)
        # Send only the first datagram. A separate connection and socket are used for every SNI.
        now = time.monotonic()
        destination = (str(ip), 443)
        connection.connect(destination, now=now)
        datagrams = connection.datagrams_to_send(now=now)
        if not datagrams:
            outcomes[mode] = "no_initial"
            continue
        try:
            with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(CONNECT)
                sock.connect(destination)
                sock.send(datagrams[0][0])
                header = pull_quic_header(Buffer(data=sock.recv(65535)), host_cid_length=len(connection.host_cid))
                outcomes[mode] = ("response" if header.destination_cid == connection.host_cid else "unrelated_response")
        except TimeoutError:
            outcomes[mode] = "timeout"
        except ValueError:
            outcomes[mode] = "invalid_response"
        except OSError:
            outcomes[mode] = "connection_error"
    return outcomes


def browser_worker(request):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import builder_browser as browser

    try:
        if request["action"] == "browser_prepare":
            binary = browser.find_browser(request["cache"])
            browser.verify_browser(binary)
            return {"binary": binary}
        path = Path(request["artifact"])
        raw = path.with_suffix(".raw.json")
        try:
            video = request["video"]
            result = browser.browser_probe(request["binary"], request["mode"], browser.video_url(video), raw)
            browser.compress_netlog(raw, path)
            return result
        finally:
            raw.unlink(missing_ok=True)
    except (browser.BrowserError, KeyError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        return {"ok": False, "error": str(error)}


def main():
    request = json.load(sys.stdin)
    try:
        if request["action"].startswith("browser_"):
            result = browser_worker(request)
        elif request["action"] == "media":
            result = media_metadata(request)
        elif request["action"] == "resolve":
            result = resolve(request["hosts"])
        elif request["action"] == "resolve_media":
            result = {host: [ip for ip in ips if has_media_route(ip)]
                      for host, ips in resolve(request["hosts"]).items()}
        elif request["action"] == "doh":
            result = doh_resolve(request["hosts"])
        else:
            host, ip, path, kind = request["endpoint"]
            if request["action"] == "reachability":
                result = domain_reachable(host, ip, kind)
            elif request["action"] == "quic_initial":
                result = quic_initial(host, ip)
            elif request["action"] == "tls":
                result = alternate_tls(host, ip)
            elif kind in {"quic", "reference-quic"}:
                benchmark = f"https://{host}{path}" if kind == "reference-quic" else None
                result = quic_probe(ip, request.get("media"), request.get("qlog"),
                                    benchmark=benchmark, ca_file=request.get("ca_file"))
            elif kind == "ws":
                result = websocket(host, ip, path)
            else:
                result = curl_probe(host, ip, path, kind, request["work"],
                                    request.get("media"), request.get("attachment"), request.get("ca_file"))
    except (ImportError, OSError, ValueError, http.client.HTTPException) as error:
        result = {"ok": False, "error": type(error).__name__}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
