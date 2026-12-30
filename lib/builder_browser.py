"""Chromium provisioning and browser playback checks for the unprivileged builder worker."""
import base64
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode, urlsplit
import urllib.request
import zipfile

MANIFEST = "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json"
CHROME_STORE = "https://storage.googleapis.com/chrome-for-testing-public/"
START_TIMEOUT = 10
PLAYBACK = 60
POLL = 0.5
MAX_WAIT = 0.5
MAX_ARCHIVE = 512 * 1024 * 1024

PLAYBACK_SCRIPT = """
(() => {
  const video = document.querySelector('#movie_player video') || document.querySelector('video');
  const player = document.getElementById('movie_player');
  const playerError = player?.getVideoData?.()?.errorCode;
  if (typeof playerError === 'string' && /^[a-zA-Z0-9._-]{1,80}$/.test(playerError))
    return {playerError, time: video?.currentTime ?? null};
  if (!video || player?.classList.contains('ad-showing')) return null;
  if (!video.__zapret) {
    const data = video.__zapret = {events: [], waiting: null, maxWait: 0, started: false};
    for (const type of ['waiting', 'stalled', 'playing', 'error']) {
      video.addEventListener(type, () => {
        const now = performance.now();
        data.events.push([type, now]);
        if (data.started && (type === 'waiting' || type === 'stalled'))
          data.waiting ??= now;
        if (type === 'playing') {
          data.started = true;
          if (data.waiting !== null) data.maxWait = Math.max(data.maxWait, now - data.waiting);
          data.waiting = null;
        }
      });
    }
    data.started = !video.paused && video.readyState >= 3;
    if (video.paused) video.play().catch(() => {});
  }
  const data = video.__zapret;
  return {
    time: video.currentTime, ready: video.readyState, paused: video.paused, rate: video.playbackRate,
    error: video.error?.code ?? null, quality: video.getVideoPlaybackQuality?.().toJSON?.() ||
      {droppedVideoFrames: video.getVideoPlaybackQuality?.().droppedVideoFrames},
    buffered: Array.from({length: video.buffered.length}, (_, i) => [video.buffered.start(i), video.buffered.end(i)]),
    maxWait: Math.max(data.maxWait, data.waiting === null ? 0 : performance.now() - data.waiting),
    events: data.events.splice(0),
  };
})()
"""


class BrowserError(Exception):
    pass


def is_snap(binary):
    if Path(binary).resolve().is_relative_to("/snap"):
        return True
    try:
        with open(binary, "rb") as stream:
            return b"/snap/bin/chromium" in stream.read(65536)
    except OSError:
        return False


def browser_download(cache):
    if platform.machine() not in ("x86_64", "amd64"):
        raise BrowserError("Для этой архитектуры нужен системный Chromium.")
    with urllib.request.urlopen(MANIFEST, timeout=20) as response:
        manifest = json.loads(response.read(1024 * 1024))
    stable = manifest["channels"]["Stable"]
    version = stable["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", version):
        raise BrowserError("Chrome for Testing вернул некорректную версию.")
    url = next((item["url"] for item in stable["downloads"]["chrome"] if item["platform"] == "linux64"), None)
    if url != f"{CHROME_STORE}{version}/linux64/chrome-linux64.zip":
        raise BrowserError("В каталоге Chrome for Testing нет ожидаемого архива Linux.")
    destination = cache / version
    chromium = destination / "chrome-linux64/chrome"
    if chromium.is_file() and os.access(chromium, os.X_OK):
        return chromium
    with tempfile.TemporaryDirectory(dir=cache) as staging_name:
        staging = Path(staging_name)
        archive = staging / "chromium.zip"
        with urllib.request.urlopen(url, timeout=45) as response, archive.open("wb") as output:
            if response.geturl() != url:
                raise BrowserError("Адрес загрузки Chromium изменился.")
            hashes = [field.split("=", 1) for value in response.headers.get_all("x-goog-hash", [])
                      for field in value.replace(" ", "").split(",") if "=" in field]
            expected = dict(hashes).get("md5")
            md5 = hashlib.md5(usedforsecurity=False)
            total = 0
            while part := response.read(1024 * 1024):
                total += len(part)
                if total > MAX_ARCHIVE:
                    raise BrowserError("Архив Chromium превышает допустимый размер.")
                md5.update(part)
                output.write(part)
            if expected and base64.b64encode(md5.digest()).decode("ascii") != expected:
                raise BrowserError("Контрольная сумма архива Chromium не совпала.")
            if response.headers.get("Content-Length") and total != int(response.headers["Content-Length"]):
                raise BrowserError("Архив Chromium загружен частично.")
        unpack = staging / "unpack"
        unpack.mkdir()
        with zipfile.ZipFile(archive) as bundle:
            entries = bundle.infolist()
            if sum(entry.file_size for entry in entries) > 2 * MAX_ARCHIVE:
                raise BrowserError("Распакованный Chromium превышает допустимый размер.")
            for entry in entries:
                name = PurePosixPath(entry.filename)
                mode = entry.external_attr >> 16
                if name.is_absolute() or ".." in name.parts or not name.parts or name.parts[0] != "chrome-linux64" or stat.S_ISLNK(mode):
                    raise BrowserError("Архив Chromium содержит недопустимый путь.")
                target = unpack.joinpath(*name.parts)
                if entry.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with bundle.open(entry) as source, target.open("xb") as output:
                        shutil.copyfileobj(source, output)
                    target.chmod(0o755 if mode & 0o111 or name.name == "chrome" else 0o644)
        if not (unpack / "chrome-linux64/chrome").is_file():
            raise BrowserError("Исполняемый файл Chromium отсутствует в архиве.")
        unpack.rename(destination)
    return chromium


def find_browser(cache):
    for name in ("chromium", "chromium-browser", "google-chrome-stable", "google-chrome",
                 "/opt/google/chrome/chrome"):
        binary = shutil.which(name)
        if binary and not is_snap(binary):
            return binary
    root = Path(cache)
    root.mkdir(mode=0o700, exist_ok=True)
    try:
        return str(browser_download(root))
    except zipfile.BadZipFile as error:
        raise BrowserError("Архив Chromium повреждён.") from error
    except OSError:
        for binary in sorted(root.glob("*/chrome-linux64/chrome"), reverse=True):
            if binary.is_file() and os.access(binary, os.X_OK):
                return str(binary)
        raise


def verify_browser(binary):
    with tempfile.TemporaryDirectory(prefix="chromium-check-") as root:
        run = subprocess.run([binary, "--headless=new", "--disable-background-networking",
                              "--disable-component-update", "--disable-sync", "--disable-domain-reliability",
                              "--no-first-run", f"--user-data-dir={root}", "--dump-dom", "about:blank"],
                             env=dict(os.environ, HOME=root, XDG_CONFIG_HOME=root, XDG_CACHE_HOME=root),
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)
        if run.returncode:
            if b"No usable sandbox" in run.stderr:
                raise BrowserError("Chromium не смог создать песочницу. Проверьте разрешение userns "
                                   "в профиле AppArmor для установленного браузера.")
            raise BrowserError("Chromium не запустился от непривилегированного пользователя с песочницей.")


class Pipe:
    def __init__(self, incoming, outgoing, observe):
        self.incoming = incoming
        self.outgoing = outgoing
        self.observe = observe
        self.received = bytearray()
        self.serial = 0

    def call(self, method, params=None, session=None, timeout=3):
        self.serial += 1
        request = {"id": self.serial, "method": method, "params": params or {}}
        if session:
            request["sessionId"] = session
        data = memoryview(json.dumps(request).encode() + b"\0")
        deadline = time.monotonic() + timeout
        while data:
            if not select.select([], [self.outgoing], [], max(0, deadline - time.monotonic()))[1]:
                raise BrowserError(f"Истекло ожидание записи CDP ({method}).")
            data = data[os.write(self.outgoing, data[:4096]):]
        while True:
            offset = self.received.find(0)
            if offset >= 0:
                message = json.loads(bytes(self.received[:offset]))
                del self.received[:offset + 1]
                if message.get("id") == self.serial:
                    if "error" in message:
                        raise BrowserError(f"Ошибка CDP ({method}).")
                    return message.get("result", {})
                self.observe(message)
                continue
            if time.monotonic() >= deadline or not select.select([self.incoming], [], [], max(0, deadline - time.monotonic()))[0]:
                raise BrowserError(f"Истекло ожидание CDP ({method}).")
            chunk = os.read(self.incoming, 65536)
            if not chunk:
                raise BrowserError("Chromium закрыл канал CDP.")
            self.received.extend(chunk)
            if len(self.received) > 8 * 1024 * 1024:
                raise BrowserError("Ответ CDP превышает допустимый размер.")


class Network:
    def __init__(self):
        self.media = {}
        self.errors = 0
        self.pending = set()
        self.early_errors = {}

    def observe(self, message):
        params = message.get("params", {})
        request = params.get("requestId")
        method = message.get("method")
        if method == "Network.requestWillBeSent":
            self.pending.discard(request)
            host = urlsplit(params.get("request", {}).get("url", "")).hostname or ""
            if host.endswith(".googlevideo.com"):
                self.pending.add(request)
        elif method == "Network.responseReceived":
            self.pending.discard(request)
            response = params.get("response", {})
            host = urlsplit(response.get("url", "")).hostname or ""
            if (params.get("type") == "Media" or host.endswith(".googlevideo.com")) and response.get("status") in (200, 206):
                self.media[request] = {"protocol": response.get("protocol", ""), "bytes": 0}
        elif method == "Network.dataReceived" and request in self.media:
            self.media[request]["bytes"] += max(0, params.get("encodedDataLength", 0))
        elif method == "Network.loadingFinished" and request in self.media:
            self.media[request]["bytes"] = max(self.media[request]["bytes"], params.get("encodedDataLength", 0))
        elif method == "Network.loadingFailed":
            if request in self.pending and not params.get("canceled"):
                code = params.get("errorText", "")
                if not re.fullmatch(r"net::ERR_[A-Z0-9_]+", code):
                    code = "unknown"
                self.early_errors[code] = self.early_errors.get(code, 0) + 1
            self.pending.discard(request)
            if request not in self.media and params.get("type") != "Media":
                return
            if not params.get("canceled"):
                self.errors += 1

    def protocols(self):
        return {item["protocol"] for item in self.media.values() if item["bytes"] > 0}


def video_url(video):
    return "https://www.youtube.com/watch?" + urlencode({"v": video, "t": secrets.randbelow(91) + 30})


def launch(read_fd, write_fd, argv):
    # Chromium expects these descriptors. Duplicate both before replacing either.
    left = fcntl.fcntl(read_fd, fcntl.F_DUPFD_CLOEXEC, 5)
    right = fcntl.fcntl(write_fd, fcntl.F_DUPFD_CLOEXEC, 5)
    os.dup2(left, 3)
    os.dup2(right, 4)
    for descriptor in (read_fd, write_fd):
        if descriptor > 4:
            os.close(descriptor)
    os.execv(argv[0], argv)


def playback(cdp, url):
    target = cdp.call("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = cdp.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]

    def page(method, params=None):
        return cdp.call(method, params, session=session)

    page("Page.enable")
    page("Network.enable")
    page("Network.setCacheDisabled", {"cacheDisabled": True})
    started = time.monotonic()
    if page("Page.navigate", {"url": url}).get("errorText"):
        raise BrowserError("Chromium не открыл страницу плеера.")
    entered = first = previous = last_advance = None
    samples = []
    while time.monotonic() - started < START_TIMEOUT + PLAYBACK + 5:
        begin = time.monotonic()
        result = page("Runtime.evaluate", {"expression": PLAYBACK_SCRIPT, "returnByValue": True})
        sample = result.get("result", {}).get("value")
        elapsed = time.monotonic() - started
        if sample:
            sample["elapsed"] = round(elapsed, 3)
            samples.append(sample)
            if sample.get("playerError"):
                reason = f'YouTube остановил воспроизведение ({sample["playerError"]}).'
                if sample["playerError"] == "ump.spsrejectfailure":
                    reason += " Ошибка веб-плеера сама по себе не подтверждает сбой сети."
                    if previous and first is not None:
                        position = previous["time"]
                        played = max(0, position - first)
                        reason += f" До сброса воспроизведено {played:.1f} с."
                        for start, end in previous.get("buffered", []):
                            if start <= position <= end:
                                reason += f" В буфере оставалось {end - position:.1f} с."
                                break
                return False, samples, reason
            if sample["error"]:
                return False, samples, f'Плеер вернул ошибку {sample["error"]}.'
            if entered is None and previous is not None and sample["time"] > previous["time"] and not sample["paused"]:
                entered, first, last_advance = elapsed, sample["time"], elapsed
            if entered is not None:
                if previous and sample["time"] > previous["time"]:
                    last_advance = elapsed
                if sample["paused"] or sample["maxWait"] > MAX_WAIT * 1000 or elapsed - last_advance > MAX_WAIT + POLL:
                    return False, samples, "Воспроизведение прервалось."
                if elapsed - entered >= PLAYBACK:
                    played = sample["time"] - first
                    return abs(played - (elapsed - entered)) <= 1.5, samples, None
            previous = sample
        if entered is None and elapsed > START_TIMEOUT:
            return False, samples, "Плеер не запустился за отведённое время."
        time.sleep(max(0, POLL - (time.monotonic() - begin)))
    return False, samples, "Плеер не достиг требуемой длительности."


def browser_probe(binary, mode, url, netlog, ca_spki=None):
    network = Network()
    outcome = {"ok": False, "mode": mode}
    with tempfile.TemporaryDirectory(prefix="chromium-") as directory, tempfile.TemporaryFile() as errors:
        root = Path(directory)
        flags = ["--headless=new", "--mute-audio", "--autoplay-policy=no-user-gesture-required", "--no-first-run",
                 "--no-default-browser-check", "--disable-background-networking", "--disable-component-update",
                 "--disable-sync", "--disable-domain-reliability", "--dns-prefetch-disable",
                 "--remote-debugging-pipe", f"--user-data-dir={root / 'profile'}", f"--log-net-log={netlog}"]
        if mode == "tcp":
            flags.append("--disable-quic")
        elif mode == "quic":
            flags.extend(("--enable-quic", "--origin-to-force-quic-on=*"))
        if ca_spki and urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1", "198.51.100.10"):
            flags.extend((f"--ignore-certificate-errors-spki-list={ca_spki}", "--no-sandbox"))
        left, outgoing = os.pipe()
        incoming, right = os.pipe()
        env = dict(os.environ, HOME=directory, XDG_CONFIG_HOME=directory, XDG_CACHE_HOME=directory)
        try:
            process = subprocess.Popen(
                [sys.executable, "-I", __file__, "launch", str(left), str(right), binary, *flags, "about:blank"],
                pass_fds=(left, right), env=env, stdout=subprocess.DEVNULL, stderr=errors)
            os.close(left)
            os.close(right)
            left = right = None
            pipe = Pipe(incoming, outgoing, network.observe)
            try:
                playing, samples, reason = playback(pipe, url)
                protocols = network.protocols()
                expected = {"http/1.1", "h2"} if mode == "tcp" else {"h3"} if mode == "quic" else {"http/1.1", "h2", "h3"}
                if not reason:
                    if not playing:
                        reason = "Позиция видео расходится со временем воспроизведения."
                    elif not protocols:
                        reason = "Нет данных о протоколе передачи видео."
                    elif not protocols <= expected:
                        reason = "Неожиданный протокол видео: " + ", ".join(sorted(protocols))
                    elif network.errors:
                        reason = f"Ошибок загрузки видео: {network.errors}."
                outcome.update(early_errors=network.early_errors, ok=playing and bool(protocols) and protocols <= expected and not network.errors,
                               samples=samples, error=reason, protocols=sorted(protocols), media=list(network.media.values()),
                               failed_requests=network.errors)
            except (BrowserError, OSError, ValueError, KeyError) as error:
                outcome["error"] = str(error)
            finally:
                try:
                    pipe.call("Browser.close", timeout=1)
                except (BrowserError, OSError):
                    pass
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        finally:
            for fd in (left, right, incoming, outgoing):
                if fd is not None:
                    os.close(fd)
    return outcome


def compress_netlog(input_file, output_file):
    """Keep timings and event counts without URL parameters or headers."""
    raw = Path(input_file)
    if not raw.is_file() or raw.stat().st_size > 96 * 1024 * 1024:
        return
    try:
        data = json.loads(raw.read_bytes())
        events = [{key: value for key, value in item.items() if key != "params"} for item in data.get("events", [])]
    except (OSError, ValueError):
        return
    with gzip.open(output_file, "xb") as output:
        output.write(json.dumps({"constants": data.get("constants", {}), "events": events}, separators=(",", ":")).encode())


if __name__ == "__main__" and len(sys.argv) > 4 and sys.argv[1] == "launch":
    launch(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4:])
