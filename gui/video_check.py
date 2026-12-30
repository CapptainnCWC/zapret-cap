"""Measure one visible Chrome session via the desktop media controls."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

VIDEO = "aqz-KE-bpKQ"
SECONDS = 60


def position(bus, pid):
    from gi.repository import Gio, GLib
    try:
        props, = bus.call_sync(
            f"org.mpris.MediaPlayer2.chromium.instance{pid}", "/org/mpris/MediaPlayer2",
            "org.freedesktop.DBus.Properties", "GetAll",
            GLib.Variant("(s)", ("org.mpris.MediaPlayer2.Player",)), None,
            Gio.DBusCallFlags.NO_AUTO_START, 1500, None).unpack()
    except GLib.Error:
        return None
    meta = props.get("Metadata", {})
    if VIDEO not in meta.get("xesam:url", "") and "big buck bunny" not in meta.get("xesam:title", "").lower():
        return None
    if props.get("PlaybackStatus") != "Playing":
        return None
    return props.get("Position", 0) / 1e6


class Progress:
    def __init__(self):
        self.start = self.last = None

    def update(self, now, pos):
        if pos is None:
            self.start = self.last = None
            return 0
        if self.last is None or not 0 < pos - self.last[1] <= now - self.last[0] + 1:
            self.start = now, pos
        self.last = now, pos
        elapsed, played = now - self.start[0], pos - self.start[1]
        if abs(elapsed - played) > 2:
            self.start = self.last
            return 0
        return int(min(elapsed, played))


def check(stop, notify):
    from gi.repository import Gio
    if os.geteuid() == 0:
        return None, "Для проверки откройте приложение от обычного пользователя."
    binary = next((path for name in ("/opt/google/chrome/chrome", "google-chrome-stable",
                                      "google-chrome", "chromium", "chromium-browser")
                   if (path := shutil.which(name))), None)
    if not binary:
        return None, "Для проверки нужен Chrome или Chromium."
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    with tempfile.TemporaryDirectory(prefix="zapret-video-", dir=Path.home()) as folder:
        proc = subprocess.Popen([binary, "--user-data-dir=" + folder, "--no-first-run",
                                 "--no-default-browser-check", "--mute-audio",
                                 "--autoplay-policy=no-user-gesture-required",
                                 "https://www.youtube.com/watch?v=" + VIDEO],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            progress = Progress()
            deadline = time.monotonic() + 120
            best = 0
            while time.monotonic() < deadline:
                if stop.wait(1):
                    return None, "Проверка остановлена."
                if proc.poll() is not None:
                    return None, "Окно закрыто или браузер не запустился."
                pos = position(bus, proc.pid)
                seconds = progress.update(time.monotonic(), pos)
                best = max(best, seconds)
                if seconds >= SECONDS:
                    return True, "Плеер воспроизводил видео 60 секунд без остановки."
                notify(seconds)
            if not best:
                return None, "Нет данных о воспроизведении от браузера. Результат не определён."
            return False, f"Непрерывное воспроизведение — до {best} с из {SECONDS} с."
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
