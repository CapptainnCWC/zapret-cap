"""Связь окна с утилитой zapret. GTK здесь нет: всю работу делает та же утилита, что и в терминале,
а окно только запускает её команды и разбирает ответ."""
import json
import math
import os
import re
import subprocess
import threading

# код возврата pkexec: человек закрыл окно пароля или прав нет
AUTH_CANCELLED = (126, 127)
# тест остановлен
TEST_CANCELLED = 130
# zapret hosts --check: файл нужно обновить
HOSTS_OUTDATED = 3


class State:
    """Ответ команды zapret state."""

    def __init__(self, text=""):
        self.values = {}
        self.foreign = []
        for line in text.splitlines():
            key, _, value = line.partition("=")
            if key == "foreign":
                self.foreign.append(value)
            else:
                self.values[key] = value

    def get(self, key, default=""):
        return self.values.get(key, default)

    def flag(self, key):
        return self.values.get(key) == "1"

    @property
    def running(self):
        return self.flag("running")

    @property
    def strategy(self):
        return self.get("running_strategy") or self.get("current")


SITE_FIELDS = ("ok", "err", "unsup", "ping_ok", "ping_fail")
DPI_FIELDS = ("dpi_ok", "dpi_fail", "dpi_unsup", "dpi_blocked")
# загрузка ролика с YouTube: скачан целиком, поток завис, байт, миллисекунд, размер файла
VIDEO_FIELDS = ("vid_ok", "vid_stall", "vid_bytes", "vid_ms", "vid_total")
ALL_FIELDS = SITE_FIELDS + DPI_FIELDS + VIDEO_FIELDS


def decimal(value):
    """Одна цифра после запятой, как принято в русском тексте."""
    return f"{value:.1f}".replace(".", ",")


class Strategy:
    """Строка zapret list --tsv: имя, итоги последних тестов сайтов, замирания на 16-20 КБ и загрузки видео.
    Пустое поле значит, что тест для этой стратегии не запускался."""

    def __init__(self, line, index=0):
        fields = (line.split("\t") + [""] * len(ALL_FIELDS))[: len(ALL_FIELDS) + 1]
        self.name = fields[0]
        self.title = self.name
        self.custom = False
        # место в списке утилиты: по нему тест выбирает стратегии, какой бы ни была сортировка в окне
        self.index = index
        numbers = [int(value) if value.strip().isdigit() else None for value in fields[1:]]
        for key, value in zip(ALL_FIELDS, numbers):
            setattr(self, key, value)

    @property
    def sites_tested(self):
        return self.ok is not None and self.err is not None

    @property
    def dpi_tested(self):
        return self.dpi_ok is not None

    @property
    def video_tested(self):
        return self.vid_ok is not None

    @property
    def tested(self):
        return self.sites_tested or self.dpi_tested or self.video_tested

    @property
    def sites_total(self):
        return self.ok + self.err if self.sites_tested else 0

    @property
    def dpi_total(self):
        return (self.dpi_ok or 0) + (self.dpi_fail or 0) + (self.dpi_blocked or 0) if self.dpi_tested else 0

    @property
    def sites_share(self):
        """Доля открывшихся сайтов, None - не проверялось."""
        if not self.sites_tested:
            return None
        return self.ok / self.sites_total if self.sites_total else 0.0

    @property
    def freeze_share(self):
        """Доля проверок с замиранием на 16-20 КБ, None - не проверялось."""
        if not self.dpi_tested:
            return None
        return (self.dpi_blocked or 0) / self.dpi_total if self.dpi_total else 0.0

    def apply_result(self, values):
        """Строка @result теста: 5 чисел - сайты, 4 - замирание, 9 - оба теста."""
        if len(values) == 5:
            keys = SITE_FIELDS
        elif len(values) == 4:
            keys = DPI_FIELDS
        elif len(values) == 9:
            keys = SITE_FIELDS + DPI_FIELDS
        else:
            return False
        for key, value in zip(keys, values):
            setattr(self, key, value)
        return True

    def apply_video(self, values):
        """Строка @video теста: 5 чисел, см. VIDEO_FIELDS."""
        if len(values) != len(VIDEO_FIELDS):
            return False
        for key, value in zip(VIDEO_FIELDS, values):
            setattr(self, key, value)
        return True

    @property
    def video_speed(self):
        """Килобайт в секунду."""
        return (self.vid_bytes or 0) / self.vid_ms if self.vid_ms else 0.0

    @property
    def video_class(self):
        """0 - скачалось, 1 - медленно, 2 - зависло, 3 - не скачалось, None - не проверялось."""
        if not self.video_tested:
            return None
        if self.vid_ok:
            return 0
        if self.vid_stall:
            return 2
        return 1 if self.vid_bytes else 3

    @staticmethod
    def size_text(size):
        return f"{decimal(size / 1e6)} МБ" if size >= 1e6 else f"{size // 1000} КБ"

    def speed_text(self):
        speed = self.video_speed
        return f"{decimal(speed / 1000)} МБ/с" if speed >= 1000 else f"{int(speed)} КБ/с"

    def video_text(self):
        """Как в утилите: 8,3 МБ/с · 120 КБ/с, не докачалось · зависло на 18 КБ · не скачалось."""
        kind = self.video_class
        if kind is None:
            return "—"
        if kind == 0:
            return self.speed_text()
        if kind == 1:
            return f"{self.speed_text()}, не докачалось"
        if kind == 2:
            return f"зависло на {self.size_text(self.vid_bytes or 0)}"
        return "не скачалось"

    def video_kind(self):
        """Цвет значка видео: скачалось - зелёный, медленно - жёлтый, зависло или не скачалось - красный."""
        kind = self.video_class
        if kind is None:
            return "badge-neutral"
        return ("badge-good", "badge-mid", "badge-bad", "badge-bad")[kind]

    def video_tooltip(self):
        kind = self.video_class
        if kind is None:
            return "не проверялось"
        if kind == 0:
            return f"Ролик {self.size_text(self.vid_bytes or 0)} скачан за {decimal((self.vid_ms or 0) / 1000)} с"
        if kind == 1:
            return f"За отведённое время пришло {self.size_text(self.vid_bytes or 0)} из {self.size_text(self.vid_total or 0)}"
        if kind == 2:
            return f"Поток остановился после {self.size_text(self.vid_bytes or 0)}: цензор режет загрузку"
        return "YouTube не отдал ни байта ролика"

    def sites_text(self):
        return f"{self.ok}/{self.sites_total}" if self.sites_tested else "—"

    def freeze_text(self):
        return f"{self.dpi_blocked or 0}/{self.dpi_total}" if self.dpi_tested else "—"

    def sites_kind(self):
        """Цвет значка сайтов: от 90% зелёный, от 50% жёлтый, ниже красный, не проверялось - серый."""
        share = self.sites_share
        if share is None:
            return "badge-neutral"
        return "badge-good" if share >= 0.9 else ("badge-mid" if share >= 0.5 else "badge-bad")

    def freeze_kind(self):
        """Цвет значка замирания: без замираний зелёный, до трети жёлтый, больше красный, не проверялось - серый."""
        share = self.freeze_share
        if share is None:
            return "badge-neutral"
        if not self.dpi_blocked:
            return "badge-good"
        return "badge-mid" if share <= 1 / 3 else "badge-bad"

    def summary(self):
        """Подпись карточки лучшей стратегии: Сайты 36/36 · замирание 0/18 · видео 8,3 МБ/с."""
        text = f"Сайты {self.sites_text()} · замирание {self.freeze_text()}"
        return text + (f" · видео {self.video_text()}" if self.video_tested else "")


def parse_strategies(text):
    return [Strategy(line, index) for index, line in enumerate(line for line in text.splitlines() if line)]


def sort_strategies(items):
    """Как strategy_rank в утилите: сначала больше открытых сайтов, при равенстве меньше замираний на 16-20 КБ,
    затем загрузка видео (скачалось, медленно, зависло, не скачалось; внутри - скорость с точностью до двух раз),
    затем больше ответов ping. Стратегии без единого результата в конце, в порядке утилиты.
    Непроверенная часть считается худшей."""

    def key(item):
        if not item.tested:
            return (1, 0, 0, 0, 0, item.index)
        # целые доли в тысячных, как в awk, чтобы порядок не расходился из-за округления
        sites = item.ok * 1000 // item.sites_total if item.sites_tested and item.sites_total else -1
        freeze = (item.dpi_blocked or 0) * 1000 // item.dpi_total if item.dpi_tested and item.dpi_total else 1001
        if item.video_class is None:
            video = 9999
        else:
            speed = item.video_speed
            # та же формула, что в awk: log2 дал бы другое округление на точных степенях двойки
            video = item.video_class * 100 + 60 - (int(math.log(speed) / math.log(2)) if speed >= 1 else 0)
        return (0, -sites, freeze, video, -(item.ping_ok or 0), item.index)

    return sorted(items, key=key)


def best_strategy(items):
    ranked = [item for item in sort_strategies(items) if item.tested]
    return ranked[0] if ranked else None


class UpgradeInfo:
    """Ответ zapret upgrade --check: строки ключ=значение, а если GitHub недоступен, код 1 и текст для человека."""

    def __init__(self, rc, text):
        self.values = {}
        self.messages = []
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            if sep and key.isidentifier():
                self.values[key] = value.strip()
            elif line.strip():
                self.messages.append(line.strip())
        self.ok = rc == 0 and "newer" in self.values

    @property
    def newer(self):
        return self.ok and self.values.get("newer") == "1"

    @property
    def current(self):
        return self.values.get("current", "")

    @property
    def latest(self):
        return self.values.get("latest", "")

    @property
    def page(self):
        return self.values.get("page", "")

    @property
    def reason(self):
        return self.messages[-1] if self.messages else "Не удалось связаться с GitHub"


# так утилита отвечает, если обновлять нечего: тогда окно перезапускать не нужно
UPGRADE_UP_TO_DATE = "Установлена последняя версия"


def upgrade_installed(rc, lines):
    return rc == 0 and not any(UPGRADE_UP_TO_DATE in line for line in lines)


class Job:
    """Запущенная команда. Вывод приходит построчно: тест стратегий идёт минутами, и прогресс нужен сразу."""

    def __init__(self, argv, on_line, on_exit, dispatch, line_limit=None, input_data=None):
        self.argv = argv
        self.on_line = on_line
        self.on_exit = on_exit
        self.dispatch = dispatch
        self.lines = []
        self.line_limit = line_limit
        self.input_data = input_data
        self.video_pipe = "--desktop-video" in argv and input_data is None
        self.reply = None
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            process = subprocess.Popen(
                self.argv,
                stdin=subprocess.PIPE if self.input_data is not None or self.video_pipe else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                bufsize=1,
            )
        except OSError as error:
            self.dispatch(self.on_exit, 127, [f"Не удалось запустить {self.argv[0]}: {error}"])
            return
        if self.input_data is not None:
            output, _ = process.communicate(self.input_data)
            self.dispatch(self.on_exit, process.returncode, output.splitlines())
            return
        self.reply = process.stdin
        for line in process.stdout:
            line = line.rstrip("\n")
            self.lines.append(line)
            if self.line_limit is not None and len(self.lines) > 2 * self.line_limit:
                del self.lines[:-self.line_limit]
            if self.on_line:
                self.dispatch(self.on_line, line)
        if self.reply:
            self.reply.close()
        self.dispatch(self.on_exit, process.wait(), self.lines)


class Backend:
    def __init__(self, dispatch, home=None):
        self.dispatch = dispatch
        self.home = home or os.environ.get("ZAPRET_HOME") or os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        self.zapret = os.path.join(self.home, "zapret")

    def _read(self, *args, timeout=20):
        result = subprocess.run(
            [self.zapret, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        return result.stdout

    # Чтение не требует прав и вызывается из рабочего потока

    def state(self):
        state = State(self._read("state"))
        state.values["telegram_running"] = "1" if self._read("telegram", "status").strip() == "on" else "0"
        state.values["telegram_autostart"] = "1" if self._read("telegram", "autostart", "status").strip() == "on" else "0"
        strategy = state.get("running_strategy") if state.running else state.get("current")
        state.values["discord_fake_used"] = str(int(self.uses_discord_fake(strategy, state.get("ipset"))))
        if any(state.get(field).startswith("auto-") for field in ("current", "running_strategy")):
            titles = self.profile_titles()
            for field in ("current", "running_strategy"):
                state.values[f"{field}_title"] = titles.get(state.get(field), state.get(field))
        return state

    def uses_discord_fake(self, strategy, ipset):
        if not strategy or strategy.startswith("@") or os.path.basename(strategy) != strategy:
            return False
        path = os.path.join(self.home, "strategies", strategy + ".conf")
        active = os.path.realpath(os.path.join(self.home, "fake", "ACTIVE_DISCORD_UDP.bin"))
        aliases, udp_references, references = set(), set(), set()
        udp = False
        try:
            with open(path, encoding="utf-8", errors="replace") as profile:
                for line in profile:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("IPSET_ANY_RULE="):
                        if ipset != "any":
                            continue
                        line = "--new " + line.removeprefix("IPSET_ANY_RULE=")
                    for word in line.split():
                        if word == "--new":
                            if udp:
                                udp_references.update(references)
                            udp, references = False, set()
                        elif word.startswith("--filter-udp="):
                            udp = True
                        elif word.startswith("--lua-desync="):
                            references.update(re.findall(r":(?:blob|seqovl_pattern|pattern)=([^:]+)", word))
                        elif word.startswith("--blob="):
                            name, _, source = word.removeprefix("--blob=").partition(":@")
                            source = source.replace("%FAKE%", os.path.join(self.home, "fake"))
                            source = source.replace("%PROFILE%", os.path.dirname(path))
                            if source and os.path.realpath(source) == active:
                                aliases.add(name)
        except OSError:
            return False
        if udp:
            udp_references.update(references)
        return bool(aliases & udp_references)

    def telegram_link(self):
        link = self._read("telegram", "link").strip()
        return link if link.startswith("tg://proxy?") else ""

    def strategies(self):
        items = parse_strategies(self._read("list", "--tsv"))
        titles = self.profile_titles()
        for item in items:
            item.custom = item.name in titles
            item.title = titles.get(item.name, item.name)
        return items

    def profile_titles(self):
        return json.loads(self._read("profile", "titles") or "{}")

    def export_profile(self, name):
        return subprocess.run([self.zapret, "profile", "export", name], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=25)

    def builder_status(self):
        return json.loads(self._read("build", "--status"))

    def domains(self):
        return [line.strip() for line in self._read("domains").splitlines() if line.strip()]

    def direct_domains(self):
        return [line.strip() for line in self._read("direct", "list").splitlines() if line.strip()]

    def upgrade_check(self):
        """Есть ли новая версия приложения. Сетевой запрос без прав администратора."""
        result = subprocess.run(
            [self.zapret, "upgrade", "--check"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=60,
        )
        return UpgradeInfo(result.returncode, result.stdout)

    def fakes(self):
        active = {}
        files = []
        for line in self._read("fakes", "list").splitlines():
            key, _, value = line.partition("=")
            if key == "file":
                files.append(value)
            else:
                active[key] = value
        return active, files

    # Команды

    def spawn(self, args, root=True, on_line=None, on_exit=None, input_data=None):
        # pkexec очищает окружение и показывает системное окно пароля. От имени root (например, в проверках) он не нужен
        prefix = ["pkexec"] if root and os.geteuid() != 0 else []
        return Job([*prefix, self.zapret, *args], on_line, on_exit or (lambda rc, lines: None), self.dispatch,
                   line_limit=2000 if args and args[0] == "build" else None, input_data=input_data)


def visible_lines(lines):
    """Вывод для человека: без служебных строк и пустых строк."""
    return [line for line in lines if line.strip() and not line.startswith("@")]


def last_message(lines, fallback=""):
    """Последняя строка для уведомления. Советы вида "выполните zapret next" в окне только мешают: там есть кнопки."""
    shown = [line for line in visible_lines(lines) if "zapret " not in line]
    return shown[-1].strip() if shown else fallback


def builder_probe_text(event):
    protocol = {"https": "HTTPS", "http": "HTTP", "http-case": "HTTP",
                "dpi": "HTTPS, тест 16–20 КиБ", "media": "медиа по HTTPS",
                "quic": "медиа по HTTP/3", "attachment": "вложение по HTTPS",
                "discord-gif": "загрузка GIF", "ws": "WebSocket"}
    parts = [event["host"], event["address"], protocol.get(event["protocol"], event["protocol"])]
    metric = event.get("metric", {})
    if not metric:
        return " · ".join(parts)
    criterion = {"speed": "скорость ниже порога", "handshake": "долгое рукопожатие",
                 "ttfb": "долгое ожидание первого байта"}
    errors = {7: "соединение не установлено", 28: "тайм-аут", 35: "ошибка TLS",
              56: "ошибка при получении данных", 60: "ошибка сертификата",
              "gaierror": "не удалось разрешить имя", "timeout": "тайм-аут",
              "TimeoutError": "тайм-аут", "ConnectionResetError": "соединение сброшено",
              "gif_too_large": "GIF превышает 512 КиБ", "invalid_gif_response": "сервер не вернул GIF",
              "missing_gif_length": "не удалось определить конец загрузки GIF", "incomplete_gif": "GIF скачан не целиком"}
    if metric.get("ok"):
        parts.append(criterion.get(metric.get("criterion"), "успешно"))
    else:
        diagnosis = {"target_response": "неподходящий HTTP-ответ", "freeze": "замирание на 16–20 КиБ",
                     "target_timeout": "передача не началась, замирание не подтверждено",
                     "target_no_data": "передача повторно не началась"}
        reason = diagnosis.get(metric.get("criterion")) or errors.get(metric.get("exit")) or errors.get(metric.get("error"))
        parts.append(reason or "проверка не прошла")
    if metric.get("code"):
        parts.append(f'статус {metric["code"]}')
    if "bytes" in metric:
        parts.append(f'{metric["bytes"] / 1024:.1f} КиБ')
    if metric.get("speed"):
        parts.append(f'{metric["speed"] * 8 / 1e6:.2f} Мбит/с')
    if metric.get("ttfb"):
        parts.append(f'первый байт {metric["ttfb"] * 1000:.0f} мс')
    if metric.get("gap"):
        parts.append(f'макс. пауза {metric["gap"]:.3f} с')
    if event.get("diagnosis"):
        parts.append(event["diagnosis"])
    if event.get("tls"):
        names = {"real": "обычное имя", "without_sni": "без имени", "reference_sni": "контрольное имя",
                 "split": "разделённый ClientHello"}
        outcomes = {"connected": "соединение есть", "timeout": "тайм-аут", "reset": "сброс",
                    "tls_alert": "ошибка TLS", "connection_error": "ошибка соединения"}
        parts.append("TLS " + ", ".join(f"{names[key]} — {outcomes.get(value, value)}"
                                        for key, value in event["tls"].items() if key in names))
    return " · ".join(parts)


def parse_diagnostics(lines):
    """Разбор zapret diag: секции разделены пустой строкой, [X] значит ошибку, [?] значит предупреждение."""
    sections = []
    current = []
    for line in lines + [""]:
        if line.strip():
            current.append(line.strip())
        elif current:
            level = "ok"
            if any(item.startswith("[X]") for item in current):
                level = "error"
            elif any(item.startswith("[?]") for item in current):
                level = "warning"
            cleaned = [item.replace("[X] ", "").replace("[?] ", "") for item in current]
            sections.append((level, cleaned[0], "\n".join(cleaned[1:])))
            current = []
    return sections
