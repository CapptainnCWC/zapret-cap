"""Managed Zapret Cap strategies and portable profile files."""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone

HOME = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HOME / "lib"))
from builder_presets import builtin_options

PROFILE_ID = re.compile(r"auto-\d{8}T\d{6}Z-[0-9a-f]{12}-[0-9a-f]{6}")
PHASES = ("youtube", "youtube-quic", "discord", "dpi", "user", "user-http")
PORTABLE_PREFIX = "%LISTS%/profile"
FORMAT = "zapret-cap-profile-v1"
MAX_IMPORT = 2 * 1024 * 1024
DOMAIN = re.compile(r"\^?(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
                    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
METHODS = frozenset("""
    multisplit multidisorder zc_byedpi oob fakedsplit fakeddisorder hostfakesplit tcpseg pktmod
    send drop syndata wsize wssize synack_split fake circular udplen http_hostcase http_domcase
    http_methodeol http_unixeol
""".split())
LUA_KEYS = frozenset("""
    pos midhost tlsrec tcp_md5 badsum host ip_id ipfrag ipfrag_pos_tcp ipfrag_pos_udp blob
    wsize scale mode seqovl seqovl_pattern repeats tcp_seq tcp_ack tcp_ts tcp_ts_up
    tcp_flags_set tcp_flags_unset ip_ttl ip6_ttl ip_autottl ip6_autottl fails strategy
    increment pattern
""".split())
BLOBS = {"tls_clienthello_www_google_com", "fake_default_tls", "builder_zero", "ACTIVE_DISCORD_UDP",
         "quic_initial_www_google_com", "fake_default_quic"}
FLAGS = {"badsum", "tcp_md5", "ipfrag", "tcp_ts_up"}
FIXED = {
    "GAME_FILTER=general",
    "PORTS_TCP=", "PORTS_TCP=80", "PORTS_TCP=443", "PORTS_TCP=80,443",
    "PORTS_UDP=", "PORTS_UDP=443", "PORTS_UDP=19294-19344,50000-50100",
    "PORTS_UDP=443,19294-19344,50000-50100",
    "--filter-tcp=80", "--filter-tcp=443", "--filter-udp=443", "--filter-udp=19294-19344,50000-50100",
    "--filter-l7=tls", "--filter-l7=http", "--filter-l7=quic", "--filter-l7=discord,stun",
    "--payload=tls_client_hello", "--payload=http_req", "--payload=quic_initial", "--payload=all",
    "--payload=discord_ip_discovery,stun", "--in-range=a", "--new",
    "--hostlist-exclude=%LISTS%/list-exclude.txt", "--hostlist-exclude=%LISTS%/list-exclude-user.txt",
    "--ipset-exclude=%LISTS%/ipset-exclude.txt", "--ipset-exclude=%LISTS%/ipset-exclude-user.txt",
    "--blob=builder_zero:0x" + "00" * 64,
    *(f"--blob={name}:@%FAKE%/{name}.bin" for name in
      ("tls_clienthello_www_google_com", "quic_initial_www_google_com", "ACTIVE_DISCORD_UDP")),
}
REFERENCE = re.compile(r"--hostlist(?:-exclude)?=%LISTS%/profile-(" + "|".join(PHASES) + r")\.txt")


class ProfileError(Exception):
    pass


def atomic_write(path, content, mode=0o644):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temporary.unlink(missing_ok=True)


def name_checked(value):
    title = value.strip() if isinstance(value, str) else ""
    if not title or len(title) > 80 or not title.isprintable() or any(char in title for char in "/\\"):
        raise ProfileError("Введите название до 80 символов без косых черт и управляющих символов.")
    return title


def valid_lua(value):
    method, *arguments = value.split(":")
    if method not in METHODS:
        return False
    for argument in arguments:
        key, equals, data = argument.partition("=")
        if not equals:
            if key not in FLAGS:
                return False
        elif key in {"blob", "seqovl_pattern", "pattern"}:
            if data not in BLOBS:
                return False
        elif key not in LUA_KEYS or not re.fullmatch(r"[a-zA-Z0-9_+.,-]{1,64}", data):
            return False
    return True


def validate_bundle(bundle):
    if not isinstance(bundle, dict) or bundle.get("format") != FORMAT:
        raise ProfileError("Выберите файл профиля Zapret Cap, созданный через «Экспортировать».")
    title = name_checked(bundle.get("name"))
    config, lists = bundle.get("config"), bundle.get("lists")
    if (not isinstance(config, str) or not isinstance(lists, dict) or not lists
            or not set(lists).issubset(PHASES)):
        raise ProfileError("В файле отсутствуют правила или списки доменов.")
    for domains in lists.values():
        if not isinstance(domains, list) or any(not isinstance(domain, str) or not DOMAIN.fullmatch(domain)
                                               for domain in domains):
            raise ProfileError("Некорректный список доменов в профиле.")
    rules = 0
    trusted_options = None
    for line in config.splitlines():
        if line.startswith("#"):
            continue
        if re.fullmatch(r"IPSET_ANY_PORTS_TCP=(?:80|443|80,443)|IPSET_ANY_PORTS_UDP=443", line):
            continue
        if line.startswith("IPSET_ANY_RULE="):
            line = line.removeprefix("IPSET_ANY_RULE=")
        for word in line.split():
            if word in FIXED:
                continue
            if (word == "--hostlist-domains=googlevideo.com" or word.startswith("--hostlist-domains=^")) and DOMAIN.fullmatch(word.split("=", 1)[1]):
                continue
            if word.startswith("--hostlist-exclude-domains=") and all(
                    DOMAIN.fullmatch(domain) for domain in word.split("=", 1)[1].split(",")):
                continue
            if word in {f"--hostlist-exclude=%LISTS%/{name}.txt"
                        for name in ("list-general", "list-general-user", "list-google")}:
                continue
            reference = REFERENCE.fullmatch(word)
            if reference and reference[1] in lists:
                continue
            if word.startswith("--ipset-ip="):
                ips = word.removeprefix("--ipset-ip=").split(",")
                if ips and all(re.fullmatch(r"[0-9a-fA-F:.]+", ip) for ip in ips):
                    try:
                        for ip in ips:
                            ipaddress.ip_address(ip)
                    except ValueError:
                        pass
                    else:
                        continue
            if word.startswith("--lua-desync=") and valid_lua(word.removeprefix("--lua-desync=")):
                rules += 1
                continue
            if trusted_options is None:
                trusted_options = builtin_options(HOME)
            if word in trusted_options:
                rules += word.startswith("--lua-desync=")
                continue
            raise ProfileError("Профиль содержит неподдерживаемый параметр или ссылку на внешний файл.")
    if not rules or any(c in config for c in "\r\x00") or any(
            not char.isprintable() and char not in "\n\t" for char in config):
        raise ProfileError("В профиле нет допустимых правил обработки.")
    return title, config, lists


class Profiles:
    def __init__(self, home, state):
        self.home = home
        self.state = state
        self.strategy_dir = home / "strategies"
        self.lists_dir = home / "lists"
        self.name_dir = state / "profile-names"

    def config(self, identifier):
        if not PROFILE_ID.fullmatch(identifier):
            raise ProfileError("Управление доступно для профилей, сохранённых подбором или импортом.")
        return self.strategy_dir / f"{identifier}.conf"

    def list_path(self, identifier, phase):
        return self.lists_dir / f"{identifier}-{phase}.txt"

    def titles(self):
        result = {}
        for path in self.strategy_dir.glob("auto-*.conf"):
            identifier = path.stem
            if not PROFILE_ID.fullmatch(identifier):
                continue
            try:
                result[identifier] = name_checked((self.name_dir / f"{identifier}.txt").read_text(encoding="utf-8"))
            except (OSError, UnicodeError, ProfileError):
                result[identifier] = identifier
        return result

    def available(self, title):
        title = name_checked(title)
        custom = self.titles()
        names = [*custom.values(), *(path.stem for path in self.strategy_dir.glob("*.conf"))]
        if title.casefold() in {name.casefold() for name in names}:
            raise ProfileError("Стратегия с таким названием уже есть.")
        return title

    def set_name(self, identifier, title):
        self.name_dir.mkdir(parents=True, exist_ok=True)
        atomic_write(self.name_dir / f"{identifier}.txt", title + "\n")

    def export(self, identifier):
        config = self.config(identifier).read_text(encoding="utf-8")
        lists = {}
        for phase in PHASES:
            path = self.list_path(identifier, phase)
            if path.is_file():
                lists[phase] = [line for line in path.read_text(encoding="utf-8").splitlines() if line]
        bundle = {"format": FORMAT, "name": self.titles().get(identifier, identifier),
                  "config": config.replace(f"%LISTS%/{identifier}-", PORTABLE_PREFIX + "-"), "lists": lists}
        validate_bundle(bundle)
        return bundle

    def import_bundle(self, bundle):
        title, config, lists = validate_bundle(bundle)
        title = self.available(title)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        identifier = f"auto-{timestamp}-{uuid.uuid4().hex[:12]}-{uuid.uuid4().hex[:6]}"
        try:
            for phase, domains in lists.items():
                atomic_write(self.list_path(identifier, phase), "\n".join(domains) + "\n")
            self.set_name(identifier, title)
            atomic_write(self.config(identifier), config.replace(PORTABLE_PREFIX + "-", f"%LISTS%/{identifier}-"))
        except OSError:
            self.remove_files(identifier)
            raise
        return title

    def remove_files(self, identifier):
        self.config(identifier).unlink(missing_ok=True)
        for phase in PHASES:
            self.list_path(identifier, phase).unlink(missing_ok=True)
        (self.name_dir / f"{identifier}.txt").unlink(missing_ok=True)

    def delete(self, identifier, run_dir):
        if not self.config(identifier).is_file():
            raise ProfileError("Профиль уже удалён.")
        result = subprocess.run(["bash", self.home / "lib/builder-engine.sh", "snapshot"],
                                env=dict(os.environ, ZAPRET_STATE=str(self.state), ZAPRET_RUN=str(run_dir)),
                                capture_output=True, text=True, check=True)
        current, enabled, running, *_ = result.stdout.split("\n")
        if running == identifier or (current == identifier and enabled == "1"):
            raise ProfileError("Перед удалением выключите обход или включите другую стратегию.")
        if current == identifier:
            (self.state / "current").unlink(missing_ok=True)
        session = self.state / "builder/session.json"
        if session.is_file():
            data = json.loads(session.read_text(encoding="utf-8"))
            past = data.get("previous")
            if past and identifier in (past[0], past[2]):
                data["previous"] = None
            if data.get("output") == identifier:
                data.update(output=None, output_title=None, previous=None)
                if data.get("status") in {"complete", "rolled_back"}:
                    data["status"] = "deleted"
            atomic_write(session, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        self.remove_files(identifier)


def main():
    parser = argparse.ArgumentParser(prog="zapret profile")
    parser.add_argument("action", choices=("titles", "import", "export", "delete"))
    parser.add_argument("identifier", nargs="?")
    args = parser.parse_args()
    if (args.action in {"export", "delete"}) != (args.identifier is not None):
        parser.error("Для export и delete требуется идентификатор профиля.")
    state = Path(os.environ.get("ZAPRET_STATE", HOME / "state")).resolve()
    run = Path(os.environ.get("ZAPRET_RUN", "/run/zapret-cap")).resolve()
    profiles = Profiles(HOME, state)
    try:
        if args.action == "titles":
            print(json.dumps(profiles.titles(), ensure_ascii=False))
        elif args.action == "export":
            print(json.dumps(profiles.export(args.identifier), ensure_ascii=False, indent=2))
        else:
            if os.geteuid() != 0:
                raise ProfileError("Для изменения профилей нужны права администратора.")
            run.mkdir(parents=True, exist_ok=True)
            with (run / "network.lock").open("a") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise ProfileError("Дождитесь окончания текущей операции со стратегиями.") from error
                if args.action == "import":
                    raw = sys.stdin.buffer.read(MAX_IMPORT + 1)
                    if len(raw) > MAX_IMPORT:
                        raise ProfileError("Файл профиля больше 2 МиБ.")
                    try:
                        bundle = json.loads(raw)
                    except (ValueError, UnicodeError, RecursionError) as error:
                        raise ProfileError("Не удалось прочитать файл профиля.") from error
                    title = profiles.import_bundle(bundle)
                    print(f"Профиль «{title}» импортирован.")
                else:
                    profiles.delete(args.identifier, run)
                    print("Профиль удалён.")
    except (OSError, ValueError, subprocess.SubprocessError, ProfileError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
