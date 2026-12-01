"""Persistent TCP configuration search for Zapret Cap on Linux."""
import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
import contextlib
import datetime
import fcntl
import hashlib
import ipaddress
from itertools import islice, zip_longest
import json
import math
import os
from pathlib import Path
import pwd
import random
import re
import shutil
import signal
import statistics
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import builder_search_space
from builder_presets import PROTOCOLS, ReadyStrategy, option, preset_paths
from builder_namespaces import IsolatedWorkers, IsolationError
from strategy_profiles import PHASES as PHASE_ORDER, ProfileError, Profiles, atomic_write

HOME = Path(__file__).resolve().parents[1]
ORDER = ("youtube", "discord", "dpi", "user")
QUIC_PHASE = "youtube-quic"
HTTP_PHASE = "user-http"
VIDEOS = ("aqz-KE-bpKQ", "YE7VzlLtp-4", "eRsGyueVLvQ")
LABELS = {"youtube": "YouTube", QUIC_PHASE: "YouTube · HTTP/3", "discord": "Discord", "dpi": "Тест 16–20 КБ", "user": "Пользовательские домены", HTTP_PHASE: "Пользовательские домены · HTTP"}
CATALOG_VERSION = 4
PROBE_REVISION = 6
QUICK = 3
STABLE = 10
FINAL_CYCLES = 2
BROWSER_RUNS = 3
BROWSER_MODES = ("tcp", "quic", "standard")
COOLDOWN = 12
DPI_UNASSESSABLE = {"target_response", "target_no_data"}
MIN_MEDIA_LIFETIME = 600
SYN_METHODS = {"syndata", "wsize", "wssize", "synack_split"}
REFERENCE = ("speed.cloudflare.com", "/__down?bytes=8388608", "reference")
USER_SAMPLE = 12
MAX_IPS_PER_HOST = 3
BASELINE_WORKERS = 4
DEFAULT_CANDIDATE_WORKERS = 2
EXHAUSTIVE_COMPARISON = 4
PAUSE_RESOLUTION = 0.25
LATENCY_FACTOR = 2
LATENCY_SLACK = 0.3
MIN_SPEED_RATIO = 0.5
YOUTUBE_MIN_SPEED_RATIO = 0.20
YOUTUBE_SPEED_FLOOR_CAP = 10_000_000 / 8
MAX_BODY_SIZE_RATIO = 4
SUITE = "https://hyperion-cs.github.io/dpi-checkers/ru/tcp-16-20/suite.v2.json"
DPI_EXCLUSIONS = Path(__file__).with_name("dpi-excluded-hosts.txt")
HOST_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DISCORD_GIF = ("cdn.discordapp.com", "/emojis/1575632775338262688.gif", "discord-gif")
DISCORD_VOICE = ("--filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun "
                 "--payload=discord_ip_discovery,stun --lua-desync=fake:blob=ACTIVE_DISCORD_UDP:repeats=6")
DIRECT_EXCLUSIONS = (
    "--hostlist-exclude=%LISTS%/list-exclude.txt", "--hostlist-exclude=%LISTS%/list-exclude-user.txt",
    "--ipset-exclude=%LISTS%/ipset-exclude.txt", "--ipset-exclude=%LISTS%/ipset-exclude-user.txt",
)


class BuildError(Exception):
    pass


class Interrupted(BuildError):
    pass


class MediaExpired(BuildError):
    pass


def domain_list(path):
    result = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            host = line.strip().lower()
            if HOST_RE.fullmatch(host.removeprefix("^")) and host != "domain.example.abc":
                result.add(host)
    return result


def covers(parent, host):
    name = host.removeprefix("^")
    return parent.removeprefix("^") == name or (not parent.startswith("^") and name.endswith("." + parent))


def distinct_hosts(groups):
    accepted = {}
    for group, hosts in groups.items():
        earlier = set().union(*accepted.values())
        accepted[group] = {
            host for host in hosts
            if not any(covers(previous, host) for previous in earlier)
        }
    return accepted


def catalog(evidence, group):
    if group == HTTP_PHASE:
        spelling = ("http_hostcase:spell=hOsT", "http_hostcase:spell=host", "http_domcase", "http_methodeol")
        return [(method,) for method in spelling] + [(method, "multisplit:pos=host+1") for method in spelling]
    if group == QUIC_PHASE:
        fakes = [(f"fake:blob=quic_initial_www_google_com:repeats={n}",) for n in (1, 2, 5, 10, 20)]
        fragments = [(f"send:ipfrag:ipfrag_pos_udp={pos}", "drop") for pos in (8, 16, 32, 64)]
        return fakes + fragments + [fake + fragment for fake in fakes for fragment in fragments] + [
            (f"udplen:increment={size}",) for size in (2, 8, 16, 32)
        ]
    candidates = []
    for method in ("multisplit", "multidisorder"):
        for pos in ("1", "2", "host", "host+1", "midsld", "sniext+1", "endhost-1"):
            candidates.append((f"{method}:pos={pos}",))
    candidates += [("zc_byedpi:tlsrec=host+1",), ("oob:pos=host+1",),
                   ("fakedsplit:pos=midsld:tcp_md5",), ("fakeddisorder:pos=midsld:badsum",),
                   ("hostfakesplit:host=www.google.com:tcp_md5",), ("tcpseg:pos=0,midsld",),
                   ("pktmod:ip_id=rnd",), ("send:ipfrag:ipfrag_pos_tcp=24", "drop"),
                   ("syndata",), ("syndata:blob=tls_clienthello_www_google_com",),
                   ("wsize:wsize=8192:scale=0",), ("wssize:wsize=2048:scale=6",),
                   ("synack_split:mode=synack",)]
    buffer_methods = [("multisplit:pos=1:seqovl=568:seqovl_pattern=tls_clienthello_www_google_com",),
                      ("multidisorder:pos=1:seqovl=681:seqovl_pattern=tls_clienthello_www_google_com",)]
    if group == "dpi":
        candidates = buffer_methods + candidates
    fakes = [
        f"fake:blob=tls_clienthello_www_google_com:{modifier}:repeats={repeats}"
        for modifier in ("badsum", "tcp_md5", "tcp_seq=-10000:tcp_ack=-66000", "tcp_ts=-600000", "tcp_flags_set=psh:badsum", "ip_autottl=-1,3-20",
                         *(f"ip_ttl={ttl}:ip6_ttl={ttl}" for ttl in range(1, 13)))
        for repeats in (1, 2, 5)
    ]
    simple = list(candidates)
    splits = [entry[0] for entry in simple if entry[0].startswith(("multisplit:", "multidisorder:"))]
    combos = [(fake, split) for fake in fakes for split in splits]
    combos.extend((fake, split, "tcpseg:pos=0,midsld") for fake in fakes[:12] for split in splits)
    combos.extend(("circular:fails=2", first + ":strategy=1", second + ":strategy=2")
                  for first, second in zip(splits[:6], reversed(splits[-6:])))
    if not any(item.get("tls", {}).get("split") == "connected" for item in evidence) and any(item.get("tls", {}).get("real") in {"reset", "timeout"}
           and item["tls"].get("without_sni") == "connected" for item in evidence):
        return [(fake,) for fake in fakes] + simple + combos
    return simple + [(fake,) for fake in fakes] + combos


def complexity(candidate):
    extras = sum(part.startswith(("fake:", "oob:", "fakedsplit:", "fakeddisorder:", "hostfakesplit:", "tcpseg:")) for part in candidate)
    repeats = sum(int(value) for part in candidate for value in re.findall(r":repeats=(\d+)", part))
    fragments = sum("ipfrag" in part for part in candidate)
    return (any("ttl=" in part for part in candidate), extras + fragments, repeats, len(candidate))


def probe_event(endpoint, metric, **details):
    host, address, _, protocol = endpoint
    fields = ("ok", "code", "exit", "bytes", "handshake", "ttfb", "gap", "speed", "criterion", "network_waits")
    result = {field: metric[field] for field in fields if field in metric}
    error = metric.get("error")
    if isinstance(error, str) and re.fullmatch(r"[\w-]{1,48}", error):
        result["error"] = error
    return dict(host=host, address=address, protocol=protocol, metric=result, **details)


def rank_candidates(results):
    """Compare confirmed results on the same endpoints and payload sizes."""
    speeds = {}
    for index, result in results.items():
        for sample in result.get("stability", []):
            if sample.get("ok") and sample.get("speed", 0) > 0:
                speeds.setdefault(tuple(sample["endpoint"]), {}).setdefault(index, []).append(sample)
    ratios = {index: [] for index in results}
    for samples in speeds.values():
        if samples.keys() != results.keys():
            continue
        sizes = [sample.get("bytes") for probes in samples.values() for sample in probes]
        known = [size for size in sizes if size is not None]
        if known and (not all(known) or max(known) > MAX_BODY_SIZE_RATIO * min(known)):
            continue
        medians = {index: statistics.median(probe["speed"] for probe in probes)
                   for index, probes in samples.items()}
        best = max(medians.values())
        for index, speed in medians.items():
            ratios[index].append(speed / best)

    quality = {}
    for index, result in results.items():
        stable = result.get("stability", [])
        gaps = [sample["gap"] for sample in stable if "gap" in sample]
        latencies = [sample["ttfb"] for sample in stable if sample.get("ttfb", 0) > 0]
        quality[index] = {
            "available": sum(sample.get("ok", False) for sample in stable),
            "probes": len(stable),
            "max_gap": max(gaps, default=0),
            "relative_speed": math.exp(statistics.mean(map(math.log, ratios[index]))) if ratios[index] else None,
            "ttfb": statistics.median(latencies) if latencies else None,
        }

    def order(index):
        metrics = quality[index]
        return (-metrics["available"] / (metrics["probes"] or 1),
                math.floor(metrics["max_gap"] / PAUSE_RESOLUTION), -(metrics["relative_speed"] or 0),
                metrics["max_gap"], metrics["ttfb"] or math.inf, complexity(results[index]["args"]), index)

    return sorted(results, key=order), quality


def dpi_no_data(sample):
    return (not sample.get("ok") and not sample.get("bytes", 0) and not sample.get("code", 0)
            and (sample.get("exit") in (7, 28, 35, 55, 56) or sample.get("error") == "timeout"))


def metric_problem(sample, reference, kind=None):
    if not sample.get("ok"):
        if kind == "dpi":
            if sample.get("code", 0) >= 300:
                return "target_response"
            if dpi_no_data(sample):
                return "target_no_data" if sample.get("repeated_no_data") else "target_timeout"
            if 16384 <= sample.get("bytes", 0) <= 20480 and (
                sample.get("exit") == 28 or sample.get("gap", 0) > 2
            ):
                return "freeze"
        return "availability"
    for field in ("handshake", "ttfb"):
        baseline = reference.get(field, 0)
        if baseline and sample.get(field, float("inf")) > max(LATENCY_FACTOR * baseline, baseline + LATENCY_SLACK):
            return field
    transferred, reference_size = sample.get("bytes"), reference.get("bytes")
    # Short transfers are dominated by setup time. Compare rates only between
    # similarly sized responses, while still checking reachability and latency.
    comparable = (transferred is None or reference_size is None
                  or (min(transferred, reference_size) > 0
                      and max(transferred, reference_size) <= MAX_BODY_SIZE_RATIO * min(transferred, reference_size)))
    reference_speed = reference.get("speed", 0)
    if kind in {"media", "quic"}:
        minimum = min(YOUTUBE_MIN_SPEED_RATIO * reference_speed, YOUTUBE_SPEED_FLOOR_CAP)
    else:
        minimum = MIN_SPEED_RATIO * reference_speed
    if comparable and sample.get("speed", 0) < minimum:
        return "speed"
    return None


def stable_metric(sample, reference, kind=None):
    return metric_problem(sample, reference, kind) is None


def syn_candidate(candidate):
    return any(part.partition(":")[0] in SYN_METHODS for part in candidate)


def exclusive_ips(state, group):
    data = state["groups"][group]
    addresses = {endpoint[1] for endpoint in data.get("endpoints", [])}
    shared = {endpoint[1] for name, data in state["groups"].items() if name not in (group, QUIC_PHASE, HTTP_PHASE)
              for endpoint in data.get("endpoints", [])}
    for data in state["groups"].values():
        shared.update(endpoint[1] for endpoint in data.get("endpoints", [])
                      if endpoint[0] in data.get("preset_filters", {}))
    return sorted(addresses - shared)


def preset_filters(state):
    return [entry for group in PHASE_ORDER for entry in state["groups"].get(group, {}).get("preset_filters", {}).values()]


def target_subset(data, hosts, included=True):
    return dict(data,
                endpoints=[item for item in data["endpoints"] if (item[0] in hosts) == included],
                baseline=[item for item in data["baseline"] if (item["endpoint"][0] in hosts) == included],
                reference_baseline=data.get("reference_baseline", data["baseline"]))


def pending_targets(data):
    covered = set(data.get("preset_filters", {})) | set(data.get("preset_direct", ()))
    return target_subset(data, covered, included=False) if covered else data


def profile_domains(data):
    if not data.get("preset_filters") and not data.get("preset_direct"):
        return data["domains"]
    return sorted({"^" + endpoint[0] for endpoint in pending_targets(data)["endpoints"]})


def reference_ready(group, data):
    return (group == HTTP_PHASE or bool(data.get("external_reference"))
            or any(item["metric"].get("ok") and item["metric"].get("speed") for item in data["baseline"]))


def protocol_family(kind):
    return kind if kind in PROTOCOLS else "https"


def fallback_rule(family, options, host_filter):
    transport, port, l7, _ = PROTOCOLS.get(family, ("tcp", 443, "tls", "tls_client_hello"))
    return " ".join((f"--filter-{transport}={port}", f"--filter-l7={l7}", *host_filter, *DIRECT_EXCLUSIONS, *options))


def generated_options(candidate, payload):
    options = [f"--payload={payload}"]
    if any(part.partition(":")[0] in {"wsize", "synack_split", "circular"} for part in candidate):
        options.append("--in-range=a")
    options.extend(f"--lua-desync={part}" for part in candidate)
    return options


def generated_blobs(candidate, family):
    blobs = []
    if any("builder_zero" in part for part in candidate):
        blobs.append("--blob=builder_zero:0x" + "00" * 64)
    if family in {"https", "quic"}:
        name = "tls_clienthello_www_google_com" if family == "https" else "quic_initial_www_google_com"
        blobs.append(f"--blob={name}:@%FAKE%/{name}.bin")
    return blobs


def fallback_config(state, prefix):
    choices = state.get("fallback_rules", {})
    if not choices:
        return []
    groups = state["groups"]
    excluded = [f"--hostlist-exclude=%LISTS%/{name}.txt"
                for name in ("list-general", "list-general-user", "list-google")]
    excluded.extend(f"--hostlist-exclude={prefix}-{group}.txt" for group in groups)
    hosts = sorted({item[0] for data in groups.values() for item in data["endpoints"]})
    if hosts:
        excluded.append("--hostlist-exclude-domains=" + ",".join("^" + host for host in hosts))
    lines = []
    for transport, candidate in choices.items():
        ports = sorted({PROTOCOLS.get(family, ("tcp", 443))[1] for family in candidate["passed_families"]})
        var = f"IPSET_ANY_PORTS_{transport.upper()}"
        lines.extend((f'# IPSet «Все» · {transport.upper()} · {candidate["source"]}',
                      f'{var}={",".join(map(str, ports))}'))
        for family in candidate["passed_families"]:
            for options in candidate["sections"]:
                lines.append("IPSET_ANY_RULE=" + fallback_rule(family, options, excluded))
    return lines


def render_profile(state, selected, prefix):
    tls = bool(set(selected) - {QUIC_PHASE, HTTP_PHASE})
    plain = HTTP_PHASE in selected
    tcp = ",".join(port for enabled, port in ((plain, "80"), (tls, "443")) if enabled)
    voice = "discord" in selected or bool(state["groups"].get("discord", {}).get("preset_filters"))
    udp = ",".join(ports for enabled, ports in ((QUIC_PHASE in selected, "443"), (voice, "19294-19344,50000-50100")) if enabled)
    copied = preset_filters(state)

    def ports(original, transport):
        extra = (str(entry["port"]) for entry in copied if entry["transport"] == transport)
        return ",".join(sorted(set(filter(None, (*original.split(","), *extra))),
                               key=lambda value: int(value.partition("-")[0])))

    lines = ["# Сгенерировано сборщиком Zapret Cap", f"PORTS_TCP={ports(tcp, 'tcp')}",
             f"PORTS_UDP={ports(udp, 'udp')}", "GAME_FILTER=general"]
    if any("builder_zero" in part for candidate in selected.values() for part in candidate):
        lines.append("--blob=builder_zero:0x" + "00" * 64)
    if tls:
        lines.append("--blob=tls_clienthello_www_google_com:@%FAKE%/tls_clienthello_www_google_com.bin")
    if voice:
        lines.append("--blob=ACTIVE_DISCORD_UDP:@%FAKE%/ACTIVE_DISCORD_UDP.bin")
    if QUIC_PHASE in selected:
        lines.append("--blob=quic_initial_www_google_com:@%FAKE%/quic_initial_www_google_com.bin")
    lines.extend(blob for blob in dict.fromkeys(blob for item in copied for blob in item["blobs"]) if blob not in lines)
    lines.extend(blob for blob in dict.fromkeys(blob for item in state.get("fallback_rules", {}).values()
                                               for blob in item["blobs"]) if blob not in lines)
    sections = []
    for item in copied:
        sections.append(f'# {item["host"]} · {item["source"]}')
        for rule in item["sections"]:
            sections.extend((rule, "--new"))
    for group in PHASE_ORDER:
        candidate = selected.get(group)
        if not candidate:
            continue
        sections.append(f"# {LABELS[group]}. Неудачных базовых проб: "
                        f'{sum(not item["metric"].get("ok") for item in state["groups"][group]["baseline"])}')
        filters = ["--filter-tcp=443", "--filter-l7=tls", "--payload=tls_client_hello"]
        if group == QUIC_PHASE:
            filters = ["--filter-udp=443", "--filter-l7=quic", "--payload=quic_initial"]
        elif group == HTTP_PHASE:
            filters = ["--filter-tcp=80", "--filter-l7=http", "--payload=http_req"]
        options = [*filters, f"--hostlist={prefix}-{group}.txt",
                   "--hostlist-exclude=%LISTS%/list-exclude.txt", "--hostlist-exclude=%LISTS%/list-exclude-user.txt"]
        if syn_candidate(candidate):
            ips = ",".join(exclusive_ips(state, group))
            options = ["--filter-tcp=443", f"--ipset-ip={ips}", "--payload=all",
                       "--ipset-exclude=%LISTS%/ipset-exclude.txt", "--ipset-exclude=%LISTS%/ipset-exclude-user.txt"]
        if group in ORDER and not syn_candidate(candidate):
            for earlier in ORDER[:ORDER.index(group)]:
                if earlier in state["groups"] and state["groups"][earlier]["domains"]:
                    options.append(f"--hostlist-exclude={prefix}-{earlier}.txt")
        options.extend(generated_options(candidate, filters[-1].split("=", 1)[1])[1:])
        sections.extend((" ".join(options), "--new"))
    if voice:
        sections.extend(("# UDP Discord: базовое правило Flowseal", DISCORD_VOICE, "--new"))
    return "\n".join(lines + sections[:-1] + fallback_config(state, prefix)) + "\n"


class Runtime:
    def __init__(self, state_dir, run_dir):
        self.state_dir = state_dir
        self.run_dir = run_dir
        self.cancel = None
        self.stopped = False
        self.work = None
        self.media = {}
        self.quic = False
        self.qlogs = None
        self.chromium = None
        self.attachments = {}
        self.external_control = None
        self.quic_reference = None
        self.namespace = None
        self.parent_runtime = None

    def check_cancel(self):
        if self.parent_runtime is not None:
            self.parent_runtime.check_cancel()
        if self.stopped or (self.cancel is not None and self.cancel.exists()):
            raise Interrupted("Подбор остановлен. Продолжите с последней сохранённой проверки.")

    def execute(self, argv, *, request=None, timeout=40, probe=False):
        if probe:
            self.check_cancel()
        env = {"PATH": os.defpath + ":/usr/sbin:/sbin", "HOME": str(self.work / "client") if probe else "/root",
               "LANG": "C.UTF-8", "ZAPRET_STATE": str(self.state_dir), "ZAPRET_RUN": str(self.run_dir)}
        if not probe:
            for name in ("ZAPRET_NO_SYSTEMD", "ZAPRET_FW", "ZAPRET_NFQWS_EXTRA", "ZAPRET_QNUM",
                         "ZAPRET_PKT_OUT_TCP", "ZAPRET_PKT_IN_TCP", "ZAPRET_PKT_OUT_UDP", "ZAPRET_PKT_IN_UDP"):
                if name in os.environ:
                    env[name] = os.environ[name]
        if self.namespace:
            argv = ["ip", "netns", "exec", self.namespace, *argv]
            env["ZAPRET_NO_SYSTEMD"] = "1"
        with subprocess.Popen(argv, stdin=subprocess.PIPE if request is not None else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              start_new_session=True, cwd=self.work if probe else HOME,
                              env=env) as process:
            deadline = time.monotonic() + timeout
            pending = json.dumps(request) if request is not None else None
            try:
                while True:
                    if probe:
                        self.check_cancel()
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(argv, timeout)
                    try:
                        out, errors = process.communicate(input=pending, timeout=min(0.25, remaining))
                        return process.returncode, out, errors
                    except subprocess.TimeoutExpired:
                        pending = None
            finally:
                if probe or process.poll() is None:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                    process.communicate()

    def engine(self, action, *args):
        rc, out, err = self.execute(["bash", HOME / "lib/builder-engine.sh", action, *args], timeout=45)
        if rc:
            raise BuildError((err or out).strip() or f"Ошибка движка на этапе {action}.")
        return out

    def as_client(self, *argv, request=None, timeout=40):
        user = pwd.getpwnam("nobody")
        return self.execute(["setpriv", f"--reuid={user.pw_uid}", f"--regid={user.pw_gid}",
                             "--clear-groups", "--no-new-privs", "--", *argv],
                            request=request, timeout=timeout, probe=True)

    def worker(self, action, *, timeout=40, **payload):
        rc, out, _ = self.as_client(sys.executable, "-I", HOME / "lib/builder_probe.py",
                                    request=dict(action=action, work=str(self.work), **payload), timeout=timeout)
        if rc:
            raise BuildError("Процесс сетевой диагностики завершился с ошибкой.")
        return json.loads(out)

    def probe(self, endpoint, action="probe"):
        self.check_cancel()
        fields = {}
        host, address, path, kind = endpoint
        qlog = None
        if kind in {"media", "quic"}:
            media = self.media.get(path)
            if media:
                expires = parse_qs(urlsplit(media["url"]).query).get("expire", [""])[0]
                if expires.isdecimal() and int(expires) <= time.time():
                    raise MediaExpired("Срок действия прямой медиассылки истёк.")
            if not media or urlsplit(media["url"]).hostname != host:
                return {"ok": False, "error": "media_endpoint_changed"}
            fields["media"] = media
        if kind == "attachment":
            if path not in self.attachments:
                return {"ok": False, "error": "attachment_unavailable"}
            fields["attachment"] = self.attachments[path]
        if kind == "quic" and action == "probe" and self.qlogs is not None:
            qlog = self.work / "client" / f"{uuid.uuid4().hex}.qlog.gz"
            fields["qlog"] = str(qlog)
        if kind not in {"quic", "reference-quic"}:
            self.engine("reset", address)
        try:
            result = self.worker(action, endpoint=endpoint, **fields)
            connection = result.pop("socket", {})
            if connection.get("src") and connection.get("port"):
                port = 80 if kind in {"http", "http-case"} else 443
                self.engine("forget-flow", "udp" if kind in {"quic", "reference-quic"} else "tcp", connection["src"],
                            address, str(connection["port"]), str(port))
            return result
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "timeout"}
        finally:
            if qlog is not None:
                self.store_artifact(qlog, self.qlogs)

    def store_artifact(self, path, directory):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return
        with os.fdopen(fd, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if stat.S_ISREG(metadata.st_mode) and metadata.st_size <= 16 * 1024 * 1024:
                (directory / path.name).write_bytes(stream.read(16 * 1024 * 1024))
        path.unlink(missing_ok=True)

    def youtube_targets(self, session, reuse=True):
        cache = self.state_dir / "builder/media.json"
        discovery = {}
        if reuse:
            try:
                saved = json.loads(cache.read_text(encoding="utf-8"))
                if saved.get("session") == session and saved.get("expires", 0) > time.time() + MIN_MEDIA_LIFETIME:
                    discovery = saved["discovery"]
            except (FileNotFoundError, KeyError, ValueError):
                pass
        if not discovery:
            try:
                discovery = self.worker("media", timeout=440, videos=VIDEOS, ytdlp_dir=str(self.state_dir / "yt-dlp"))
            except subprocess.TimeoutExpired:
                return {"youtube": [], QUIC_PHASE: []}
            expiries = [parse_qs(urlsplit(info["url"]).query).get("expire", ["0"])[0]
                        for info in discovery.get("media", [])]
            expiries = [int(value) for value in expiries if value.isdecimal()]
            if expiries and min(expiries) > time.time() + MIN_MEDIA_LIFETIME:
                atomic_write(cache, json.dumps({"session": session, "expires": min(expiries),
                                                "discovery": discovery}), mode=0o600)
        self.media = {}
        for entry in discovery.get("media", []):
            expiry = parse_qs(urlsplit(entry["url"]).query).get("expire", [""])[0]
            if not expiry.isdecimal() or int(expiry) > time.time():
                self.media[entry["id"]] = entry
        self.quic = discovery.get("quic", False)
        hosts = [(urlsplit(info["url"]).hostname, video) for video, info in self.media.items()]
        return {"youtube": [(host, video, "media") for host, video in hosts],
                QUIC_PHASE: [(host, video, "quic") for host, video in hosts] if self.quic else []}

    def load_attachments(self):
        source = self.state_dir / "discord-attachments.txt"
        if source.is_file():
            try:
                candidates = source.read_text(encoding="utf-8").splitlines()
            except (UnicodeError, OSError):
                return []
            for link in candidates:
                try:
                    parsed = urlsplit(link.strip())
                except ValueError:
                    continue
                if (parsed.scheme != "https" or parsed.netloc not in {"cdn.discordapp.com", "media.discordapp.net"}
                        or not parsed.path.startswith("/attachments/") or parsed.fragment):
                    continue
                expiry = parse_qs(parsed.query).get("ex", [""])[0]
                if not re.fullmatch(r"[0-9a-fA-F]{1,16}", expiry) or int(expiry, 16) <= time.time():
                    continue
                key = hashlib.sha256(parsed.path.encode()).hexdigest()[:16]
                self.attachments[key] = parsed.geturl()
        return [(urlsplit(link).hostname, key, "attachment") for key, link in self.attachments.items()]

    def prepare_control(self):
        host, path, kind = REFERENCE
        addresses = self.worker("resolve", hosts=[host]).get(host, [])
        for address in addresses[:MAX_IPS_PER_HOST]:
            endpoint = (host, address, path, kind)
            data = self.probe(endpoint)
            if data.get("ok"):
                self.external_control = (endpoint, data)
                break
        if self.quic:
            for address in addresses[:MAX_IPS_PER_HOST]:
                data = self.probe((host, address, path, "reference-quic"))
                if data.get("ok"):
                    self.quic_reference = data
                    break

    def control(self):
        if self.external_control is None:
            return None
        host, address, _, _ = self.external_control[0]
        return self.probe((host, address, "/__down?bytes=16384", "control"))

    def wait(self, seconds):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            self.check_cancel()
            time.sleep(min(0.25, max(0, until - time.monotonic())))

    def browser_prepare(self):
        cache = self.state_dir / "chromium"
        cache.mkdir(mode=0o700, exist_ok=True)
        user = pwd.getpwnam("nobody")
        os.chown(cache, user.pw_uid, user.pw_gid, follow_symlinks=False)
        try:
            info = self.worker("browser_prepare", cache=str(cache), timeout=240)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "Истекло время получения Chromium."}
        self.chromium = info.get("binary")
        return dict(info, ok=bool(self.chromium))

    def browser(self, video, mode, log_dir):
        filename = f"chromium-{mode}-{uuid.uuid4().hex}.net-log.json.gz"
        path = self.work / "client" / filename
        try:
            result = self.worker("browser_probe", binary=self.chromium, mode=mode, video=video,
                                 artifact=str(path), timeout=90)
            result["netlog"] = filename if path.is_file() else None
            return result
        except subprocess.TimeoutExpired:
            return {"ok": False, "mode": mode, "error": "Истекло время прогона Chromium."}
        finally:
            self.store_artifact(path, log_dir)

    def check(self):
        for utility in ("setpriv", "curl", "ip"):
            if shutil.which(utility) is None:
                raise BuildError(f"Не найдена утилита {utility}.")
        pwd.getpwnam("nobody")
        self.engine("check")

    def targets(self, names):
        output = ""
        if "dpi" in names:
            rc, output, _ = self.as_client("curl", "-qfsS", "--max-time", "15", SUITE, timeout=20)
            if rc:
                raise BuildError("Не удалось загрузить список серверов теста 16–20 КБ.")
        lists = HOME / "lists"
        google = domain_list(lists / "list-google.txt")
        general = domain_list(lists / "list-general.txt") | domain_list(lists / "list-general-user.txt")
        discord = {host for host in general | google if "discord" in host or covers("dis.gd", host)}
        excluded = domain_list(lists / "list-exclude.txt") | domain_list(lists / "list-exclude-user.txt")
        sources = {
            "youtube": [("www.youtube.com", "/", "https"),
                        ("www.youtube.com", "/oembed?url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3Daqz-KE-bpKQ", "https"),
                        ("i.ytimg.com", "/vi/aqz-KE-bpKQ/hqdefault.jpg", "https")],
            "discord": [("discord.com", "/app", "https"), ("cdn.discordapp.com", "/embed/avatars/0.png", "https"),
                        ("gateway.discord.gg", "/?v=10&encoding=json", "ws"),
                        ("discord.com", "/api/v10/gateway", "https")],
            "dpi": [(host, "/", "dpi") for host in suite_hosts(output)] if output else [],
            "user": [(host.removeprefix("^"), "/", "https") for host in sorted(general - discord)
                     if not any(covers(parent, host.removeprefix("^")) for parent in google)],
        }
        domains = distinct_hosts({
            "youtube": (google - discord) | {"youtube.com", "ytimg.com", "googlevideo.com"},
            "discord": discord | {"discord.com", "discord.gg", "discordapp.com", "discordapp.net"},
            "dpi": {host for host, _, _ in sources["dpi"]},
            "user": general,
        })
        result = {}
        for group in names:
            eligible = [item for item in sources[group]
                        if any(covers(parent, item[0]) for parent in domains[group])
                        and not any(covers(parent, item[0]) for parent in excluded)]
            if group == "user" and len(eligible) > USER_SAMPLE:
                eligible = sorted(random.Random(0).sample(eligible, USER_SAMPLE))
            result[group] = {"domains": sorted(domains[group]), "sites": eligible, "baseline": [],
                             "endpoints": [], "tried": [], "rejected": [], "selected": None, "status": "pending"}
        return result


def suite_hosts(raw):
    def visit(data):
        if isinstance(data, dict):
            host = data.get("host")
            if isinstance(host, str) and HOST_RE.fullmatch(host):
                yield host
            for value in data.values():
                yield from visit(value)
        elif isinstance(data, list):
            for value in data:
                yield from visit(value)
    hosts = sorted(set(visit(json.loads(raw))) - domain_list(DPI_EXCLUSIONS))
    if not hosts:
        raise BuildError("В списке теста 16–20 КБ нет серверов.")
    return hosts


class Builder:
    def __init__(self, runtime, file, reports, workers=1):
        self.runtime = runtime
        self.file = file
        self.reports = reports
        self.state = None
        self.control_ready = False
        self.last_regression = None
        self.candidate_workers = workers

    @property
    def report(self):
        return self.reports / self.state["id"]

    @property
    def candidate_dir(self):
        return self.report / self.state.get("candidate_dir", "candidates")

    @property
    def profiles(self):
        return Profiles(HOME, getattr(self.runtime, "state_dir", self.file.parent))

    def load(self):
        try:
            self.state = json.loads(self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise BuildError("Сохранённой сессии подбора нет.") from None
        if self.state.get("version") != CATALOG_VERSION:
            raise BuildError("Версия сохранённой сессии отличается. Запустите новый подбор.")

    def recheck_outdated_results(self, *, reconsider_selected=False):
        if self.state.get("probe_revision") == PROBE_REVISION:
            return
        for group, data in self.state["groups"].items():
            reevaluate = reconsider_selected and data["status"] == "selected"
            has_previous_trials = data["status"] in {"search", "exhausted"} and (data["tried"] or data.get("exhaustive"))
            if not (reevaluate or has_previous_trials):
                continue
            data.update(status="search", selected=None, tried=[], retests={})
            data.pop("exhaustive", None)
            data.pop("selection_metrics", None)
            self.say("recheck", group=group, reason="Обновлено сравнение доступности, замираний и скорости.")
        self.state.update(probe_revision=PROBE_REVISION, candidate_dir=f"candidates-recheck-{PROBE_REVISION}")
        self.candidate_dir.mkdir(exist_ok=True)
        self.save()

    def save(self):
        atomic_write(self.file, json.dumps(self.state, ensure_ascii=False, indent=2) + "\n")

    def say(self, kind, **fields):
        event = dict(event=kind, time=datetime.datetime.now(datetime.timezone.utc).isoformat(), **fields)
        text = json.dumps(event, ensure_ascii=False)
        with (self.report / "events.jsonl").open("a", encoding="utf-8") as log:
            log.write(text + "\n")
        try:
            print(f"@{kind} {text}", flush=True)
        except BrokenPipeError:
            self.runtime.stopped = True

    def new(self, names):
        nonce = uuid.uuid4().hex[:12]
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.state = {"version": CATALOG_VERSION, "probe_revision": PROBE_REVISION, "id": f"{stamp}-{nonce}", "status": "running",
                      "groups": self.runtime.targets(names), "restore": None,
                      "output": None, "previous": None, "publishing": None}
        self.report.mkdir(mode=0o755, parents=True)
        (self.report / "candidates").mkdir(mode=0o755)
        self.save()
        for old in sorted((path for path in self.reports.iterdir() if path.is_dir()
                           and re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{12}", path.name)), reverse=True)[5:]:
            shutil.rmtree(old)

    def selected(self):
        return {group: data["selected"] for group, data in self.state["groups"].items() if data["selected"]}

    def trial(self, selected, debug=False, runtime=None):
        runtime = runtime or self.runtime
        runtime.check_cancel()
        if not selected and not preset_filters(self.state):
            runtime.engine("pause")
            return
        work = runtime.work
        for group, data in self.state["groups"].items():
            atomic_write(work / f"auto-{group}.txt", "\n".join(profile_domains(data)) + "\n")
        config = work / "trial.conf"
        atomic_write(config, render_profile(self.state, selected, "%PROFILE%/auto"))
        runtime.engine("trial-debug" if debug else "trial", config)

    def checked_probe(self, data, endpoint, sample=None, *, isolated=None, baseline=None):
        runtime = self.runtime if isolated is None else isolated
        if sample is None:
            sample = runtime.probe(endpoint)
        transient = sample.get("code") == 429 or sample.get("exit") in (7, 28, 35, 55, 56) or sample.get("error") == "timeout"
        if sample.get("ok") or not transient or not self.control_ready:
            return sample
        control = runtime.control()
        waits = 0
        while control is not None and not control.get("ok"):
            waits += 1
            self.say("cooldown", seconds=COOLDOWN, **probe_event(endpoint, {}))
            runtime.wait(COOLDOWN)
            control = runtime.control()
        if waits:
            self.say("control_restored", **probe_event(endpoint, {}))
            sample = dict(runtime.probe(endpoint), network_waits=waits)
            if isolated is None:
                data["control_failures"] = data.get("control_failures", 0) + waits
        if endpoint[3] == "dpi" and control and control.get("ok") and dpi_no_data(sample) and dpi_no_data(baseline or {}):
            sample = dict(sample, repeated_no_data=True)
        return sample

    def baseline_map(self, group, step, jobs, function, *, address_independent=False, describe=None):
        """Run independent jobs in waves. Emit progress even when a wave times out."""
        if not jobs:
            return []
        indexed = list(enumerate(jobs))
        answers = [None] * len(jobs)
        completed = 0
        self.say("diagnostic", group=group, step=step, completed=0, total=len(jobs))
        with ThreadPoolExecutor(max_workers=BASELINE_WORKERS) as pool:
            while indexed:
                wave, remaining, addresses = [], [], set()
                for entry in indexed:
                    key = entry[1][1] if address_independent else entry[0]
                    if len(wave) < BASELINE_WORKERS and key not in addresses:
                        wave.append(entry)
                        addresses.add(key)
                    else:
                        remaining.append(entry)
                futures = {pool.submit(function, job): index for index, job in wave}
                for future in as_completed(futures):
                    index = futures[future]
                    answer = answers[index] = future.result()
                    completed += 1
                    details = describe(jobs[index], answer) if describe else {}
                    self.say("diagnostic", group=group, step=step, completed=completed, total=len(jobs), **details)
                indexed = remaining
        return answers

    def diagnostic_details(self, endpoint, metric):
        kind = endpoint[3]
        if kind == "quic":
            return {"initial": self.runtime.probe(endpoint, action="quic_initial")}
        if not metric.get("ok") and metric.get("connect", 0):
            return {"tls": self.runtime.probe(endpoint, action="tls")}
        return {}

    def baseline_probe(self, endpoint):
        metric = self.runtime.probe(endpoint)
        return metric, self.diagnostic_details(endpoint, metric)

    def baseline_evidence(self, group, data, endpoint, measured=None):
        sample, details = measured if measured is not None else (None, {})
        if sample is None:
            self.say("probe", group=group, action="start", **probe_event(endpoint, {}))
        metric = self.checked_probe(data, endpoint, sample)
        if metric is not sample:
            details = self.diagnostic_details(endpoint, metric)
        evidence = {"endpoint": endpoint, "metric": metric, **details}
        kind = endpoint[3]
        if kind == "dpi" and (problem := metric_problem(metric, {}, kind)):
            evidence["diagnosis"] = {
                "target_response": "Ответ сервера не позволяет оценить замирание.",
                "target_timeout": "Передача не началась. Замирание не подтверждено.",
                "freeze": "Передача замирает после 16–20 КиБ.",
            }.get(problem, "Не удалось выполнить замер.")
        elif kind != "quic" and metric.get("exit") in (7, 28) and not metric.get("connect"):
            evidence["diagnosis"] = "TCP 443 недоступен при этой проверке."
        if metric is not sample or evidence.get("diagnosis"):
            self.say("probe", group=group, action="result",
                     **probe_event(endpoint, metric, diagnosis=evidence.get("diagnosis"), **details))
        return evidence

    def baseline(self, group, data):
        if data["status"] != "pending":
            return
        data["baseline"] = []
        data["endpoints"] = []
        self.say("stage", group=group, name="baseline")
        hosts = list(dict.fromkeys(site[0] for site in data["sites"]))
        addresses = self.runtime.worker("resolve", hosts=hosts) if hosts else {}
        providers_by_host = self.baseline_map(group, "dns", hosts, lambda host:
                                              self.runtime.worker("doh", hosts=[host]).get(host, {}),
                                              describe=lambda host, providers: {
                                                  "host": host, "system": addresses.get(host, []), "doh": providers})
        dns = {}
        for host, providers in zip(hosts, providers_by_host):
            system = addresses.get(host, [])
            agreed = set(providers.get("cloudflare", [])) & set(providers.get("google", []))
            # Positive answers may differ legitimately on CDNs.
            use_doh = bool(agreed and (not system or all(not ipaddress.ip_address(ip).is_global for ip in system)))
            if use_doh:
                addresses[host] = sorted(agreed)
                self.say("dns_choice", group=group, host=host, addresses=addresses[host])
            dns[host] = {"system": system, "doh": providers, "using_doh": use_doh}
        data["dns"] = dns

        def endpoints_for(site, pool):
            host, path, kind = site
            return [[host, str(ipaddress.ip_address(ip)), path, kind] for ip in pool[:MAX_IPS_PER_HOST]]

        # Bulk requests are speed references. Keep them off the parallel lane
        # so concurrent downloads do not change the final comparison threshold.
        sites = [(site, endpoints_for(site, addresses.get(site[0], []))) for site in data["sites"]]
        light = [endpoint for _, endpoints in sites for endpoint in endpoints
                 if endpoint[3] not in {"media", "quic", "attachment", "discord-gif"}]
        light_samples = dict(zip(map(tuple, light), self.baseline_map(group, "connection", light,
                                                                self.baseline_probe, address_independent=True,
                                                                describe=lambda endpoint, result:
                                                                probe_event(endpoint, result[0], **result[1]))))
        for position, (site, endpoints) in enumerate(sites, 1):
            host = site[0]
            self.say("diagnostic", group=group, step="evidence", completed=position - 1, total=len(sites), host=host)
            measurements = [self.baseline_evidence(group, data, endpoint, light_samples.get(tuple(endpoint)))
                            for endpoint in endpoints]
            providers = dns[host]["doh"]
            agreed = set(providers.get("cloudflare", [])) & set(providers.get("google", []))
            if agreed and not (agreed & set(addresses.get(host, []))) and not any(item["metric"].get("ok") for item in measurements):
                alternatives = [self.baseline_evidence(group, data, endpoint)
                                for endpoint in endpoints_for(site, sorted(agreed))]
                if any(item["metric"].get("ok") for item in alternatives):
                    dns[host]["local_failures"] = measurements
                    dns[host]["using_doh"] = True
                    measurements = alternatives
                    self.say("dns_choice", group=group, host=host, addresses=sorted(agreed))
            data["endpoints"].extend(item["endpoint"] for item in measurements)
            data["baseline"].extend(measurements)
        if sites:
            self.say("diagnostic", group=group, step="evidence", completed=len(sites), total=len(sites))
        tested = {item["endpoint"][0] for item in data["baseline"]}
        data["missing_targets"] = sorted(set(hosts) - tested)
        if not tested:
            data["status"] = "incomplete"
        elif all(entry["metric"].get("ok") for entry in data["baseline"]):
            data["status"] = "healthy"
        else:
            data["status"] = "search"
            data["queue"] = catalog(data["baseline"], group)
        if group == QUIC_PHASE and self.runtime.quic_reference:
            data["external_reference"] = self.runtime.quic_reference
        elif group != QUIC_PHASE and self.control_ready and self.runtime.external_control:
            data["external_reference"] = self.runtime.external_control[1]
        self.say("baseline_result", group=group, status=data["status"],
                 passed=sum(bool(item["metric"].get("ok")) for item in data["baseline"]), total=len(data["baseline"]))
        self.save()

    def discover_http(self):
        groups = self.state["groups"]
        if "user" not in groups or self.state.get("http_checked"):
            return
        user = groups["user"]
        def check(endpoint):
            host, address, path, _ = endpoint
            normal = [host, address, path, "http"]
            alternate = [host, address, path, "http-case"]
            sample = self.runtime.probe(normal)
            if sample.get("ok") or sample.get("code") in {301, 302, 308}:
                return None
            reference = self.runtime.probe(alternate)
            if not reference.get("ok") or self.runtime.probe(normal).get("ok"):
                return None
            return {"endpoint": normal, "metric": sample, "http-case": reference}

        evidence = [item for item in self.baseline_map("user", "http", user["endpoints"], check,
                                                       address_independent=True, describe=lambda endpoint, result: {
                                                           **probe_event((*endpoint[:3], "http"), {}),
                                                           "confirmed": result is not None,
                                                       }) if item is not None]
        endpoints = [item["endpoint"] for item in evidence]
        if endpoints:
            groups[HTTP_PHASE] = {"domains": sorted({item[0] for item in endpoints}), "sites": [],
                                  "endpoints": endpoints, "baseline": evidence, "queue": catalog(evidence, HTTP_PHASE),
                                  "status": "search", "selected": None, "tried": [], "rejected": []}
        self.state["http_checked"] = True
        self.save()

    def validate(self, data, count, min_ips, *, keep_going=False, isolated=None, allow_unassessable=False):
        evidence = data["baseline"]
        sites = {}
        for item in evidence:
            endpoint = item["endpoint"]
            host, _, path, kind = endpoint
            sites.setdefault((host, path, kind), []).append(endpoint)
        all_probes = [endpoint for batch in zip_longest(*sites.values()) for endpoint in batch if endpoint is not None]
        by_address = {}
        for endpoint in all_probes:
            by_address.setdefault(endpoint[1], endpoint)
        if len(by_address) < max(1, min_ips):
            return False, []
        probes = list(by_address.values())[:min_ips]
        if count == QUICK and min_ips == 2:
            used = {(item[0], item[2], item[3]) for item in probes}
            sampled_ips = {item[1] for item in probes}
            alternative = next((item for item in all_probes if item[1] in sampled_ips
                                and (item[0], item[2], item[3]) not in used), None)
            if alternative is not None:
                probes.append(alternative)
        else:
            probes += [item for item in all_probes if item not in probes]
        # Isolated workers share the uplink, so timing thresholds are applied
        # only when confirming the profile on the main connection.
        reference_evidence = data.get("reference_baseline", evidence) if isolated is None else []
        refs = {tuple(entry["endpoint"]): entry["metric"] for entry in reference_evidence if entry["metric"].get("ok")}
        controls = {}
        for kind in {entry["endpoint"][3] for entry in evidence}:
            comparable = [entry["metric"] for entry in reference_evidence
                          if entry["endpoint"][3] == kind and entry["metric"].get("ok")]
            controls[kind] = {field: statistics.median(metric[field] for metric in comparable if field in metric)
                              for field in ("handshake", "ttfb", "speed", "bytes")
                              if any(field in metric for metric in comparable)}
        measurements = []
        baseline = {tuple(item["endpoint"]): item["metric"] for item in evidence}
        for endpoint in (probes * (1 + count // len(probes)))[:count]:
            sample = self.checked_probe(data, endpoint, isolated=isolated, baseline=baseline[tuple(endpoint)])
            reference = refs.get(tuple(endpoint), controls.get(endpoint[3], {}))
            if isolated is None and not reference and endpoint[3] == "http":
                reference = next((item.get("http-case", {}) for item in evidence if item["endpoint"] == endpoint), {})
            if isolated is None and not reference and endpoint[3] != "ws":
                reference = data.get("external_reference", {})
            problem = metric_problem(sample, reference, endpoint[3])
            measurements.append(dict(endpoint=endpoint, criterion=problem, **sample))
            if problem and not keep_going:
                return False, measurements
        measured = [sample for sample in measurements
                    if not (allow_unassessable and sample["criterion"] in DPI_UNASSESSABLE)]
        return bool(measured) and not any(sample["criterion"] for sample in measured), measurements

    def integration(self, selected, log_name=None):
        self.trial(selected, debug=bool(log_name))
        results = {}
        self.last_regression = None
        for name, data in self.state["groups"].items():
            if name not in selected and data["status"] not in {"healthy", "grafted"}:
                covered = data.get("preset_filters", {})
                if not covered:
                    continue
                data = target_subset(data, covered)
            addresses = len({endpoint[1] for endpoint in data["endpoints"]})
            minimum = min(3, addresses) if name in selected else 1
            ok, measurements = self.validate(
                data, max(STABLE, len(data["endpoints"])), minimum, keep_going=True,
                allow_unassessable=name == "dpi",
            )
            self.state["groups"][name]["unassessed"] = sorted({
                (sample["endpoint"][0], sample["criterion"]) for sample in measurements
                if sample["criterion"] in DPI_UNASSESSABLE
            })
            results[name] = {"ok": ok, "measurements": measurements}
            if not ok and self.last_regression is None:
                self.last_regression = name
        if log_name and (selected or preset_filters(self.state)):
            engine_log = self.runtime.run_dir / "nfqws2.log"
            if engine_log.is_file():
                with engine_log.open(encoding="utf-8", errors="replace") as stream:
                    atomic_write(self.report / f"{log_name}.nfqws2.log", stream.read(16 * 1024 * 1024), mode=0o600)
        if log_name:
            atomic_write(self.report / f"{log_name}.json", json.dumps(results, ensure_ascii=False, indent=2) + "\n")
        return all(item["ok"] for item in results.values())

    def check_browser(self, name, modes=BROWSER_MODES, runs=BROWSER_RUNS):
        if "youtube" not in self.state["groups"]:
            return True
        if not self.state.get("browser_setup", {}).get("ok"):
            return False
        self.say("stage", group="youtube", name="browser")
        archive = self.report / "chromium"
        archive.mkdir(exist_ok=True)
        results = []
        for mode in modes:
            for attempt in range(runs):
                self.runtime.check_cancel()
                result = self.runtime.browser(VIDEOS[0], mode, archive)
                results.append(result)
                self.say("browser", mode=mode, attempt=attempt + 1, ok=result.get("ok", False))
                atomic_write(archive / f"{name}.json", json.dumps(results, ensure_ascii=False, indent=2))
                if not result.get("ok"):
                    return False
        return True

    def try_presets(self):
        groups = self.state["groups"]
        if self.state.get("presets_done"):
            return False
        paths = preset_paths(HOME)
        if not paths or not any(data["endpoints"] for data in groups.values()):
            self.state["presets_done"] = True
            return False
        self.say("stage", name="presets")
        # A site is one hostname within a protocol phase. Every path and address
        # for it must pass before it can supply a domain rule.
        targets = {group: {host: target_subset(data, {host}) for host in sorted({item[0] for item in data["endpoints"]})}
                   for group, data in groups.items()}
        failed_hosts = {group: {item["endpoint"][0] for item in data["baseline"] if not item["metric"].get("ok")}
                        for group, data in groups.items() if data["status"] == "search"}
        candidates = {}
        self.state["preset_trials"] = []
        for path in paths:
            self.runtime.check_cancel()
            name = path.stem
            self.say("preset", name=name)
            outcomes = {}
            try:
                self.runtime.engine("trial", path)
            except Interrupted:
                raise
            except BuildError:
                self.runtime.engine("pause")
                self.say("preset_result", name=name, status="engine_error")
                continue
            prepared = ReadyStrategy(path, domain_list, covers)
            for group, sites in targets.items():
                outcomes[group] = {}
                for host, data in sites.items():
                    passed, metrics = self.validate(data, len(data["endpoints"]), 1, keep_going=True)
                    outcomes[group][host] = passed
                    if passed and host in failed_hosts.get(group, ()):
                        rule = prepared.scope(host, data["endpoints"][0][3])
                        if rule:
                            candidates.setdefault((group, host), {})[name] = {
                                "args": [], "stability": metrics, "rule": dict(rule, host=host, source=name)}
                    if passed:
                        family = protocol_family(data["endpoints"][0][3])
                        scope = prepared.scope(host, family)
                        if scope:
                            sections = [[word for word in rule.split()
                                         if option(word) in {"--payload", "--lua-desync", "--in-range", "--out-range"}]
                                        for rule in scope["sections"]]
                            self.record_fallback(family, sections, scope["blobs"], name)
                self.say("preset_target", name=name, group=group, passed=sum(outcomes[group].values()),
                         total=len(outcomes[group]), failed=[host for host, ok in outcomes[group].items() if not ok])
            self.state["preset_trials"].append({"name": name, "results": outcomes})
            all_pass = all(sites and all(sites.values()) and not groups[group].get("required_missing")
                           and not groups[group].get("missing_targets")
                           and groups[group]["status"] != "incomplete" and reference_ready(group, groups[group])
                           for group, sites in outcomes.items())
            if all_pass and name not in self.state.get("dismissed_presets", []):
                if self.verify_preset() and self.check_browser("preset"):
                    self.state.update(status="preset_ready", offered_preset=name,
                                      offered_digest=hashlib.sha256(path.read_bytes()).hexdigest(),
                                      browser_verified=True if "youtube" in groups else None)
                    self.say("preset_result", name=name, status="ready")
                    return True
            self.save()

        self.assemble_presets(candidates, failed_hosts)
        self.state["presets_done"] = True
        self.save()
        return False

    def verify_preset(self):
        for cycle in range(1, FINAL_CYCLES + 1):
            results = {}
            for group, data in self.state["groups"].items():
                passed, metrics = self.validate(data, max(STABLE, len(data["endpoints"])), 1, keep_going=True)
                results[group] = {"ok": passed, "measurements": metrics}
            atomic_write(self.report / f"final-{cycle}.json", json.dumps(results, ensure_ascii=False))
            if not all(item["ok"] for item in results.values()):
                return False
        return True

    def assemble_presets(self, candidates, failed_hosts):
        groups = self.state["groups"]
        choices = {}
        for target, results in candidates.items():
            numbered = dict(enumerate(results.values()))
            order, _ = rank_candidates(numbered)
            choices[target] = iter([numbered[index]["rule"] for index in order])
        pending = set(choices)
        while pending:
            for group, host in sorted(pending):
                current = groups[group].setdefault("preset_filters", {})
                rule = next(choices[group, host], None)
                if rule:
                    current[host] = rule
                else:
                    current.pop(host, None)
            try:
                self.trial(self.selected())
            except Interrupted:
                raise
            except BuildError:
                for data in groups.values():
                    data.pop("preset_filters", None)
                break
            pending = set()
            for group, data in groups.items():
                for host, rule in data.get("preset_filters", {}).items():
                    site = target_subset(data, {host})
                    passed, _ = self.validate(site, len(site["endpoints"]), 1)
                    if not passed:
                        pending.add((group, host))
                    self.say("preset_rule", group=group, host=host, name=rule["source"], ok=passed)

        for group, failed in failed_hosts.items():
            data = groups[group]
            accepted = data.get("preset_filters", {})
            if accepted:
                data["preset_direct"] = sorted({item["endpoint"][0] for item in data["baseline"]} - failed)
                if not failed.difference(accepted):
                    data["status"] = "grafted"

    def record_fallback(self, family, sections, blobs, source):
        if not sections:
            return
        transport = "udp" if family == "quic" else "tcp"
        sections = list(dict.fromkeys(" ".join(section) for section in sections))
        key = json.dumps((sections, sorted(blobs)), ensure_ascii=False)
        choices = self.state.setdefault("fallback_pool", {}).setdefault(transport, {})
        rule = choices.setdefault(key, {"sections": [section.split() for section in sections],
                                        "blobs": blobs, "source": source, "families": []})
        if family not in rule["families"]:
            rule["families"].append(family)

    def fallback_trial(self, transport, candidate, targets):
        path = self.runtime.work / "fallback.conf"
        ports = {PROTOCOLS.get(family, ("tcp", 443))[1] for family in targets}
        header = [f'PORTS_{transport.upper()}={",".join(map(str, sorted(ports)))}', *candidate["blobs"]]
        rules = []
        for family, sites in targets.items():
            hosts = sorted({host for _, host, _ in sites})
            whitelist = "--hostlist-domains=" + ",".join("^" + host for host in hosts)
            for section in candidate["sections"]:
                rules.append(fallback_rule(family, section, [whitelist]))
        atomic_write(path, "\n".join(header + ["\n--new\n".join(rules)]) + "\n")
        try:
            self.runtime.engine("trial", path)
        except Interrupted:
            raise
        except BuildError:
            self.runtime.engine("pause")
            return None

        per_host, passed_families, measurements = {}, set(), []
        for family, sites in targets.items():
            for _, host, data in sites:
                passed, metrics = self.validate(data, len(data["endpoints"]), 1)
                per_host[host] = per_host.get(host, True) and passed
                if passed:
                    passed_families.add(family)
                    measurements.extend(metrics)
        return dict(candidate, args=[], stability=measurements, coverage=sum(per_host.values()),
                    passed_families=sorted(passed_families))

    def select_fallback(self):
        pool = self.state.get("fallback_pool", {})
        if not pool or not (self.selected() or preset_filters(self.state)):
            return
        self.state["fallback_rules"] = {}
        self.say("stage", name="ipset_fallback")
        targets = {}
        for group, data in self.state["groups"].items():
            keys = {(item[0], protocol_family(item[3])) for item in data["endpoints"]}
            for host, family in sorted(keys):
                site = target_subset(data, {host})
                site["endpoints"] = [item for item in site["endpoints"] if protocol_family(item[3]) == family]
                site["baseline"] = [item for item in site["baseline"] if protocol_family(item["endpoint"][3]) == family]
                targets.setdefault(family, []).append((group, host, site))
        for transport, candidates in pool.items():
            measured = {}
            for index, candidate in enumerate(candidates.values()):
                self.runtime.check_cancel()
                sites = {family: targets[family] for family in candidate["families"]
                         if family in targets and any(reference_ready(group, data) for group, _, data in targets[family])}
                if not sites:
                    continue
                self.say("fallback_candidate", transport=transport, index=index + 1, total=len(candidates),
                         source=candidate["source"])
                result = self.fallback_trial(transport, candidate, sites)
                if result and result["coverage"]:
                    measured[index] = result
            if measured:
                coverage = max(result["coverage"] for result in measured.values())
                finalists = {index: result for index, result in measured.items() if result["coverage"] == coverage}
                order, _ = rank_candidates(finalists)
                self.state["fallback_rules"][transport] = finalists[order[0]]
                self.say("fallback_winner", transport=transport, source=finalists[order[0]]["source"], passed=coverage)
        self.save()

    def measure(self, group, data, selected, candidate, index, total):
        self.say("candidate", group=group, index=index + 1, total=total, args=list(candidate))
        self.say("progress", group=group, index=index + 1, total=total)
        result = {"index": index, "args": candidate, "ok": False}
        try:
            self.trial(dict(selected, **{group: candidate}))
        except Interrupted:
            raise
        except BuildError as exc:
            result["error"] = str(exc)
            self.runtime.engine("pause")
        else:
            pending = self.candidate_targets(data)
            result["ok"], result["stability"] = self.validate(
                pending, max(STABLE, len(pending["endpoints"])), 1, keep_going=True,
                allow_unassessable=group == "dpi",
            )
        self.report_candidate(group, result)
        return result

    def report_candidate(self, group, result):
        samples = result.get("stability", [])
        failed = next((sample for sample in samples if sample.get("criterion") not in DPI_UNASSESSABLE
                       and sample.get("criterion")), None)
        details = probe_event(failed["endpoint"], failed) if failed is not None else {}
        unassessed = sorted({sample["endpoint"][0] for sample in samples if sample.get("criterion") in DPI_UNASSESSABLE})
        self.say("candidate_result", group=group, index=result["index"] + 1, ok=result["ok"],
                 completed=len(samples), started="stability" in result, unassessed=unassessed, **details)

    def record_candidate_fallback(self, group, result):
        candidate = result["args"]
        if syn_candidate(candidate) or not any(
            sample.get("ok") and not sample.get("criterion") for sample in result.get("stability", [])
        ):
            return
        family = "quic" if group == QUIC_PHASE else "http" if group == HTTP_PHASE else "https"
        payload = PROTOCOLS.get(family, ("tcp", 443, "tls", "tls_client_hello"))[3]
        self.record_fallback(family, [generated_options(candidate, payload)], generated_blobs(candidate, family), LABELS[group])

    def measure_candidate(self, group, data, selected, index):
        result = self.measure(group, data, selected, data["queue"][index], index, len(data["queue"]))
        return self.save_candidate(group, data, index, result)

    def save_candidate(self, group, data, index, result):
        self.record_candidate_fallback(group, result)
        atomic_write(self.candidate_dir / f"{group}-{index + 1:03d}.json",
                     json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        data["tried"].append({"index": index, "ok": result["ok"]})
        self.save()
        return result["ok"]

    def candidate_targets(self, data):
        pending = pending_targets(data)
        evidence = sorted(pending["baseline"], key=lambda item: (
            bool(item["metric"].get("ok")),
            not (item["metric"].get("exit") == 28 or item["metric"].get("error") == "timeout"),
        ))
        return dict(pending, baseline=evidence)

    def measure_isolated(self, lane, group, data, selected, candidate, index):
        result = {"index": index, "args": candidate, "ok": False}
        try:
            self.trial(dict(selected, **{group: candidate}), runtime=lane)
            result["ok"], result["stability"] = self.validate(
                data, len(data["endpoints"]), 1, keep_going=True, isolated=lane,
                allow_unassessable=group == "dpi",
            )
        except (Interrupted, MediaExpired):
            raise
        except (BuildError, OSError, subprocess.TimeoutExpired) as error:
            result["error"] = str(error)
        finally:
            lane.engine("pause")
        return result

    def rolling_trials(self, lanes, candidates, group, data, selected, total, pause_queue=lambda: False):
        self.runtime.engine("pause")
        with ThreadPoolExecutor(max_workers=len(lanes)) as pool:
            free = list(lanes)
            active = {}
            try:
                while True:
                    while free and not pause_queue():
                        entry = next(candidates, None)
                        if entry is None:
                            break
                        index, candidate = entry
                        self.runtime.check_cancel()
                        self.say("candidate", group=group, index=index + 1, total=total, args=list(candidate))
                        self.say("progress", group=group, index=index + 1, total=total)
                        lane = free.pop()
                        active[pool.submit(self.measure_isolated, lane, group, data, selected, candidate, index)] = lane
                    if not active:
                        break
                    completed, _ = wait(active, return_when=FIRST_COMPLETED)
                    for future in completed:
                        free.append(active.pop(future))
                        result = future.result()
                        self.report_candidate(group, result)
                        yield result
            finally:
                for future in active:
                    future.cancel()

    def isolated_targets(self, data):
        targets = self.candidate_targets(data)
        ipv4 = [item for item in targets["baseline"] if ipaddress.ip_address(item["endpoint"][1]).version == 4]
        # A target is a hostname, path and protocol. A target with only an
        # IPv6 address must still be measured on the main connection.
        def target(item):
            host, _, path, kind = item["endpoint"]
            return host, path, kind

        if {target(item) for item in ipv4} != {target(item) for item in targets["baseline"]}:
            return [], targets
        return [item["endpoint"] for item in ipv4], dict(targets, baseline=ipv4,
                                                         endpoints=[item["endpoint"] for item in ipv4])

    def retest(self, group, data, selected, winners):
        pending = pending_targets(data)
        scores = data.setdefault("retests", {})
        indexes = winners[:3]
        for turn in range(STABLE):
            round_indexes = indexes.copy()
            random.Random(f'{self.state["id"]}:{group}:{turn}').shuffle(round_indexes)
            for index in round_indexes:
                results = scores.setdefault(str(index), [])
                if len(results) > turn or False in results:
                    continue
                self.trial(dict(selected, **{group: data["queue"][index]}))
                endpoint = pending["endpoints"][turn % len(pending["endpoints"])]
                refs = [item["metric"] for item in data["baseline"]
                        if item["endpoint"][3] == endpoint[3] and item["metric"].get("ok")]
                reference = refs[0] if refs else data.get("external_reference", {})
                baseline = next((item["metric"] for item in pending["baseline"] if item["endpoint"] == endpoint), {})
                sample = self.checked_probe(data, endpoint, baseline=baseline)
                problem = metric_problem(sample, reference, endpoint[3])
                results.append(problem is None or problem in DPI_UNASSESSABLE)
                self.save()
        return [index for index in winners if False not in scores.get(str(index), [])]

    @contextlib.contextmanager
    def screening_lanes(self, group, samples):
        if self.candidate_workers <= 1:
            yield []
            return
        if not samples:
            self.say("screen", group=group, status="fallback", reason="Не у всех целей есть IPv4-адрес.")
            yield []
            return
        addresses = [endpoint[1] for endpoint in samples]
        if self.control_ready:
            control_address = self.runtime.external_control[0][1]
            if ipaddress.ip_address(control_address).version != 4:
                self.say("screen", group=group, status="fallback", reason="Контрольный сервер доступен только по IPv6.")
                yield []
                return
            addresses.append(control_address)
        self.runtime.engine("pause")
        isolated = IsolatedWorkers(self.runtime, self.candidate_workers,
                                   addresses, atomic_write)
        try:
            try:
                lanes = isolated.open()
            except (IsolationError, ValueError, OSError, subprocess.TimeoutExpired) as error:
                self.say("screen", group=group, status="fallback", reason=str(error))
                lanes = []
            if lanes:
                self.say("screen", group=group, status="ready", workers=len(lanes))
            else:
                isolated.close()
            yield lanes
        finally:
            isolated.close()

    def search_initial_parallel(self, group, data, selected, eligible, tested):
        pending = [(index, data["queue"][index]) for index in eligible if index not in tested]
        if len(pending) < 2 or self.candidate_workers <= 1:
            return False
        samples, targets = self.isolated_targets(data)
        retry = []
        with self.screening_lanes(group, samples) as lanes:
            if not lanes:
                return False
            for result in self.rolling_trials(lanes, iter(pending), group, targets, selected, len(data["queue"])):
                index = result["index"]
                if "error" in result:
                    retry.append(index)
                else:
                    tested[index] = self.save_candidate(group, data, index, result)
        for index in retry:
            tested[index] = self.measure_candidate(group, data, selected, index)
        return True

    def search(self, group, data):
        if data["status"] != "search":
            return
        queue = data["queue"]
        rejected = {tuple(candidate) for candidate in data["rejected"]}
        pending = pending_targets(data)
        if not pending["endpoints"]:
            data["status"] = "incomplete"
            self.save()
            return
        tested = {entry["index"]: entry["ok"] for entry in data["tried"]}
        selected = self.selected()
        # Basic QUIC fragmentation includes a paired drop. Treat fake+fragment as a combination.
        limit = 2 if group == QUIC_PHASE else 1
        finalists = {}
        for extended in (() if "exhaustive" in data else (False, True)):
            self.say("stage", group=group, name="quic" if group == QUIC_PHASE else "tcp")
            eligible = [index for index, candidate in enumerate(queue)
                        if (len(candidate) > limit) == extended and tuple(candidate) not in rejected
                        and (not syn_candidate(candidate) or exclusive_ips(self.state, group))]
            if not self.search_initial_parallel(group, data, selected, eligible, tested):
                for index in eligible:
                    if index not in tested:
                        tested[index] = self.measure_candidate(group, data, selected, index)
            for index in eligible:
                if tested[index]:
                    artifact = self.candidate_dir / f"{group}-{index + 1:03d}.json"
                    finalists[index] = json.loads(artifact.read_text(encoding="utf-8"))
        if finalists:
            winners, quality = rank_candidates(finalists)
            self.say("stage", group=group, name="integration")
            for index in self.retest(group, data, selected, winners):
                if self.qualify(group, data, selected, queue[index], f"{group}-{index + 1:03d}"):
                    data["selection_metrics"] = quality[index]
                    self.save()
                    return
        elif group == "dpi" and tested and not data.get("exhaustive"):
            unassessed = set()
            for index in tested:
                artifact = self.candidate_dir / f"{group}-{index + 1:03d}.json"
                samples = json.loads(artifact.read_text(encoding="utf-8")).get("stability", [])
                if not samples or any(sample.get("criterion") not in DPI_UNASSESSABLE for sample in samples):
                    break
                unassessed.update((sample["endpoint"][0], sample["criterion"]) for sample in samples)
            else:
                data.update(status="incomplete", unassessed=sorted(unassessed))
                self.save()
                return
        if self.exhaustive_search(group, data, selected, rejected):
            return
        data["status"] = "exhausted"
        self.save()

    def qualify(self, group, data, selected, candidate, artifact):
        proposal = dict(selected, **{group: candidate})
        if not self.integration(proposal):
            return False
        if (group in {"youtube", QUIC_PHASE} and not data.get("required_missing")
                and self.state.get("browser_setup", {}).get("ok")):
            mode = "quic" if group == QUIC_PHASE else "tcp"
            if not self.check_browser(artifact, (mode,), runs=1):
                return False
        data["selected"] = candidate
        data["status"] = "selected"
        return True

    def exhaustive_search(self, group, data, selected, rejected):
        self.say("stage", group=group, name="exhaustive")
        checkpoint = data.setdefault("exhaustive", {"cursor": 0, "tested": 0, "order": 2})
        if checkpoint.get("order") != 2:
            checkpoint.update(legacy_cursor=checkpoint["cursor"], cursor=0, order=2)
            self.save()
        legacy_cursor = checkpoint.get("legacy_cursor", 0)
        checked = set()
        if legacy_cursor:
            prior = builder_search_space.exhaustive_candidates(group, data["queue"], legacy_order=True)
            for _, candidate in islice(prior, legacy_cursor):
                self.runtime.check_cancel()
                checked.add(candidate)
        full = builder_search_space.exhaustive_candidates(group, data["queue"], checkpoint["cursor"])
        allow_syn = bool(exclusive_ips(self.state, group))
        finished = set(checkpoint.get("finished", []))
        ready = checkpoint.setdefault("ready", {})
        # A batch may be tested out of order. The cursor advances only once
        # all earlier candidates have been committed, including on resume.
        def record(index):
            finished.add(index)
            while checkpoint["cursor"] in finished:
                finished.remove(checkpoint["cursor"])
                checkpoint["cursor"] += 1
            checkpoint["finished"] = sorted(finished)
            self.save()

        def finish_trial(index, result):
            self.record_candidate_fallback(group, result)
            stable = result.get("stability", [])
            quick = result.get("quick", [])
            quality = (sum(item.get("ok", False) for item in stable),
                       sum(item.get("ok", False) for item in quick),
                       max((item.get("bytes", 0) for item in stable + quick), default=0))
            if tuple(checkpoint.get("quality", [])) < quality:
                checkpoint.update(quality=quality, best=result)
            if result["ok"]:
                ready[str(index)] = result
            checkpoint["tested"] += 1
            record(index)

        def qualify_ready():
            finalists = {int(index): result for index, result in ready.items() if tuple(result["args"]) not in rejected}
            winners, quality = rank_candidates(finalists)
            for index in winners:
                result = finalists[index]
                artifact = f"{group}-full-{index + 1}"
                if self.qualify(group, data, selected, result["args"], artifact):
                    atomic_write(self.candidate_dir / f"{artifact}.json", json.dumps(result, ensure_ascii=False, indent=2) + "\n")
                    data["selection_metrics"] = quality[index]
                    del ready[str(index)]
                    self.save()
                    return True
                del ready[str(index)]
                self.save()
            ready.clear()
            return False

        def eligible_trials(batch):
            for index, candidate in batch:
                self.runtime.check_cancel()
                if index in finished:
                    continue
                if candidate in checked or candidate in rejected or (syn_candidate(candidate) and not allow_syn):
                    record(index)
                else:
                    yield index, candidate

        samples, targets = self.isolated_targets(data) if self.candidate_workers > 1 else ([], None)
        with self.screening_lanes(group, samples) as lanes:
            if lanes:
                checkpoint.pop("batch_end", None)
                pending = eligible_trials(full)
                while True:
                    retry = []
                    had_candidate = bool(ready)

                    def pause_queue():
                        return bool(ready) or len(retry) >= len(lanes)

                    for result in self.rolling_trials(lanes, pending, group, targets, selected, None, pause_queue):
                        had_candidate = True
                        index = result["index"]
                        if "error" in result:
                            retry.append((index, result["args"]))
                        else:
                            finish_trial(index, result)
                    for index, candidate in retry:
                        finish_trial(index, self.measure(group, data, selected, candidate, index, None))
                    if qualify_ready():
                        return True
                    if not had_candidate:
                        return False
            while True:
                self.runtime.check_cancel()
                remaining = checkpoint.get("batch_end", checkpoint["cursor"] + EXHAUSTIVE_COMPARISON) - checkpoint["cursor"]
                batch = list(islice(full, remaining))
                if batch:
                    checkpoint["batch_end"] = batch[-1][0] + 1
                for index, candidate in eligible_trials(batch):
                    finish_trial(index, self.measure(group, data, selected, candidate, index, None))
                if qualify_ready():
                    return True
                checkpoint.pop("batch_end", None)
                self.save()
                if not batch and remaining:
                    break
        return False

    def reject(self, group, quic=False, attached=True):
        phases = (group, QUIC_PHASE) if quic else (group, HTTP_PHASE) if attached and group == "user" else (group,)
        rejected = False
        for phase in phases:
            data = self.state["groups"].get(phase)
            if not data or not (data["selected"] or data.get("preset_filters")):
                continue
            if data["selected"]:
                data["rejected"].append(data["selected"])
            if data.pop("preset_filters", None):
                data.pop("preset_direct", None)
                data.update(tried=[], retests={})
                data.pop("exhaustive", None)
            data["selected"] = None
            data.pop("selection_metrics", None)
            data["status"] = "search"
            rejected = True
        if not rejected:
            raise BuildError("Для этой группы нет выбранного кандидата.")
        self.state["status"] = "running"
        self.save()

    def refresh_dpi_targets(self):
        group = self.state["groups"].get("dpi")
        if group is None:
            return
        excluded = domain_list(DPI_EXCLUSIONS)
        sites = [item for item in group["sites"] if item[0] not in excluded]
        domains = [host for host in group["domains"] if host.removeprefix("^") not in excluded]
        if sites == group["sites"] and domains == group["domains"] and not any(
            endpoint[0] in excluded for endpoint in group["endpoints"]
        ):
            return
        self.state["groups"]["dpi"] = dict(
            sites=sites, domains=domains, baseline=[], endpoints=[], tried=[], rejected=[], selected=None, status="pending"
        )
        self.state.pop("presets_done", None)
        self.save()

    def refresh_attachments(self):
        group = self.state["groups"].get("discord")
        if group is None:
            return
        kinds = {"attachment", "discord-gif"}
        sites = [tuple(item) for item in group["sites"]]
        static = [item for item in sites if item[2] not in kinds]
        gif = [DISCORD_GIF] if any(item[0] == DISCORD_GIF[0] for item in static) else []
        targets = static + gif + self.runtime.load_attachments()
        if sites != targets:
            group["sites"] = targets
            group.update(baseline=[], endpoints=[], tried=[], retests={}, status="pending", selected=None)
            for key in ("preset_filters", "preset_direct", "selection_metrics", "exhaustive"):
                group.pop(key, None)
            self.state.pop("presets_done", None)
        group["required_missing"] = not gif
        self.save()

    def refresh_media(self, prepare_browser=True):
        groups = self.state["groups"]
        if "youtube" not in groups:
            return
        if prepare_browser:
            self.say("stage", group="youtube", name="browser_setup")
            self.state["browser_setup"] = self.runtime.browser_prepare()
        self.say("stage", group="youtube", name="media")
        sites = self.runtime.youtube_targets(self.state["id"], reuse=prepare_browser)
        for name, targets in sites.items():
            if name not in groups:
                groups[name] = {"domains": groups["youtube"]["domains"], "sites": [], "baseline": [],
                                "endpoints": [], "tried": [], "rejected": [], "selected": None, "status": "pending"}
            group = groups[name]
            static = [item for item in group["sites"] if item[2] not in {"media", "quic"}]
            new_sites = [list(item) for item in static + targets]
            if new_sites != [list(item) for item in group["sites"]] or group.get("required_missing") != (not targets):
                group.update(sites=new_sites, required_missing=not targets, baseline=[], endpoints=[],
                             tried=[], retests={}, status="pending", selected=None)
                group.pop("preset_filters", None)
                group.pop("preset_direct", None)
                self.state.pop("presets_done", None)
                if group.get("exhaustive"):
                    group["exhaustive"].pop("best", None)
                    group["exhaustive"].pop("quality", None)
        self.save()

    def published_paths(self, name):
        config = HOME / "strategies" / f"{name}.conf"
        lists = {group: HOME / "lists" / f"{name}-{group}.txt" for group in self.state["groups"]}
        return config, lists

    def restore_interrupted(self):
        snapshot = self.state.get("restore")
        if snapshot:
            self.runtime.engine("restore", *snapshot)
            pending = self.state.get("publishing")
            if pending:
                self.profiles.remove_files(pending)
            self.state.update(restore=None, publishing=None)
            self.save()

    def search_groups(self):
        groups = self.state["groups"]
        for group, data in groups.items():
            self.say("target", group=group, label=LABELS[group])
            self.search(group, data)
            if group == "youtube" and data.get("required_missing") and data["selected"]:
                self.trial(self.selected())
                self.refresh_media(prepare_browser=False)
                if not data.get("required_missing"):
                    self.runtime.engine("pause")
                    for name in ("youtube", QUIC_PHASE):
                        self.baseline(name, groups[name])
                    self.search(group, data)

    def final_checks(self):
        while True:
            selected = self.selected()
            unassessed = {}
            self.say("stage", name="final")
            for cycle in range(1, FINAL_CYCLES + 1):
                if not self.integration(selected, f"final-{cycle}"):
                    break
                for group, data in self.state["groups"].items():
                    unassessed.setdefault(group, set()).update(map(tuple, data.get("unassessed", ())))
            else:
                for group, missing in unassessed.items():
                    self.state["groups"][group]["unassessed"] = sorted(missing)
                return selected
            affected = self.last_regression
            covered = {name for name, data in self.state["groups"].items() if data.get("preset_filters")}
            adjustable = set(selected) | covered
            if affected not in adjustable:
                affected = next((name for name in reversed(PHASE_ORDER) if name in adjustable), None)
            if affected is None:
                raise BuildError("Итоговая проверка выявила сбой без активных кандидатов.")
            self.say("regression", group=affected, failed_group=self.last_regression)
            self.reject(affected, attached=False)
            self.search(affected, self.state["groups"][affected])

    def run(self, defer_save=False):
        try:
            self.runtime.check_cancel()
            self.refresh_dpi_targets()
            self.refresh_media()
            self.refresh_attachments()
            snapshot = self.runtime.engine("snapshot").splitlines()
            if len(snapshot) != 6 or snapshot[2] == "@builder":
                raise BuildError("Не удалось определить исходное состояние движка.")
            self.state["restore"] = snapshot
            self.state["status"] = "running"
            self.state.pop("save_pending", None)
            self.save()
            self.runtime.engine("pause")
            self.runtime.engine("flush-dns")
            self.runtime.prepare_control()
            self.control_ready = self.runtime.external_control is not None
            for group, data in self.state["groups"].items():
                self.say("target", group=group, label=LABELS[group])
                self.baseline(group, data)
            self.discover_http()
            while True:
                try:
                    if self.try_presets():
                        return
                    self.search_groups()
                    self.select_fallback()
                    selected = self.final_checks()
                    break
                except MediaExpired:
                    self.refresh_media(prepare_browser=False)
                    self.runtime.engine("pause")
                    for phase in ("youtube", QUIC_PHASE):
                        if phase in self.state["groups"]:
                            self.baseline(phase, self.state["groups"][phase])
            covered = {group for group, data in self.state["groups"].items() if data.get("preset_filters")}
            has_profile = bool(selected or covered)
            bad = {group for group, data in self.state["groups"].items()
                   if data["status"] not in {"healthy", "selected", "grafted"} or data.get("required_missing")
                   or data.get("missing_targets") or data.get("unassessed")}
            self.state.pop("qualification", None)
            self.runtime.check_cancel()
            browser_ok = False if bad & {"youtube", QUIC_PHASE} else self.check_browser("final")
            self.state["browser_verified"] = browser_ok if "youtube" in self.state["groups"] else None
            if has_profile:
                draft = self.report / "draft.conf"
                for group, data in self.state["groups"].items():
                    atomic_write(self.report / f"auto-{group}.txt", "\n".join(profile_domains(data)) + "\n")
                atomic_write(draft, render_profile(self.state, selected, "%PROFILE%/auto"))
            if bad or not browser_ok:
                self.state["status"] = "partial"
            elif not has_profile:
                self.state["status"] = "healthy"
            elif any(not reference_ready(group, self.state["groups"][group]) for group in set(selected) | covered):
                self.state["status"] = "partial"
                self.state["qualification"] = "Нет успешного базового замера скорости для каждой выбранной группы."
            elif defer_save:
                self.state.update(status="ready", qualified_for_apply=True, save_pending=True)
            else:
                self.publish(snapshot, selected)
            if defer_save and has_profile and self.state["status"] == "partial":
                self.state.update(qualified_for_apply=False, save_pending=True)
        except Interrupted:
            self.state["status"] = "interrupted"
            raise
        except Exception:
            self.state["status"] = "failed"
            raise
        finally:
            try:
                self.restore_interrupted()
            finally:
                self.save()
                self.write_report()

    def save_named(self, title):
        if (not self.state.get("save_pending") or self.state["status"] not in {"ready", "partial"}
                or not (self.selected() or preset_filters(self.state))):
            raise BuildError("Нет нового результата подбора для сохранения.")
        title = self.profiles.available(title)
        apply = self.state.get("qualified_for_apply", False)
        snapshot = self.runtime.engine("snapshot").splitlines()
        if len(snapshot) != 6 or snapshot[2] == "@builder":
            raise BuildError("Не удалось определить исходное состояние движка.")
        self.state["restore"] = snapshot
        self.save()
        try:
            self.publish(snapshot, self.selected(), title=title, apply=apply)
        finally:
            self.restore_interrupted()
        self.write_report()
        return title, apply

    def apply_preset(self):
        if self.state["status"] != "preset_ready":
            raise BuildError("Нет готовой стратегии, прошедшей подбор.")
        name = self.state["offered_preset"]
        path = next((path for path in preset_paths(HOME) if path.stem == name), None)
        if path is None or hashlib.sha256(path.read_bytes()).hexdigest() != self.state["offered_digest"]:
            raise BuildError("Готовая стратегия изменилась после проверки. Запустите подбор снова.")
        snapshot = self.runtime.engine("snapshot").splitlines()
        if len(snapshot) != 6 or snapshot[2] == "@builder":
            raise BuildError("Не удалось определить исходное состояние движка.")
        self.state["restore"] = snapshot
        self.save()
        try:
            self.runtime.check_cancel()
            self.runtime.engine("apply", name)
            self.runtime.check_cancel()
            previous_state = self.state.copy()
            self.state.update(status="complete", output=name, output_title=None, previous=snapshot, restore=None)
            try:
                self.save()
            except OSError:
                self.state = previous_state
                raise
        finally:
            self.restore_interrupted()
        self.write_report()
        return name

    def publish(self, snapshot, selected, *, title=None, apply=True):
        name = f'auto-{self.state["id"]}-{uuid.uuid4().hex[:6]}'
        config, lists = self.published_paths(name)
        self.state["publishing"] = name
        self.save()
        for group, path in lists.items():
            atomic_write(path, "\n".join(profile_domains(self.state["groups"][group])) + "\n")
        if title:
            self.profiles.set_name(name, title)
        atomic_write(config, render_profile(self.state, selected, f"%LISTS%/{name}"))
        if apply:
            self.runtime.check_cancel()
            self.runtime.engine("apply", name)
            self.runtime.check_cancel()
        previous_state = self.state.copy()
        self.state.update(output=name, output_title=title, previous=snapshot if apply else None, restore=None,
                          status="complete" if apply else "partial", publishing=None, save_pending=False)
        try:
            self.save()
        except OSError:
            self.state = previous_state
            raise

    def rollback(self):
        snapshot = self.state.get("previous")
        if not snapshot or self.state["status"] == "rolled_back":
            raise BuildError("Предыдущая стратегия для отката не сохранена.")
        current = self.runtime.engine("snapshot").splitlines()[0]
        if current != self.state["output"]:
            raise BuildError("После подбора стратегия была изменена вручную.")
        self.state["restore"] = snapshot
        self.save()
        self.restore_interrupted()
        self.state["status"] = "rolled_back"
        self.save()
        self.write_report()

    def report_final_measurements(self):
        groups = {}
        if self.state["status"] not in {"complete", "partial", "healthy", "rolled_back", "preset_ready"}:
            return groups
        final = self.report / f"final-{FINAL_CYCLES}.json"
        if final.is_file():
            for group, result in json.loads(final.read_text(encoding="utf-8")).items():
                metrics = result["measurements"]
                latencies = [item["ttfb"] for item in metrics if item.get("ok") and item.get("ttfb")]
                speeds = [item["speed"] for item in metrics if item.get("ok") and item.get("speed")]
                chunks = [f'Успешных контрольных проб: {sum(item.get("ok", False) for item in metrics)}/{len(metrics)}.']
                if latencies:
                    chunks.append(f"Медиана TTFB — {1000 * statistics.median(latencies):.0f} мс.")
                if speeds:
                    chunks.append(f"Медиана скорости — {statistics.median(speeds) / (1024 * 1024):.2f} МиБ/с.")
                groups[group] = " ".join(chunks)
        return groups

    def write_report(self):
        lines = ["# Автоматический подбор конфигурации", "", f'Состояние — {self.state["status"]}', ""]
        if self.state["output"]:
            lines.extend([f'Создан профиль `{self.state.get("output_title") or self.state["output"]}`.', ""])
        if self.state.get("offered_preset"):
            lines.extend([f'Готовая стратегия прошла проверку — {self.state["offered_preset"]}.', ""])
        for transport, rule in self.state.get("fallback_rules", {}).items():
            lines.append(f'- IPSet «Все» · {transport.upper()} · {rule["source"]} · прошло доменов {rule["coverage"]}.')
        for result in self.state.get("preset_trials", []):
            scores = [f'{LABELS[group]} — {sum(sites.values())}/{len(sites)}'
                      for group, sites in result["results"].items()]
            lines.append(f'- {result["name"]} · ' + ' · '.join(scores))
            for group, sites in result["results"].items():
                failed = [host for host, ok in sites.items() if not ok]
                if failed:
                    lines.append(f'  {LABELS[group]} · не прошли {", ".join(failed)}.')
        lines.append("")
        if self.state.get("qualification"):
            lines.extend([self.state["qualification"], ""])
        final_measurements = self.report_final_measurements()
        for group, data in self.state["groups"].items():
            lines.extend([f"## {LABELS[group]}", "", f'Результат — {data["status"]}. Проверено вариантов — {len(data["tried"])}.',
                          f'Выбранные параметры — {", ".join(data["selected"] or []) or "—"}.', ""])
            if data.get("exhaustive"):
                full = data["exhaustive"]
                lines.extend([f'Проверено вариантов полного прохода — {full["tested"]}.', ""])
                if full.get("best") and not data.get("selected"):
                    candidate = full["best"]
                    lines.extend([f'Лучший частичный результат — {", ".join(candidate["args"])}.',
                                  f'Успешные пробы стабильности, отсева и максимум байтов — {full["quality"]}.', ""])
            if group in final_measurements:
                lines.extend([final_measurements[group], ""])
            if data.get("missing_targets"):
                lines.extend(["Не удалось разрешить имена: " + ", ".join(data["missing_targets"]) + ".", ""])
            for host, reason in data.get("unassessed", ()):
                explanation = ("неподходящий HTTP-ответ" if reason == "target_response"
                               else "повторно не началась передача")
                lines.append(f"- {host} · замирание не оценено: {explanation}.")
            for host, rule in data.get("preset_filters", {}).items():
                lines.append(f'- {host} · правила из {rule["source"]}.')
            if data.get("selected") and data.get("selection_metrics"):
                metrics = data["selection_metrics"]
                summary = (f'При сравнении прошли {metrics["available"]}/{metrics["probes"]} проб, '
                           f'максимальная пауза {metrics["max_gap"]:.3f} с.')
                if metrics["relative_speed"] is not None:
                    summary += f' Скорость на сопоставимых ответах: {metrics["relative_speed"]:.0%} от лучшей.'
                lines.extend([summary, ""])
            if group == "youtube":
                setup = self.state.get("browser_setup", {})
                if not setup.get("ok"):
                    lines.extend([setup.get("error", "Chromium недоступен."), ""])
                elif self.state.get("browser_verified"):
                    lines.extend(["Chromium прошёл проверки TCP, QUIC и штатного режима.", ""])
                else:
                    lines.extend(["Проверка Chromium не подтверждена. Подробности в каталоге chromium.", ""])
            if group == "discord" and data["selected"]:
                lines.extend(["Правило голосового UDP взято из Flowseal. Его проверка требует авторизованного звонка.", ""])
            if data.get("required_missing"):
                reason = ("CDN Discord исключён из списка целей для проверки GIF." if group == "discord" else
                          "Нет подходящих метаданных медиапотока или недоступна зависимость для HTTP/3.")
                lines.extend([reason, ""])
            if data.get("control_failures"):
                lines.extend([f'Сбоев контрольного ресурса с паузой и повтором: {data["control_failures"]}.', ""])
            if data.get("external_reference"):
                lines.extend([f'Внешний эталон — `{json.dumps(data["external_reference"], ensure_ascii=False)}`', ""])
            for host, dns in data.get("dns", {}).items():
                if dns["using_doh"]:
                    lines.append(f'- DNS {host}: использован подтверждённый адрес DoH. Проверьте настройки защищённого DNS.')
            for item in data["baseline"]:
                host, ip, _, kind = item["endpoint"]
                result = item["metric"]
                lines.append(f'- {host} ({ip}, {kind}) — `{json.dumps(result, ensure_ascii=False)}`')
                if item.get("diagnosis"):
                    lines.append(f'  {item["diagnosis"]}')
                if item.get("initial"):
                    lines.append(f'  QUIC Initial — `{json.dumps(item["initial"], ensure_ascii=False)}`')
                if item.get("tls"):
                    lines.append(f'  TLS/SNI — `{json.dumps(item["tls"], ensure_ascii=False)}`')
            lines.append("")
        atomic_write(self.report / "report.md", "\n".join(lines))
        self.say("report", path=str(self.report / "report.md"))


def parse_args(argv):
    parser = argparse.ArgumentParser(prog="zapret build", description="Автоматический подбор параметров для Linux.")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--targets", metavar="ГРУППЫ")
    parser.add_argument("--workers", type=int, choices=(1, 2, 4), default=DEFAULT_CANDIDATE_WORKERS,
                        help="изолированные кандидаты одновременно (1 — последовательный режим)")
    actions.add_argument("--continue", dest="reject", metavar="ГРУППА[:ТИП]")
    actions.add_argument("--save-name", metavar="ИМЯ")
    parser.add_argument("--defer-save", action="store_true", help=argparse.SUPPRESS)
    for name in ("status", "resume", "cancel", "rollback", "apply-preset", "skip-preset"):
        actions.add_argument(f"--{name}", action="store_true")
    args = parser.parse_args(argv)
    names = args.targets.split(",") if args.targets is not None else ORDER
    if not names or any(name not in ORDER for name in names):
        parser.error("--targets: ожидаются youtube, discord, dpi или user")
    args.groups = tuple(name for name in ORDER if name in names)
    if args.reject:
        group, sep, kind = args.reject.partition(":")
        if group not in ORDER or (sep and (group != "youtube" or kind not in {"site", "video"})):
            parser.error("--continue: ожидается имя группы или youtube:site / youtube:video")
        args.reject = group
        args.reject_quic = kind == "video"
    return args


def status(file, reports):
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"status": "empty"}
    report = reports / data["id"] / "report.md"
    return {"status": data["status"], "strategy": data["output"],
            "strategy_title": data.get("output_title"), "save_pending": bool(data.get("save_pending")),
            "offered_preset": data.get("offered_preset") if data["status"] == "preset_ready" else None,
            "report": str(report) if report.is_file() else None,
            "selected": [name for name in ORDER if any(
                data["groups"].get(phase, {}).get("selected") or data["groups"].get(phase, {}).get("preset_filters")
                for phase in {"youtube": ("youtube", QUIC_PHASE), "user": ("user", HTTP_PHASE)}.get(name, (name,)))],
            "rollback": bool(data["previous"] and data["status"] != "rolled_back")}


def main(argv):
    args = parse_args(argv)
    state_dir = Path(os.environ.get("ZAPRET_STATE", HOME / "state")).resolve()
    run_dir = Path(os.environ.get("ZAPRET_RUN", "/run/zapret-cap")).resolve()
    file = state_dir / "builder/session.json"
    reports = HOME / "utils/builder"
    if args.status:
        print(json.dumps(status(file, reports), ensure_ascii=False))
        return 0
    if os.geteuid() != 0:
        raise BuildError("Для запуска подбора нужны права администратора.")
    runtime = Runtime(state_dir, run_dir)
    active = run_dir / "builder.active"
    if args.cancel:
        try:
            token = active.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            return 0
        if re.fullmatch(r"[0-9a-f]{32}", token):
            (run_dir / f"builder.cancel.{token}").touch()
        return 0
    file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    run_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    with (run_dir / "network.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BuildError("Уже выполняется операция с сетевыми правилами.") from None
        for obsolete in run_dir.glob("builder.cancel.*"):
            obsolete.unlink(missing_ok=True)
        token = uuid.uuid4().hex
        runtime.cancel = run_dir / f"builder.cancel.{token}"
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, lambda *_: setattr(runtime, "stopped", True))
        try:
            atomic_write(active, token + "\n")
            IsolatedWorkers(runtime, 0, (), atomic_write).close()
            builder = Builder(runtime, file, reports, workers=args.workers)
            if file.exists() or args.resume or args.reject or args.rollback or args.save_name is not None or args.apply_preset or args.skip_preset:
                builder.load()
                builder.restore_interrupted()
            if args.rollback:
                builder.rollback()
                print("Предыдущая стратегия восстановлена.")
                return 0
            if args.save_name is not None:
                title, applied = builder.save_named(args.save_name)
                print(f"Стратегия «{title}» сохранена" + (" и включена." if applied else "."))
                return 0
            if args.apply_preset:
                print(f"Стратегия «{builder.apply_preset()}» включена.")
                return 0
            runtime.check()
            with tempfile.TemporaryDirectory(prefix="builder-", dir=run_dir) as work:
                runtime.work = Path(work)
                runtime.work.chmod(0o755)
                client_dir = runtime.work / "client"
                client_dir.mkdir(mode=0o700)
                user = pwd.getpwnam("nobody")
                os.chown(client_dir, user.pw_uid, user.pw_gid)
                if "dpi" in args.groups or (builder.state and "dpi" in builder.state["groups"]):
                    payload = runtime.work / "payload"
                    payload.write_bytes(os.urandom(65536))
                    payload.chmod(0o644)
                if args.skip_preset:
                    if builder.state["status"] != "preset_ready":
                        raise BuildError("Нет готовой стратегии, которую можно пропустить.")
                    builder.state.setdefault("dismissed_presets", []).append(builder.state.pop("offered_preset"))
                    builder.state.pop("offered_digest", None)
                elif args.reject:
                    builder.reject(args.reject, args.reject_quic)
                    builder.recheck_outdated_results()
                elif args.resume:
                    if builder.state["status"] not in {"running", "interrupted", "failed"}:
                        raise BuildError("Сессия уже завершена.")
                    builder.recheck_outdated_results(reconsider_selected=True)
                else:
                    builder.new(args.groups)
                runtime.qlogs = builder.report / "qlogs"
                runtime.qlogs.mkdir(exist_ok=True)
                builder.run(defer_save=args.defer_save)
            result = builder.state["status"]
            builder.say("result", status=result, strategy=builder.state["output"])
            messages = {"complete": "Подобранная стратегия применена.",
                        "preset_ready": f'Найдена готовая стратегия «{builder.state.get("offered_preset", "")}».',
                        "ready": "Подбор завершён. Введите название стратегии.",
                        "healthy": "Проверенные TCP-цели работают без дополнительных правил.",
                        "partial": "Подбор завершён частично. Результаты сохранены в журнале."}
            print(messages[result])
            return 1 if result == "partial" else 0
        finally:
            active.unlink(missing_ok=True)
            runtime.cancel.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Interrupted as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(130)
    except (BuildError, IsolationError, OSError, ProfileError, ValueError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
