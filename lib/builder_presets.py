"""Read ready strategies and copy the parts that can be restricted to a hostname."""
from functools import lru_cache
import json
from pathlib import Path
import re
import sys


SOURCE_OPTIONS = {"--blob", "--filter-l3", "--filter-l7", "--in-range", "--out-range",
                  "--payload", "--lua-desync", "--ipset", "--ipset-exclude",
                  "--hostlist-exclude", "--hostlist-exclude-domains"}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _().-]{0,127}")
STOCK = re.compile(r"general(?: \([A-Z0-9 ]+\))?")
LIST_FILE = re.compile(r"%LISTS%/([a-zA-Z0-9_.-]+\.txt)")
BLOB_REF = re.compile(r":(?:blob|seqovl_pattern|pattern)=([^:]+)")
PROTOCOLS = {
    "http": ("tcp", 80, "http", "http_req"),
    "quic": ("udp", 443, "quic", "quic_initial"),
}


def preset_paths(home):
    return sorted((path for path in (home / "strategies").glob("*.conf")
                   if path.is_file() and not path.is_symlink() and NAME.fullmatch(path.stem)),
                  key=lambda path: (path.stem != "general",
                                    [int(piece) if piece.isdigit() else piece.casefold()
                                     for piece in re.split(r"(\d+)", path.stem)]))


def legacy_presets(home):
    archive = home / "strategies" / "legacy-presets.json"
    if not archive.is_file():
        return {}
    return json.loads(archive.read_text(encoding="utf-8"))


def words(path, content=None):
    if content is None:
        content = path.read_text(encoding="utf-8")
    return [word for line in content.splitlines()
            if line and not line.startswith(("#", "PORTS_", "GAME_FILTER="))
            for word in line.split()]


def option(word):
    return word.partition("=")[0]


def builtin_options(home):
    sources = [(path, None) for path in preset_paths(home) if STOCK.fullmatch(path.stem)]
    sources.extend((None, content) for content in legacy_presets(home).values())
    return {word for path, content in sources for word in words(path, content)
            if option(word) in SOURCE_OPTIONS}


def includes(value, port):
    for interval in value.split(","):
        first, _, last = interval.partition("-")
        last = last or first
        if first.isdecimal() and last.isdecimal() and int(first) <= port <= int(last):
            return True
    return False


class ReadyStrategy:
    def __init__(self, path, domain_list, covers, content=None):
        self.home = path.parent.parent
        stock = STOCK.fullmatch(path.stem)
        self.domain_list = lru_cache(maxsize=None)(domain_list)
        self.covers = covers
        self.blobs = {}
        self.sections = [[]]
        for word in words(path, content):
            if word == "--new":
                self.sections.append([])
            elif option(word) == "--blob":
                self.blobs[word.split("=", 1)[1].split(":", 1)[0]] = word
            elif option(word) not in {"--ipcache-hostname", "--name"} and not (
                    stock and option(word) == "--lua-init"):
                self.sections[-1].append(word)
        self.allowed = None if stock else builtin_options(self.home)

    def matches_domain(self, section, host):
        includes_host = []
        for word in section:
            key, _, value = word.partition("=")
            if key not in {"--hostlist", "--hostlist-domains"}:
                continue
            if key == "--hostlist":
                path = LIST_FILE.fullmatch(value)
                if not path:
                    return False
                includes_host.extend(self.domain_list(self.home / "lists" / path[1]))
            else:
                includes_host.extend(value.split(","))
        if any(option(word) in {"--hostlist", "--hostlist-domains"} for word in section):
            return any(self.covers(pattern, host) for pattern in includes_host)
        return True

    def scope(self, host, kind):
        transport, port, l7, payload = PROTOCOLS.get(kind, ("tcp", 443, "tls", "tls_client_hello"))
        sections = []
        blob_names = set()
        for section in self.sections:
            options = {}
            for word in section:
                key, _, value = word.partition("=")
                options.setdefault(key, []).append(value)
            implicit_quic = (kind == "quic" and options.get("--filter-l7") == ["quic"]
                             and not any(k in options for k in ("--filter-tcp", "--filter-udp")))
            if not implicit_quic and not any(includes(value, port) and "%GameFilter" not in value
                       for value in options.get(f"--filter-{transport}", [])):
                continue
            if "--filter-l7" in options and not any(l7 in value.split(",") for value in options["--filter-l7"]):
                continue
            if "--payload" in options and not any(
                {"all", payload}.intersection(value.split(",")) for value in options["--payload"]
            ):
                continue
            if not options.get("--lua-desync") or not self.matches_domain(section, host):
                continue
            narrowed = [word for word in section if option(word) not in
                        {"--filter-tcp", "--filter-udp", "--hostlist", "--hostlist-domains"}]
            if any(option(word) not in SOURCE_OPTIONS or (self.allowed is not None and word not in self.allowed)
                   for word in narrowed):
                continue
            if any(word.startswith(("--lua-desync=syndata", "--lua-desync=wsize", "--lua-desync=wssize",
                                    "--lua-desync=synack_split", "--lua-desync=quic_upgrade"))
                   for word in narrowed):
                continue
            found_blobs = {reference for word in narrowed for reference in BLOB_REF.findall(word)}
            if self.allowed is not None and any(blob in self.blobs and self.blobs[blob] not in self.allowed
                                                for blob in found_blobs):
                continue
            blob_names.update(found_blobs)
            sections.append(" ".join([f"--filter-{transport}={port}", f"--hostlist-domains=^{host}", *narrowed]))
        if sections:
            return dict(transport=transport, port=port, sections=sections,
                        blobs=[self.blobs[name] for name in sorted(blob_names) if name in self.blobs])
        return None


if __name__ == "__main__":
    home = Path(sys.argv[1])
    content = legacy_presets(home).get("general")
    sys.stdout.write(content if content is not None else (home / "strategies" / "general.conf").read_text())
