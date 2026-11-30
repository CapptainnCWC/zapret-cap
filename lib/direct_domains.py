"""Resolve direct entries for packets that precede hostname detection."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
from pathlib import Path
import re
import subprocess
import sys

PLACEHOLDER = "203.0.113.113/32"
DOMAIN = re.compile(r"\^?(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]+")


def addresses(name):
    try:
        result = subprocess.run(["getent", "ahosts", name], capture_output=True, text=True, timeout=4)
    except (OSError, subprocess.TimeoutExpired):
        return set()
    output = set()
    for line in result.stdout.splitlines():
        try:
            ip = ipaddress.ip_address(line.split()[0])
        except (ValueError, IndexError):
            continue
        if not (ip.is_loopback or ip.is_unspecified):
            output.add(str(ip))
    return output


def main():
    source = Path(sys.argv[1])
    hosts = set()
    for raw in source.read_text(encoding="utf-8").splitlines():
        entry = raw.strip().lower()
        if entry == "domain.example.abc" or not DOMAIN.fullmatch(entry):
            continue
        host = entry.removeprefix("^")
        hosts.add(host)
        if not entry.startswith("^") and not host.startswith("www."):
            hosts.add("www." + host)
    with ThreadPoolExecutor(max_workers=8) as pool:
        resolved = sorted(set().union(*pool.map(addresses, sorted(hosts))))
    print("\n".join(resolved or [PLACEHOLDER]))


if __name__ == "__main__":
    main()
