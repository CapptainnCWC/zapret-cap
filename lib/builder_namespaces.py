"""Disposable IPv4 network namespaces for speculative candidate probes."""
import copy
import ipaddress
import json
from pathlib import Path
import re
import time
import uuid


class IsolationError(Exception):
    pass


class IsolatedWorkers:
    def __init__(self, runtime, size, destinations, publish):
        self.runtime = runtime
        self.size = size
        self.destinations = sorted({str(ipaddress.IPv4Address(ip)) for ip in destinations})
        self.publish = publish
        self.file = runtime.run_dir / "builder-namespaces.json"
        self.lanes = []

    def command(self, *argv, required=True):
        rc, out, err = self.runtime.execute(argv, timeout=20)
        if rc and required:
            raise IsolationError((err or out).strip() or "Не удалось настроить изолированный отбор.")
        return rc, out

    @staticmethod
    def forwarding(device):
        return Path("/proc/sys/net/ipv4/conf", device, "forwarding")

    def open(self):
        if self.file.exists():
            raise IsolationError("Осталось состояние предыдущего изолированного прогона.")
        uplinks = set()
        for address in self.destinations:
            _, response = self.command("ip", "-j", "-4", "route", "get", address)
            route = json.loads(response)[0]
            device = route.get("dev", "")
            if route.get("type") in {"local", "broadcast"} or not re.fullmatch(r"[\w.@:-]+", device) or device in {"lo", "all", "default"}:
                raise IsolationError("Для одного из адресов нет подходящего маршрута IPv4.")
            uplinks.add(device)

        _, response = self.command("ip", "-j", "-4", "route", "show", "table", "all")
        occupied = [ipaddress.IPv4Network(route["dst"], strict=False)
                    for route in json.loads(response) if route.get("dst") not in (None, "default")]
        label = uuid.uuid4().hex[:8]
        pool = ipaddress.IPv4Network("198.18.0.0/15")
        networks = (subnet for subnet in pool.subnets(new_prefix=30)
                    if not any(subnet.overlaps(route) for route in occupied)
                    and not any(ipaddress.IPv4Address(ip) in subnet for ip in self.destinations))
        lanes = []
        for index in range(self.size):
            subnet = next(networks, None)
            if subnet is None:
                raise IsolationError("Нет свободных служебных подсетей IPv4.")
            gateway, source = map(str, subnet.hosts())
            lanes.append({"name": f"zcb{label}{index}", "link": f"zc{label}{index}",
                          "gateway": gateway, "source": source})

        newly_enabled = sorted(device for device in uplinks if self.forwarding(device).read_text().strip() == "0")
        table = f"zc_builder_{label}"
        self._check_unused(lanes, table)
        self.publish(self.file, json.dumps({"table": table, "lanes": lanes, "forwarding": newly_enabled}), mode=0o600)

        for lane in lanes:
            namespace, link = lane["name"], lane["link"]
            self.command("ip", "netns", "add", namespace)
            self.command("ip", "link", "add", link, "type", "veth", "peer", "name", "eth0", "netns", namespace)
            self.command("ip", "addr", "add", lane["gateway"] + "/30", "dev", link)
            self.command("ip", "link", "set", link, "up")
            self.command("ip", "-n", namespace, "link", "set", "lo", "up")
            self.command("ip", "-n", namespace, "addr", "add", lane["source"] + "/30", "dev", "eth0")
            self.command("ip", "-n", namespace, "link", "set", "eth0", "up")
            self.command("ethtool", "-K", link, "tx", "off", "rx", "off", "gso", "off", "tso", "off", "gro", "off", required=False)
            self.command("ip", "netns", "exec", namespace, "ethtool", "-K", "eth0", "tx", "off", "rx", "off", "gso", "off", "tso", "off", "gro", "off", required=False)
            self.command("ip", "-n", namespace, "route", "add", "default", "via", lane["gateway"])

        self.command("nft", "-f", self._rules_file(table, lanes, newly_enabled))
        for lane in lanes:
            self.forwarding(lane["link"]).write_text("1\n")
        for device in newly_enabled:
            self.forwarding(device).write_text("1\n")

        for lane in lanes:
            directory = self.runtime.work / lane["name"]
            directory.mkdir(mode=0o755)
            worker = copy.copy(self.runtime)
            worker.parent_runtime = self.runtime
            worker.namespace = lane["name"]
            worker.work = directory
            worker.state_dir = directory / "state"
            worker.run_dir = directory / "run"
            worker.state_dir.mkdir()
            worker.run_dir.mkdir()
            payload = self.runtime.work / "payload"
            if payload.is_file():
                (directory / "payload").hardlink_to(payload)
            worker.qlogs = None
            self.lanes.append(worker)
        return self.lanes

    def _check_unused(self, lanes, table):
        _, namespaces = self.command("ip", "netns", "list")
        occupied = {line.split()[0] for line in namespaces.splitlines() if line.strip()}
        if any(lane["name"] in occupied or self.command("ip", "link", "show", lane["link"], required=False)[0] == 0
               for lane in lanes):
            raise IsolationError("Имя сетевого пространства занято.")
        if self.command("nft", "list", "table", "ip", table, required=False)[0] == 0:
            raise IsolationError("Имя таблицы изолированного отбора занято.")

    def _rules_file(self, table, lanes, newly_enabled):
        allowed = ", ".join(self.destinations)
        links = ", ".join(json.dumps(lane["link"]) for lane in lanes)
        outgoing = "\n".join(f'iifname "{lane["link"]}" ip saddr {lane["source"]} '
                             'ip daddr @targets meta l4proto { tcp, udp } th dport { 80, 443 } accept'
                             for lane in lanes)
        scoped_uplinks = "\n".join(f"iifname {json.dumps(device)} drop" for device in newly_enabled)
        # Replies are let through before blocking unrelated forwarding newly
        # enabled on an uplink. Existing forwarding on other links is untouched.
        rules = f'''table ip {table} {{
    set targets {{ type ipv4_addr; elements = {{ {allowed} }} }}
    chain forwarding {{
        type filter hook forward priority -5; policy accept;
        {outgoing}
        iifname {{ {links} }} drop
        oifname {{ {links} }} ct state established,related accept
        oifname {{ {links} }} drop
        {scoped_uplinks}
    }}
    chain input {{
        type filter hook input priority -5; policy accept;
        iifname {{ {links} }} drop
    }}
    chain source_nat {{
        type nat hook postrouting priority srcnat; policy accept;
        iifname {{ {links} }} ip daddr @targets masquerade
    }}
}}
'''
        path = self.runtime.work / f"{table}.nft"
        self.publish(path, rules, mode=0o600)
        return path

    def close(self):
        if not self.file.is_file():
            return
        plan = json.loads(self.file.read_text(encoding="utf-8"))
        for lane in plan["lanes"]:
            namespace, link = lane["name"], lane["link"]
            _, processes = self.command("ip", "netns", "pids", namespace, required=False)
            pids = [pid for pid in processes.split() if pid.isdecimal()]
            if pids:
                self.command("kill", "-TERM", "--", *pids, required=False)
                time.sleep(0.1)
                _, remaining = self.command("ip", "netns", "pids", namespace, required=False)
                if any(pid.isdecimal() for pid in remaining.split()):
                    self.command("kill", "-KILL", "--", *[pid for pid in remaining.split() if pid.isdecimal()], required=False)
            self.command("ip", "link", "delete", link, required=False)
            self.command("ip", "netns", "delete", namespace, required=False)

        for device in plan["forwarding"]:
            setting = self.forwarding(device)
            if setting.is_file() and setting.read_text().strip() == "1":
                setting.write_text("0\n")
        self.command("nft", "delete", "table", "ip", plan["table"], required=False)

        _, namespaces = self.command("ip", "netns", "list")
        occupied = {line.split()[0] for line in namespaces.splitlines() if line.strip()}
        if (any(lane["name"] in occupied or self.command("ip", "link", "show", lane["link"], required=False)[0] == 0
                for lane in plan["lanes"])
                or self.command("nft", "list", "table", "ip", plan["table"], required=False)[0] == 0):
            raise IsolationError("Не удалось полностью освободить ресурсы изолированного отбора.")
        self.file.unlink()
