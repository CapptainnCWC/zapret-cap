"""Run comparisons against the disposable origin in builder-parallel-netns.sh."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
from time import monotonic

work = Path(sys.argv[1])
app = work / "app"
sys.path.insert(0, str(app / "lib"))
import config_builder as builder

if os.geteuid() != 0 or os.getppid() != 1:
    raise SystemExit("Run inside builder-parallel-netns.sh.")

os.environ["ZAPRET_NO_SYSTEMD"] = "1"
single_uid = os.environ.get("BUILDER_SINGLE_UID") == "1"
os.environ["ZAPRET_NFQWS_EXTRA"] = "" if single_uid else "--uid=65534:65534"
builder.HOME = app


class FixtureRuntime(builder.Runtime):
    def execute(self, argv, *, request=None, timeout=40, probe=False):
        if single_uid and not probe:
            argv = ["setpriv", "--bounding-set=-setuid,-setgid", *argv]
        return super().execute(argv, request=request, timeout=timeout, probe=probe)

    def as_client(self, *argv, request=None, timeout=40):
        if single_uid:
            return self.execute(["unshare", "--user", "--map-user=65534", "setpriv", "--no-new-privs", *argv],
                                request=request, timeout=timeout, probe=True)
        return super().as_client(*argv, request=request, timeout=timeout)


directory = work / "runtime"
directory.mkdir()
state_dir, run_dir = directory / "state", directory / "run"
state_dir.mkdir()
run_dir.mkdir()
runtime = FixtureRuntime(state_dir, run_dir)
runtime.work = directory
runtime.check()
group = builder.HTTP_PHASE
samples = [["origin.builder.test", ip, "/probe", "http"] for ip in ("192.0.2.2", "203.0.113.2")]
catalogue = [("http_hostcase:spell=host",), ("http_hostcase:spell=hOsT",), ("http_domcase",), ("pktmod:ip_id=zero",)] * 2
coordinator = builder.Builder(runtime, state_dir / "session.json", directory / "reports")
coordinator.state = {"id": "fixture", "groups": {group: {"domains": ["origin.builder.test"], "baseline": [], "endpoints": samples}}}
coordinator.report.mkdir(parents=True)

with coordinator.screening_lanes(group, samples) as disabled:
    assert not disabled

for width in (2, 4):
    coordinator.candidate_workers = width
    started = monotonic()
    passed = {}
    with coordinator.screening_lanes(group, samples) as lanes, ThreadPoolExecutor(max_workers=width) as pool:
        assert len(lanes) == width
        coordinator.trial({group: ("drop",)}, runtime=lanes[0])
        coordinator.trial({group: catalogue[0]}, runtime=lanes[1])
        namespaces = {os.readlink(f"/proc/{(lane.run_dir / 'nfqws2.pid').read_text().strip()}/ns/net")
                      for lane in lanes[:2]}
        assert len(namespaces) == 2
        assert lanes[1].probe(samples[0])["ok"], "a different lane intercepted the control request"
        for lane in lanes[:2]:
            lane.engine("pause")
        for start in range(0, len(catalogue), width):
            batch = list(enumerate(catalogue[start:start + width], start))
            passed.update(coordinator.screen_batch(pool, lanes, group, {}, batch, samples))
    elapsed = monotonic() - started
    disputed = sum(not result for result in passed.values())
    assert disputed == 0, passed
    assert not (run_dir / "builder-namespaces.json").exists()
    print(f"{width} namespaces: {elapsed:.2f} s, {len(passed)} configurations, {disputed} disputed", flush=True)
