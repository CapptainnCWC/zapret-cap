"""Run the real builder and client engine against local trusted fixtures in builder-netns.sh."""
import os
from pathlib import Path
import sys
import tempfile
from unittest import mock

root, work = map(Path, sys.argv[1:3])
sys.path.insert(0, str(root / "lib"))
import config_builder as builder

if os.geteuid() != 0 or os.environ.get("BUILDER_NETNS_FIXTURE") != "client":
    raise SystemExit("Use builder-netns.sh to run this test.")

HOST = "blocked.builder.test"
ADDRESSES = ["198.51.100.10", "203.0.113.10", "203.0.113.11"]


class LocalRuntime(builder.Runtime):
    def targets(self, names):
        return {"user": {"domains": [HOST], "sites": [(HOST, "/", "https")], "baseline": [],
                         "endpoints": [], "tried": [], "rejected": [], "selected": None, "status": "pending"}}

    def execute(self, argv, *, request=None, timeout=40, probe=False):
        if not probe and os.environ.get("BUILDER_SINGLE_UID") == "1":
            argv = ["setpriv", "--bounding-set=-setuid,-setgid", *argv]
        return super().execute(argv, request=request, timeout=timeout, probe=probe)

    def as_client(self, *argv, request=None, timeout=40):
        if os.environ.get("BUILDER_SINGLE_UID") == "1":
            return self.execute(["unshare", "--user", "--map-user=65534", "setpriv", "--no-new-privs", *argv],
                                request=request, timeout=timeout, probe=True)
        return super().as_client(*argv, request=request, timeout=timeout)

    def prepare_control(self):
        pass

    def worker(self, action, *, timeout=40, **payload):
        if action == "resolve":
            return {HOST: ADDRESSES}
        if action == "doh":
            return {}
        return super().worker(action, timeout=timeout, ca_file=str(work / "cert.pem"), **payload)


app = work / "app"
os.environ["ZAPRET_NO_SYSTEMD"] = "1"
os.environ["ZAPRET_NFQWS_EXTRA"] = (
    "" if os.environ.get("BUILDER_SINGLE_UID") == "1" else "--uid=65534:65534"
)
unrestricted = builder.builder_search_space.exhaustive_candidates


LONG_CHAIN = ("pktmod:ip_id=zero", "pktmod:tcp_flags_set=ack",
              "pktmod:tcp_flags_unset=psh", "multisplit:pos=host+1:seqovl=0")


def fixture_candidates(group, tested, start):
    # Run a generated four-action chain through the real engine without spending
    # time measuring every shorter variant in this synthetic network.
    family = tuple((method,) for method in LONG_CHAIN)
    generated = unrestricted(group, tested, families=(family,))
    example = next(candidate for _, candidate in generated if candidate == LONG_CHAIN)
    return enumerate((example,) if start == 0 else (), start)


with mock.patch.object(builder, "HOME", app), mock.patch.object(builder, "preset_paths", return_value=[]), \
        mock.patch.object(builder, "catalog", return_value=[("pktmod:badsum",)]), \
        mock.patch.object(builder.builder_search_space, "exhaustive_candidates", side_effect=fixture_candidates):
    state = app / "state"
    run_dir = work / "client-run"
    state.mkdir()
    run_dir.mkdir()
    runtime = LocalRuntime(state, run_dir)
    runtime.check()
    with tempfile.TemporaryDirectory(dir=run_dir) as trial:
        runtime.work = Path(trial)
        runtime.work.chmod(0o755)
        session = builder.Builder(runtime, state / "session.json", app / "utils/builder")
        session.new(("user",))
        session.run()
        try:
            if session.state["status"] != "complete":
                for artifact in sorted((session.report / "candidates").glob("*.json")):
                    print(artifact.read_text(), file=sys.stderr)
                raise AssertionError(f'builder ended in {session.state["status"]}')
            assert session.state["groups"]["user"]["exhaustive"]["tested"] == 1
            assert session.state["groups"]["user"]["selected"] == LONG_CHAIN
            assert (app / "strategies" / f'{session.state["output"]}.conf').is_file()
            assert runtime.engine("snapshot").splitlines()[2] == session.state["output"]
            print("ok generated four-action strategy passed real TLS probes across three fixed IPs")
        finally:
            if session.state["status"] == "complete":
                session.rollback()
        assert not runtime.engine("snapshot").splitlines()[2]
        print("ok rollback removed the client engine")
