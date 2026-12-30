"""Exercise builder persistence and activation without changing network rules."""
from contextlib import nullcontext
from itertools import islice, product
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import builder_probe as probe
import config_builder as cb
from strategy_profiles import ProfileError


RULES = [("multisplit:pos=host+1",), ("multisplit:pos=2",)]
GOOD = {"ok": True, "handshake": 0.1, "ttfb": 0.2, "speed": 1000}


class FakeRuntime:
    snapshot = ["general", "1", "general", "0", "disabled", "1"]

    def __init__(self, root):
        self.work = root
        self.run_dir = root
        self.calls = []
        self.active = ""
        self.fail_apply = False
        self.fail_restore = False
        self.stop_after = None
        self.probe_count = 0
        self.stopped = False
        self.external_control = None
        self.quic_reference = None
        self.quic = False

    def check_cancel(self):
        if self.stopped:
            raise cb.Interrupted("interrupted")

    def engine(self, action, *args):
        self.calls.append((action, args))
        if action == "snapshot":
            if self.active:
                return "\n".join([self.active, "1", self.active, "0", "disabled", "1"]) + "\n"
            return "\n".join(self.snapshot) + "\n"
        if action == "apply":
            self.active = args[0]
            if self.fail_apply:
                raise cb.BuildError("apply failed")
        if action == "restore":
            if self.fail_restore:
                raise cb.BuildError("restore failed")
            self.active = args[0]
        return ""

    def targets(self, names):
        return {name: {"domains": ["example.org"], "sites": [("www.example.org", "/", "https")],
                       "baseline": [], "endpoints": [], "tried": [], "rejected": [],
                       "selected": None, "status": "pending"} for name in names}

    def prepare_control(self):
        pass

    def browser_prepare(self):
        return {"ok": False, "error": "fixture has no browser"}

    def youtube_targets(self, session, reuse=True, trial=False):
        return {"youtube": [], cb.QUIC_PHASE: []}

    def worker(self, action, hosts):
        if action == "doh":
            return {}
        return {host: ["192.0.2.1", "192.0.2.2", "192.0.2.3"] for host in hosts}

    def probe(self, endpoint, action="probe"):
        self.check_cancel()
        if endpoint[3] in {"http", "http-case"}:
            return GOOD.copy()
        if action == "tls":
            return {"real": "reset", "without_sni": "connected"}
        self.probe_count += 1
        if self.stop_after and self.probe_count >= self.stop_after:
            self.stopped = True
            self.check_cancel()
        if endpoint[1].endswith(".3") and not any(call in {"trial", "trial-debug"} for call, _ in self.calls):
            return {"ok": False, "connect": 0.1}
        return GOOD.copy()


class BuilderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.reports = self.root / "reports"
        self.file = self.root / "session.json"
        self.runtime = FakeRuntime(self.root)
        self.builder = cb.Builder(self.runtime, self.file, self.reports)
        (self.root / "strategies").mkdir()
        (self.root / "lists").mkdir()
        for patch in (mock.patch.object(cb, "HOME", self.root), mock.patch.object(cb, "catalog", return_value=RULES),
                      mock.patch("builtins.print")):
            patch.start()
            self.addCleanup(patch.stop)

    def test_build_publish_and_rollback(self):
        self.builder.new(("user",))
        self.builder.run()
        state = json.loads(self.file.read_text())
        self.assertEqual(state["status"], "complete")
        selected = state["groups"]["user"]["selected"]
        self.assertEqual(selected, list(RULES[0]))
        name = state["output"]
        conf = (self.root / "strategies" / f"{name}.conf").read_text()
        self.assertIn(f"%LISTS%/{name}-user.txt", conf)
        self.assertIn("--filter-l7=tls", conf)
        self.assertIn("PORTS_UDP=\n", conf)
        self.assertIn("GAME_FILTER=general\n", conf)
        self.assertEqual(self.runtime.active, name)
        self.builder.rollback()
        self.assertEqual(self.runtime.active, "general")
        self.assertEqual(self.builder.state["status"], "rolled_back")

    def test_deferred_save_waits_for_name_and_round_trips_domain_lists(self):
        self.builder.new(("user",))
        self.builder.run(defer_save=True)
        self.assertEqual(self.builder.state["status"], "ready")
        self.assertTrue(self.builder.state["save_pending"])
        self.assertEqual(self.runtime.active, "general")
        self.assertFalse(list((self.root / "strategies").iterdir()))

        self.assertEqual(self.builder.save_named("Мой провайдер"), ("Мой провайдер", True))
        identifier = self.builder.state["output"]
        self.assertEqual(self.runtime.active, identifier)
        self.assertFalse(self.builder.state["save_pending"])
        self.assertEqual(self.builder.profiles.titles()[identifier], "Мой провайдер")
        bundle = self.builder.profiles.export(identifier)
        self.assertEqual(bundle["lists"]["user"], ["example.org"])
        self.assertIn("%LISTS%/profile-user.txt", bundle["config"])
        with self.assertRaises(ProfileError):
            self.builder.profiles.import_bundle(bundle | {"name": "Чужой", "config": bundle["config"] + "--lua-init=@/tmp/code.lua\n"})
        bundle["name"] = "Копия профиля"
        self.builder.profiles.import_bundle(bundle)
        imported = next(name for name, title in self.builder.profiles.titles().items() if title == bundle["name"])
        self.assertEqual(self.builder.profiles.export(imported), bundle)
        self.assertFalse((self.root / "strategies" / "Чужой.conf").exists())
        snapshot = subprocess.CompletedProcess([], 0, "\n0\n\n0\ndisabled\n1\n", "")
        with mock.patch("strategy_profiles.subprocess.run", return_value=snapshot):
            self.builder.profiles.delete(imported, self.root)
        self.assertNotIn(imported, self.builder.profiles.titles())

    def test_existing_strategy_is_offered_and_applied_without_copy(self):
        source = self.root / "strategies" / "general.conf"
        source.write_text("PORTS_TCP=443\n--filter-tcp=443 --lua-desync=multisplit:pos=1\n")
        self.builder.new(("user",))
        with mock.patch.object(self.builder, "measure") as generate:
            self.builder.run(defer_save=True)
        generate.assert_not_called()
        self.assertEqual(self.builder.state["status"], "preset_ready")
        self.assertEqual(self.builder.state["offered_preset"], "general")
        self.assertIsNone(self.builder.state["output"])
        self.assertFalse(any(action == "apply" for action, _ in self.runtime.calls))
        self.assertEqual(self.builder.apply_preset(), "general")
        self.assertEqual(self.builder.state["output"], "general")
        self.assertEqual(list(source.parent.iterdir()), [source])

    def test_presets_are_combined_per_domain_and_generation_only_probes_the_remaining_domain(self):
        hosts = ["alpha.example.org", "beta.example.org", "gamma.example.org"]
        paths = [self.root / "strategies" / name for name in ("general.conf", "general (ALT12).conf")]
        for index, (path, host) in enumerate(zip(paths, hosts), 1):
            path.write_text(f"PORTS_TCP=443\n--filter-tcp=443 --hostlist-domains={host} --lua-desync=multisplit:pos={index}\n")
        self.builder.new(("user",))
        group = self.builder.state["groups"]["user"]
        group.update(domains=["example.org"], sites=[(host, "/", "https") for host in hosts])
        self.runtime.external_control = (("control.example.org", "192.0.2.1", "/", "https"), GOOD)
        generated_probes = []

        def fake_probe(endpoint, action="probe"):
            host, _, _, kind = endpoint
            if kind in {"http", "http-case"}:
                return GOOD
            if action == "tls":
                return {"real": "reset", "without_sni": "connected"}
            current = next((arguments[0] if name.startswith("trial") else None
                            for name, arguments in reversed(self.runtime.calls)
                            if name.startswith("trial") or name == "pause"), None)
            if current in paths:
                return GOOD if host == hosts[paths.index(current)] else {"ok": False}
            if current:
                config = current.read_text()
                if f"--hostlist-domains=^{host}" in config:
                    return GOOD
                if "auto-user.txt" in config:
                    generated_probes.append(host)
                    return GOOD if host == hosts[2] else {"ok": False}
            return {"ok": False}

        with mock.patch.object(self.runtime, "probe", side_effect=fake_probe):
            self.builder.run(defer_save=True)
        self.assertEqual(self.builder.state["status"], "ready")
        self.assertEqual(set(group["preset_filters"]), set(hosts[:2]))
        self.assertEqual(group["preset_filters"][hosts[0]]["source"], "general")
        self.assertEqual(group["preset_filters"][hosts[1]]["source"], "general (ALT12)")
        self.assertEqual(set(generated_probes), {hosts[2]})
        draft = (self.builder.report / "draft.conf").read_text()
        self.assertIn(f"--hostlist-domains=^{hosts[0]} --lua-desync=multisplit:pos=1", draft)
        self.assertIn(f"--hostlist-domains=^{hosts[1]} --lua-desync=multisplit:pos=2", draft)
        self.assertEqual((self.builder.report / "auto-user.txt").read_text(), f"^{hosts[2]}\n")

    def test_legacy_presets_are_fallback_candidates_and_only_stock_is_offered(self):
        source = self.root / "strategies" / "general.conf"
        source.write_text("PORTS_TCP=443\n--filter-tcp=443 --name=Web --lua-desync=multisplit:pos=1\n")
        previous = "PORTS_TCP=443\n--filter-tcp=443 --lua-desync=multisplit:pos=2\n"
        archive = source.parent / "legacy-presets.json"
        archive.write_text(json.dumps({"general": previous}))
        self.builder.new(("user",))
        group = self.builder.state["groups"]["user"]
        host = "www.example.org"
        group.update(status="search", endpoints=[(host, "192.0.2.1", "/", "https")],
                     baseline=[{"endpoint": (host, "192.0.2.1", "/", "https"), "metric": {"ok": False}}])
        seen = []

        def validate(*args, **kwargs):
            trial = next(arguments[0] for action, arguments in reversed(self.runtime.calls) if action == "trial")
            seen.append(trial.read_text())
            return "--lua-desync=multisplit:pos=2" in seen[-1], []

        with mock.patch.object(self.builder, "validate", side_effect=validate), \
                mock.patch.object(self.builder, "assemble_presets") as assemble:
            self.assertFalse(self.builder.try_presets())
        self.assertEqual(seen, [source.read_text(), previous])
        candidates, _ = assemble.call_args.args
        self.assertIn("general (Zapret Cap)", candidates["user", host])
        self.assertNotIn("offered_preset", self.builder.state)
        self.assertEqual(cb.preset_paths(self.root), [source])

    def test_ipset_fallback_compares_tcp_and_udp_independently(self):
        self.builder.new(("user", cb.QUIC_PHASE))
        groups = self.builder.state["groups"]
        tcp_hosts, udp_hosts = ["one.example.org", "two.example.org", "three.example.org"], [
            "a.example.org", "b.example.org",
        ]
        for group, hosts, kind in (("user", tcp_hosts, "https"), (cb.QUIC_PHASE, udp_hosts, "quic")):
            data = groups[group]
            ends = [[host, "192.0.2.1", "/", kind] for host in hosts]
            data.update(endpoints=ends, baseline=[{"endpoint": endpoint, "metric": GOOD} for endpoint in ends],
                        selected=RULES[0])
        for source, value in (("General", 1), ("ALT12", 2)):
            self.builder.record_fallback("https", [["--payload=tls_client_hello", f"--lua-desync=multisplit:pos={value}"]], [], source)
            self.builder.record_fallback("quic", [["--payload=quic_initial", f"--lua-desync=fake:repeats={value}"]], [], source)

        def fake_probe(endpoint, action="probe"):
            self.assertEqual(action, "reachability")
            self.assertEqual(endpoint[2], "/")
            config = (self.root / "fallback.conf").read_text()
            self.assertIn(f"^{endpoint[0]}", config)
            if endpoint[3] == "https":
                passed = "multisplit:pos=1" in config or endpoint[0] == tcp_hosts[0]
            else:
                passed = "fake:repeats=2" in config or endpoint[0] == udp_hosts[0]
            return dict(GOOD, ok=passed)

        with mock.patch.object(self.runtime, "probe", side_effect=fake_probe):
            self.builder.select_fallback()
        winners = self.builder.state["fallback_rules"]
        self.assertEqual((winners["tcp"]["source"], winners["tcp"]["coverage"]), ("General", 3))
        self.assertEqual((winners["udp"]["source"], winners["udp"]["coverage"]), ("ALT12", 2))
        config = cb.render_profile(self.builder.state, self.builder.selected(), "%LISTS%/profile")
        self.assertIn("IPSET_ANY_RULE=--filter-tcp=443", config)
        self.assertIn("IPSET_ANY_RULE=--filter-udp=443", config)
        self.assertIn("--hostlist-exclude=%LISTS%/list-exclude-user.txt", config)
        self.assertIn("--hostlist-exclude=%LISTS%/profile-user.txt", config)
        self.assertIn("^one.example.org", config)

    def test_optional_fallback_search_commits_only_completed_improvements(self):
        self.builder.new(("user",))
        state = self.builder.state
        group = state["groups"]["user"]
        group.update(selected=RULES[0], endpoints=[(f"h{i}.example", "192.0.2.1", "/", "media")
                                                  for i in range(3)])
        candidate = dict(source="initial", sections=[["--payload=tls_client_hello"]], blobs=[], families=["https"])
        state.update(save_pending=True, status="ready", fallback_cursor={}, fallback_exhausted=[],
                     fallback_rules={"tcp": dict(candidate, coverage=1, passed_families=["https"])},
                     fallback_totals={"tcp": 3})
        self.assertEqual(list(self.builder.fallback_targets()), ["https"])
        def trial(transport, rule, sites):
            self.assertEqual(set(sites["https"]), {"h0.example", "h1.example", "h2.example"})
            return dict(rule, coverage=2, passed_families=["https"])
        with mock.patch.object(self.builder, "fallback_trial", side_effect=[None, cb.Interrupted("stop")]):
            self.builder.improve_fallback()
        self.assertEqual(state["fallback_cursor"]["tcp"], 1)
        self.assertEqual(state["fallback_rules"]["tcp"]["coverage"], 1)
        self.assertTrue(state["save_pending"])
        self.assertIsNone(state["restore"])
        self.builder.load()
        with mock.patch.object(self.builder, "fallback_trial", side_effect=trial):
            self.builder.improve_fallback()
        self.assertEqual(self.builder.state["fallback_rules"]["tcp"]["coverage"], 2)
        self.assertEqual(self.builder.state["fallback_cursor"]["tcp"], 2)
        with mock.patch.object(self.builder, "fallback_trial") as retry:
            self.builder.improve_fallback()
        retry.assert_not_called()
        self.assertFalse(cb.fallback_remaining(self.builder.state))
        self.assertEqual(self.builder.state["groups"]["user"]["selected"], list(RULES[0]))

    def test_failed_apply_restores_and_removes_trial_publication(self):
        self.runtime.fail_apply = True
        self.builder.new(("dpi",))
        with self.assertRaisesRegex(cb.BuildError, "apply failed"):
            self.builder.run()
        self.assertEqual(self.runtime.active, "general")
        self.assertEqual(self.builder.state["status"], "failed")
        self.assertIsNone(self.builder.state["restore"])
        self.assertIsNone(self.builder.state["publishing"])
        self.assertFalse(list((self.root / "strategies").iterdir()))
        self.assertFalse(list((self.root / "lists").iterdir()))

    def test_cancel_and_resume_preserves_candidate_progress(self):
        self.runtime.stop_after = cb.QUICK + cb.STABLE + 4
        self.builder.new(("user",))
        with self.assertRaises(cb.Interrupted):
            self.builder.run()
        saved = json.loads(self.file.read_text())
        self.assertEqual(saved["status"], "interrupted")
        self.assertEqual(saved["groups"]["user"]["tried"], [{"index": 0, "ok": True}])
        self.assertEqual(self.runtime.active, "general")
        self.runtime.stopped = False
        self.runtime.stop_after = None
        self.builder.load()
        self.builder.run()
        events = [json.loads(line) for line in (self.builder.report / "events.jsonl").read_text().splitlines()]
        self.assertEqual([e["index"] for e in events if e["event"] == "candidate"], [1, 2, 2])
        self.assertEqual(self.builder.state["status"], "complete")

    def test_exhaustive_search_uses_candidates_outside_limited_catalogue(self):
        self.builder.new(("user",))
        new_rule = ("multisplit:pos=host+1:seqovl=41",)
        tried = []

        def measure(group, data, selected, candidate, index, total):
            tried.append(candidate)
            return {"index": index, "args": candidate, "ok": candidate == new_rule}

        with mock.patch.object(self.builder, "measure", side_effect=measure), mock.patch.object(
            cb.builder_search_space, "exhaustive_candidates", return_value=iter([(0, new_rule)])
        ):
            self.builder.run()
        self.assertEqual(tried, [*RULES, new_rule])
        self.assertEqual(self.builder.state["groups"]["user"]["selected"], new_rule)
        self.assertEqual(self.builder.state["status"], "complete")

    def test_exhaustive_resume_repeats_only_interrupted_candidate(self):
        self.builder.new(("user",))
        full = [("multisplit:pos=host+1:seqovl=41",), ("multisplit:pos=host+1:seqovl=42",)]
        attempts = []
        interrupted = False

        def measure(group, data, selected, candidate, index, total):
            nonlocal interrupted
            attempts.append(candidate)
            if candidate == full[1] and not interrupted:
                interrupted = True
                raise cb.Interrupted("test stop")
            return {"index": index, "args": candidate, "ok": candidate == full[1]}

        def candidates(group, tested, start):
            return enumerate(full[start:], start)

        with mock.patch.object(self.builder, "measure", side_effect=measure), mock.patch.object(
            cb.builder_search_space, "exhaustive_candidates", side_effect=candidates
        ):
            with self.assertRaises(cb.Interrupted):
                self.builder.run()
            self.builder.load()
            self.assertEqual(self.builder.state["groups"]["user"]["exhaustive"]["cursor"], 1)
            self.builder.run()
        self.assertEqual(attempts, [*RULES, full[0], full[1], full[1]])
        self.assertEqual(self.builder.state["groups"]["user"]["selected"], full[1])

    def test_exhaustive_permutations_cover_every_position_and_checkpoint(self):
        atoms = ("multisplit:pos=1", "multisplit:pos=2", "multisplit:pos=3")
        omitted = (atoms[0],)
        families = lambda: (((atom,) for atom in atoms),)
        settings = {"tested": (omitted,), "legacy_order": True}
        generator = cb.builder_search_space.exhaustive_candidates
        actual = list(generator("user", **settings, families=families()))
        expected = {values for length in (1, 2, 3) for values in product(atoms, repeat=length)} - {omitted}
        self.assertSetEqual({candidate for _, candidate in actual}, expected)
        self.assertEqual(len(actual), len(expected))
        self.assertEqual(list(generator("user", start=12, **settings, families=families())), actual[12:])

    def test_growing_search_reaches_longer_chains_and_later_variants(self):
        atoms = ("multisplit:pos=1", "multisplit:pos=2", "multisplit:pos=3")
        generate = cb.builder_search_space.exhaustive_candidates

        def families():
            return (((atom,) for atom in atoms),)

        stream = list(islice(generate("user", families=families()), 32))
        self.assertIn((atoms[2],), [candidate for _, candidate in stream])
        self.assertTrue(any(len(candidate) >= 5 for _, candidate in stream))
        self.assertEqual(len(stream), len({candidate for _, candidate in stream}))
        self.assertEqual(list(islice(generate("user", start=17, families=families()), 15)), stream[17:])
        self.assertEqual(next(generate("user", start=15, families=(((atoms[0],),),)))[1], (atoms[0],) * 16)

    def test_exhaustive_qualifies_a_four_method_chain(self):
        self.builder.new(("user",))
        method = "multisplit:pos=host+1:seqovl=41"
        real_generator = cb.builder_search_space.exhaustive_candidates

        def candidates(group, tested, start):
            return real_generator(group, tested, start, families=(((method,),),))

        def measure(group, data, selected, candidate, index, total):
            return {"index": index, "args": candidate, "ok": len(candidate) >= 4}

        with mock.patch.object(self.builder, "measure", side_effect=measure), mock.patch.object(
            cb.builder_search_space, "exhaustive_candidates", side_effect=candidates
        ):
            self.builder.run()
        group = self.builder.state["groups"]["user"]
        self.assertEqual(group["selected"], (method,) * 4)
        self.assertEqual(group["exhaustive"]["tested"], 4)

    def test_legacy_cursor_skips_candidates_tested_before_upgrade(self):
        self.builder.new(("user",))
        method = "multisplit:pos=host+1:seqovl=41"
        real_generator = cb.builder_search_space.exhaustive_candidates

        def candidates(group, tested, start=0, **kwargs):
            return real_generator(group, tested, start, families=(((method,),),), **kwargs)

        group = self.builder.state["groups"]["user"]
        group.update(exhaustive={"cursor": 3, "tested": 3})
        with mock.patch.object(cb.builder_search_space, "exhaustive_candidates", side_effect=candidates), mock.patch.object(
            self.builder, "measure", return_value={"ok": True, "index": 3, "args": (method,) * 4}
        ) as measure:
            self.builder.run()
        self.assertEqual(measure.call_count, 1)
        self.assertEqual(measure.call_args.args[3], (method,) * 4)
        self.assertEqual(group["exhaustive"]["tested"], 4)

    def test_reject_uses_next_verified_candidate(self):
        self.builder.new(("user",))
        self.builder.run()
        tried = self.builder.state["groups"]["user"]["tried"].copy()
        self.builder.reject("user")
        self.builder.run()
        group = self.builder.state["groups"]["user"]
        self.assertEqual(group["tried"], tried)
        self.assertEqual(group["selected"], RULES[1])

    def test_youtube_draft_restores_existing_profile(self):
        self.builder.new(("youtube",))
        self.builder.run()
        self.assertEqual(self.builder.state["status"], "partial")
        self.assertEqual(self.runtime.active, "general")
        self.assertTrue((self.builder.report / "draft.conf").is_file())
        self.assertTrue((self.builder.report / "auto-youtube.txt").is_file())
        self.assertFalse(list((self.root / "strategies").iterdir()))

    def test_healthy_targets_do_not_generate_rules(self):
        self.builder.new(("user",))
        with mock.patch.object(self.runtime, "probe", return_value=GOOD):
            self.builder.run()
        self.assertEqual(self.builder.state["status"], "healthy")
        self.assertFalse(any(call in {"trial", "apply"} for call, _ in self.runtime.calls))

    def test_tcp_and_quic_profile_use_separate_filters(self):
        name = cb.QUIC_PHASE
        spec = {"groups": {group: {"baseline": [], "domains": ["example.org"]} for group in ("youtube", name)}}
        config = cb.render_profile(spec, {"youtube": RULES[0], name: ("udplen:increment=8",)}, "%PROFILE%/auto")
        self.assertIn("PORTS_TCP=443", config)
        self.assertIn("PORTS_UDP=443", config)
        self.assertIn("--filter-udp=443 --filter-l7=quic --payload=quic_initial", config)
        self.assertIn("--hostlist=%PROFILE%/auto-youtube-quic.txt", config)
        self.assertNotIn("--hostlist-exclude=%PROFILE%/auto-youtube.txt", config)

    def test_crash_recovery_removes_uncommitted_profile(self):
        self.runtime.fail_apply = True
        self.runtime.fail_restore = True
        self.builder.new(("user",))
        with self.assertRaisesRegex(cb.BuildError, "restore failed"):
            self.builder.run()
        self.assertTrue(self.builder.state["publishing"])
        self.assertTrue(list((self.root / "strategies").iterdir()))
        self.runtime.fail_restore = False
        self.builder.load()
        self.builder.restore_interrupted()
        self.assertEqual(self.runtime.active, "general")
        self.assertIsNone(self.builder.state["publishing"])
        self.assertFalse(list((self.root / "strategies").iterdir()))

    def test_overlap_and_latency_thresholds(self):
        groups = cb.distinct_hosts({"youtube": {"example.org"}, "user": {"example.com", "cdn.example.org"}})
        self.assertEqual(groups["user"], {"example.com"})
        self.assertTrue(cb.stable_metric(GOOD, GOOD))
        self.assertFalse(cb.stable_metric(dict(GOOD, speed=499), GOOD))
        self.assertFalse(cb.stable_metric(dict(GOOD, handshake=0.41), GOOD))

    def test_rate_comparison_uses_similar_response_sizes(self):
        benchmark = dict(GOOD, bytes=8 * 1024 * 1024, speed=26_000_000)
        thumbnail = dict(GOOD, bytes=32_195, speed=222_353)
        self.assertTrue(cb.stable_metric(thumbnail, benchmark))
        self.assertFalse(cb.stable_metric(dict(benchmark, speed=5_000_000), benchmark))
        self.assertFalse(cb.stable_metric(dict(thumbnail, ttfb=2), benchmark))

    def test_baseline_parallelizes_distinct_addresses_only(self):
        self.builder.new(("user",))
        jobs = [("a", "192.0.2.1"), ("b", "192.0.2.2"), ("c", "192.0.2.1")]
        barrier = threading.Barrier(2, timeout=3)
        lock = threading.Lock()
        active = set()

        def probe(job):
            label, address = job
            with lock:
                self.assertNotIn(address, active)
                active.add(address)
            if label in {"a", "b"}:
                barrier.wait()
            with lock:
                active.remove(address)
            return label

        self.assertEqual(self.builder.baseline_map("user", "connection", jobs, probe,
                                                  address_independent=True), ["a", "b", "c"])
        events = [json.loads(line) for line in (self.builder.report / "events.jsonl").read_text().splitlines()]
        self.assertEqual([(event["completed"], event["total"]) for event in events], [(0, 3), (1, 3), (2, 3), (3, 3)])

    def test_baseline_events_identify_the_probe_and_its_result(self):
        self.builder.new(("user",))
        self.builder.baseline("user", self.builder.state["groups"]["user"])
        events = [json.loads(line) for line in (self.builder.report / "events.jsonl").read_text().splitlines()]
        connections = {event["address"]: event for event in events
                       if event.get("step") == "connection" and event.get("address")}
        self.assertEqual(len(connections), 3)
        self.assertEqual(connections["192.0.2.1"]["host"], "www.example.org")
        self.assertEqual(connections["192.0.2.1"]["protocol"], "https")
        self.assertEqual(connections["192.0.2.1"]["metric"]["speed"], GOOD["speed"])
        self.assertFalse(connections["192.0.2.3"]["metric"]["ok"])

    def test_isolation_error_retries_candidate_on_main_connection(self):
        self.builder.new(("user",))
        self.builder.candidate_workers = 2
        with mock.patch.object(self.builder, "screening_lanes", return_value=nullcontext([object(), object()])), mock.patch.object(
            self.builder, "measure_isolated",
            side_effect=lambda lane, group, targets, selected, candidate, index:
                {"index": index, "args": candidate, "ok": False, "error": "fixture isolation failure"},
        ) as screen:
            self.builder.run()
        self.assertTrue(screen.called)
        self.assertEqual(self.builder.state["status"], "complete")
        self.assertTrue(self.builder.state["groups"]["user"]["tried"][0]["ok"])

    def test_idle_worker_starts_next_candidate_while_another_is_waiting(self):
        self.builder.new(("user",))
        next_started = threading.Event()
        lanes = [object(), object()]

        def measure(lane, group, data, selected, candidate, index):
            if index == 0:
                self.assertTrue(next_started.wait(3), "candidate 2 waited for candidate 0")
            elif index == 2:
                next_started.set()
            return {"index": index, "args": candidate, "ok": False}

        with mock.patch.object(self.builder, "measure_isolated", side_effect=measure):
            results = list(self.builder.rolling_trials(lanes, iter(enumerate(RULES + RULES)), "user", {}, {}, 4))
        self.assertCountEqual([result["index"] for result in results], range(4))

    def test_isolated_candidate_probes_all_targets_even_after_timeout(self):
        self.builder.new(("user",))
        group = self.builder.state["groups"]["user"]
        endpoints = [
            ("works.example.org", "192.0.2.1", "/", "https"),
            ("slow.example.org", "192.0.2.2", "/", "https"),
            ("also.example.org", "192.0.2.3", "/", "https"),
        ]
        group.update(endpoints=endpoints, baseline=[
            {"endpoint": endpoint, "metric": GOOD if index != 1 else {"ok": False, "exit": 28}}
            for index, endpoint in enumerate(endpoints)
        ])
        lane = mock.Mock()
        lane.probe.side_effect = lambda endpoint: {"ok": False, "exit": 28} if endpoint == endpoints[1] else GOOD
        _, targets = self.builder.isolated_targets(group)
        with mock.patch.object(self.builder, "trial"):
            result = self.builder.measure_isolated(lane, "user", targets, {}, RULES[0], 0)
        self.assertFalse(result["ok"])
        self.assertEqual([call.args[0] for call in lane.probe.call_args_list], [endpoints[i] for i in (1, 0, 2)])

    def test_candidate_retries_same_target_after_control_recovers_and_checks_remaining_targets(self):
        self.builder.new(("dpi",))
        endpoints = [
            ("slow.example.org", "192.0.2.1", "/", "dpi"),
            ("refuses.example.org", "192.0.2.2", "/", "dpi"),
            ("works.example.org", "192.0.2.3", "/", "dpi"),
        ]
        covered = ("covered.example.org", "192.0.2.4", "/", "dpi")
        timeout = {"ok": False, "exit": 28, "bytes": 0}
        data = {"endpoints": endpoints + [covered], "preset_direct": [covered[0]],
                "baseline": [{"endpoint": endpoint, "metric": timeout if index == 0 else GOOD}
                             for index, endpoint in enumerate(endpoints + [covered])]}
        self.builder.control_ready = True
        for parallel in (False, True):
            with self.subTest(parallel=parallel):
                runtime = mock.Mock()
                calls = []

                def probe_endpoint(endpoint):
                    calls.append(endpoint)
                    if calls == [endpoints[0]]:
                        return timeout
                    if endpoint == endpoints[1]:
                        return {"ok": False, "code": 403, "bytes": 153}
                    return GOOD

                runtime.probe.side_effect = probe_endpoint
                runtime.control.side_effect = [timeout, timeout, GOOD]
                target_data = self.builder.candidate_targets(data)
                self.assertEqual(target_data["endpoints"], endpoints)
                with mock.patch.object(self.builder, "runtime", runtime):
                    passed, metrics = self.builder.validate(
                        target_data, len(endpoints), 1, keep_going=True, allow_unassessable=True,
                        isolated=runtime if parallel else None,
                    )
                self.assertTrue(passed)
                self.assertEqual(calls, [endpoints[0], *endpoints])
                self.assertEqual(runtime.wait.call_args_list, [mock.call(cb.COOLDOWN), mock.call(cb.COOLDOWN)])
                self.assertEqual(metrics[0]["network_waits"], 2)
                self.assertEqual(metrics[1]["criterion"], "target_response")
                self.assertIsNone(metrics[-1]["criterion"])

    def test_dpi_curl_outcomes_follow_completed_transfer_and_total_timeout(self):
        with tempfile.TemporaryDirectory() as scratch:
            executable = Path(scratch) / "curl"
            executable.write_text("""#!/usr/bin/python3
import os, sys
args = sys.argv
assert args[args.index("--connect-timeout") + 1] == "3"
assert args[args.index("--max-time") + 1] == "5"
assert args[args.index("--range") + 1] == "0-65535"
sys.stdout.buffer.write(b"x" * int(os.environ["BODY"]))
sys.stderr.write(os.environ["STATS"])
sys.exit(int(os.environ["EXIT"]))
""")
            executable.chmod(0o700)
            for code, rc, sent, body, elapsed, expected in (
                (403, 0, 65536, 152, 0.4, "ok"), (301, 0, 65536, 0, 0.3, "ok"),
                (0, 28, 65536, 0, 5.01, "likely_blocked"), (0, 28, 0, 0, 3.0, "failed"),
                (200, 28, 65536, 18432, 5.0, "failed"),
            ):
                stats = f"{code} 0.01 0.03 0.1 {sent} 1100 127.0.0.1 5555 {elapsed}"
                with self.subTest(code=code, rc=rc, body=body), mock.patch.dict(
                    os.environ, PATH=scratch, BODY=str(body), EXIT=str(rc), STATS=stats
                ):
                    result = probe.curl_probe("example.org", "192.0.2.1", "/", "dpi", scratch)
                    self.assertEqual(result["dpi_status"], expected)
                    self.assertEqual(result["elapsed"], elapsed)
                    self.assertEqual(result["uploaded"], sent)
                    problem = cb.metric_problem(result, dict(GOOD, speed=1e9), "dpi")
                    self.assertEqual(problem, {"ok": None, "failed": "availability",
                                               "likely_blocked": "likely_blocked"}[expected])

    def test_http_discovery_after_first_preset_reuses_other_groups(self):
        (self.root / "strategies" / "general.conf").write_text(
            "PORTS_TCP=443\n--filter-tcp=443 --lua-desync=multisplit:pos=1\n")
        self.builder.new(("user",))
        data = self.builder.state["groups"]["user"]
        self.builder.baseline("user", data)
        def discover():
            self.assertEqual(self.runtime.calls[-1][0], "pause")
            self.builder.state["http_checked"] = True
            ep = ["www.example.org", "192.0.2.1", "/", "http"]
            self.builder.state["groups"][cb.HTTP_PHASE] = dict(
                data, endpoints=[ep], baseline=[{"metric": GOOD, "endpoint": ep}])
        with mock.patch.object(self.builder, "discover_http", side_effect=discover) as diagnostic, \
                mock.patch.object(self.builder, "validate", return_value=(True, [])) as validate, \
                mock.patch.object(self.builder, "verify_preset", return_value=True):
            self.assertTrue(self.builder.try_presets())
        diagnostic.assert_called_once()
        self.assertEqual([call.args[0]["endpoints"][0][3] for call in validate.call_args_list], ["https", "http"])
        self.assertEqual(len(self.builder.state["preset_trials"]), 1)

    def test_dpi_distinguishes_timeout_without_data_from_stalled_transfer(self):
        timeout = {"ok": False, "exit": 28, "bytes": 0}
        self.assertEqual(cb.metric_problem(timeout, {}, "dpi"), "target_timeout")
        self.assertEqual(cb.metric_problem(dict(timeout, repeated_no_data=True), {}, "dpi"), "target_no_data")
        self.assertEqual(cb.metric_problem(dict(timeout, bytes=18 * 1024), {}, "dpi"), "freeze")
        self.assertEqual(cb.metric_problem(dict(timeout, code=404), {}, "dpi"), "target_response")

    def test_dpi_with_no_assessable_result_does_not_enter_exhaustive_search(self):
        self.builder.new(("dpi",))
        group = self.builder.state["groups"]["dpi"]
        endpoint = ("refuses.example.org", "192.0.2.1", "/", "dpi")
        group.update(status="search", queue=RULES, endpoints=[endpoint],
                     baseline=[{"endpoint": endpoint, "metric": {"ok": False, "code": 403}}])

        def measure(group, data, selected, candidate, index, total):
            sample = {"endpoint": endpoint, "ok": False, "code": 403, "criterion": "target_response"}
            return {"index": index, "args": candidate, "ok": False, "stability": [sample]}

        with mock.patch.object(self.builder, "measure", side_effect=measure), mock.patch.object(
            self.builder, "exhaustive_search"
        ) as exhaustive:
            self.builder.search("dpi", group)
        exhaustive.assert_not_called()
        self.assertEqual(group["status"], "incomplete")
        self.assertEqual(group["unassessed"], [(endpoint[0], "target_response")])

    def test_parallel_exhaustive_compares_candidates_and_keeps_runner_up(self):
        self.builder.new(("user",))
        group = self.builder.state["groups"]["user"]
        group.update(queue=[], endpoints=[["example.org", "192.0.2.1", "/", "https"],
                                          ["example.org", "192.0.2.2", "/", "https"]])
        first, second = ("oob:pos=1",), ("oob:pos=2",)
        self.builder.candidate_workers = 2
        attempts = []

        def measure(lane, group_name, data, selected, candidate, index):
            attempts.append(index)
            sample = dict(GOOD, endpoint=group["endpoints"][0], gap=0.1, speed=1000 * (index + 1))
            return {"ok": True, "index": index, "args": candidate, "stability": [sample]}

        with mock.patch.object(self.builder, "screening_lanes", return_value=nullcontext([object(), object()])), mock.patch.object(
            self.builder, "measure_isolated", side_effect=measure
        ), mock.patch.object(cb.builder_search_space, "exhaustive_candidates", return_value=iter(enumerate([first, second]))), mock.patch.object(
            self.builder, "measure"
        ), mock.patch.object(self.builder, "integration", return_value=True):
            self.assertTrue(self.builder.exhaustive_search("user", group, {}, set()))
        self.assertEqual(group["selected"], second)
        self.assertCountEqual(attempts, [0, 1])
        self.assertEqual(group["exhaustive"]["cursor"], 2)
        self.assertEqual(list(group["exhaustive"]["ready"]), ["0"])

    def test_target_filters_use_best_measured_strategy_from_both_catalogue_stages(self):
        extended = ("multisplit:pos=2", "tcpseg:pos=0,midsld")
        self.builder.new(("dpi", "user"))
        group = self.builder.state["groups"]["dpi"]
        group.update(domains=["freeze.example.org"], sites=[("freeze.example.org", "/", "dpi")])
        attempts = []

        def measure(group, data, selected, candidate, index, total):
            attempts.append((group, index))
            # The slower result wins for DPI because the transfer has much shorter pauses.
            gap = 0.1 if group != "dpi" or index == 0 else 1.2
            stable = [dict(GOOD, endpoint=endpoint, bytes=65536, gap=gap, speed=1000 * (index + 1))
                      for endpoint in data["endpoints"]]
            return {"ok": True, "index": index, "args": candidate, "stability": stable}

        with mock.patch.object(cb, "catalog", return_value=[RULES[0], extended]), mock.patch.object(
            self.builder, "measure", side_effect=measure
        ):
            self.builder.run()
        state = self.builder.state
        self.assertEqual(attempts, [("dpi", 0), ("dpi", 1), ("user", 0), ("user", 1)])
        self.assertEqual(state["groups"]["dpi"]["selected"], RULES[0])
        self.assertEqual(state["groups"]["user"]["selected"], extended)
        profile = (self.root / "strategies" / f'{state["output"]}.conf').read_text()
        self.assertIn("-dpi.txt", profile)
        self.assertIn("-user.txt", profile)
        self.assertIn(f"--lua-desync={RULES[0][0]}", profile)
        self.assertIn(f"--lua-desync={extended[1]}", profile)

    def test_catalogue_stops_after_confirmed_comparison_window(self):
        for first_accepted, expected in ((0, 4), (4, 8)):
            with self.subTest(first_accepted=first_accepted):
                self.builder.new(("user",))
                data = self.builder.state["groups"]["user"]
                ep = ("www.example.org", "192.0.2.1", "/", "https")
                data.update(status="search", endpoints=[ep], baseline=[{"metric": GOOD, "endpoint": ep}],
                            queue=[(f"candidate-{i}",) for i in range(100)])
                def measure(group, data, selected, candidate, index, total):
                    return {"ok": True, "args": candidate, "index": index,
                            "stability": [dict(GOOD, endpoint=ep)]}
                with mock.patch.object(self.builder, "measure", side_effect=measure) as calls, \
                        mock.patch.object(self.builder, "retest", side_effect=lambda g, d, s, w: w), \
                        mock.patch.object(self.builder, "integration", side_effect=lambda proposal:
                                          proposal["user"] == data["queue"][first_accepted]):
                    self.builder.search("user", data)
                self.assertEqual(calls.call_count, expected)
                self.assertEqual(data["selected"], data["queue"][first_accepted])

    def test_public_dns_uses_external_resolvers_only_after_site_failure(self):
        self.builder.new(("user",))
        data = self.builder.state["groups"]["user"]
        data["sites"] = [(host, "/", "https") for host in ("good.example", "bad.example")]
        def worker(action, hosts):
            if action == "resolve":
                return {host: ["1.1.1.1"] for host in hosts}
            self.assertEqual(hosts, ["bad.example"])
            return {hosts[0]: {"google": ["8.8.8.8"], "cloudflare": ["8.8.8.8"]}}
        def measure(ep, action="probe"):
            return GOOD if ep[0] == "good.example" or ep[1] == "8.8.8.8" else {"ok": False}
        with mock.patch.object(self.runtime, "worker", side_effect=worker) as calls, \
                mock.patch.object(self.runtime, "probe", side_effect=measure):
            self.builder.baseline("user", data)
        self.assertEqual(calls.call_count, 2)
        self.assertTrue(data["dns"]["bad.example"]["using_doh"])
        self.assertEqual(data["status"], "healthy")

    def test_candidate_speed_comparison_ignores_different_response_sizes(self):
        endpoint = ["example.org", "192.0.2.1", "/", "https"]
        results = {
            0: {"args": RULES[0], "stability": [dict(GOOD, endpoint=endpoint, bytes=65536, speed=9000)]},
            1: {"args": RULES[1], "stability": [dict(GOOD, endpoint=endpoint, bytes=1048576, speed=1000)]},
        }
        _, quality = cb.rank_candidates(results)
        self.assertIsNone(quality[0]["relative_speed"])
        self.assertIsNone(quality[1]["relative_speed"])

    def test_youtube_media_speed_floor_is_capped_for_fast_lines(self):
        for kind in ("media", "quic"):
            for reference_mbps in (100, 200):
                control = dict(GOOD, speed=reference_mbps * 1_000_000 / 8)
                for speed_mbps in (10, 14.875):
                    self.assertTrue(cb.stable_metric(dict(GOOD, speed=speed_mbps * 1_000_000 / 8), control, kind))
                self.assertFalse(cb.stable_metric(dict(GOOD, speed=9_999_999 / 8), control, kind))
                self.assertFalse(cb.stable_metric(dict(GOOD, speed=14_875_000 / 8), control, "https"))
            control = dict(GOOD, speed=40_000_000 / 8)
            self.assertTrue(cb.stable_metric(dict(GOOD, speed=8_000_000 / 8), control, kind))
            self.assertFalse(cb.stable_metric(dict(GOOD, ok=False, speed=40_000_000 / 8), control, kind))

    def test_quick_screen_checks_multiple_targets(self):
        endpoints = [
            ["www.example.org", "192.0.2.1", "/", "https"],
            ["www.example.org", "192.0.2.2", "/", "https"],
            ["www.example.org", "192.0.2.1", "/api", "https"],
            ["cdn.example.org", "192.0.2.3", "/image", "https"],
            ["cdn.example.org", "192.0.2.4", "/image", "https"],
        ]
        data = {"baseline": [{"endpoint": endpoint, "metric": GOOD} for endpoint in endpoints]}
        with mock.patch.object(self.runtime, "probe", return_value=GOOD):
            ok, samples = self.builder.validate(data, cb.QUICK, 2)
        self.assertTrue(ok)
        self.assertEqual([(item["endpoint"][0], item["endpoint"][2]) for item in samples],
                         [("www.example.org", "/"), ("cdn.example.org", "/image"), ("www.example.org", "/api")])

    def test_old_failed_results_are_retested_and_old_logs_kept(self):
        self.builder.new(("user",))
        self.builder.state.pop("probe_revision")
        group = self.builder.state["groups"]["user"]
        group.update(status="search", tried=[{"ok": False}], exhaustive={"cursor": 10})
        saved = self.builder.candidate_dir / "user-001.json"
        saved.write_text("original evidence")
        self.builder.recheck_outdated_results()
        self.assertTrue(saved.is_file())
        self.assertNotEqual(self.builder.candidate_dir, saved.parent)
        self.assertEqual(group["tried"], [])
        self.assertNotIn("exhaustive", group)

    def test_resume_rechecks_a_target_selected_by_the_previous_ranker(self):
        self.builder.new(("user",))
        self.builder.state["probe_revision"] = cb.PROBE_REVISION - 1
        group = self.builder.state["groups"]["user"]
        group.update(status="selected", selected=RULES[0], tried=[{"index": 0, "ok": True}])
        self.builder.recheck_outdated_results(reconsider_selected=True)
        self.assertEqual(group["status"], "search")
        self.assertIsNone(group["selected"])
        self.assertEqual(group["tried"], [])

    def test_restarted_baseline_does_not_duplicate_partial_results(self):
        self.builder.new(("user",))
        group = self.builder.state["groups"]["user"]
        endpoint = ["www.example.org", "192.0.2.1", "/", "https"]
        group.update(baseline=[{"endpoint": endpoint, "metric": GOOD}], endpoints=[endpoint])
        self.builder.baseline("user", group)
        self.assertEqual(len(group["endpoints"]), 3)
        self.assertEqual(group["endpoints"].count(endpoint), 1)

    def test_metrics_timeout_and_http_error_never_pass(self):
        for sample in (dict(GOOD, ok=False, bytes=65536), dict(GOOD, ok=False, code=503)):
            self.assertFalse(cb.stable_metric(sample, GOOD))

    def test_final_regression_tries_the_next_candidate(self):
        self.builder.new(("user",))
        integration = self.builder.integration
        failed = False

        def regress(selected, log_name=None):
            nonlocal failed
            if log_name and not failed:
                failed = True
                self.builder.last_regression = "user"
                return False
            return integration(selected, log_name)

        with mock.patch.object(self.builder, "integration", side_effect=regress):
            self.builder.run()
        self.assertEqual(self.builder.state["groups"]["user"]["selected"], RULES[1])
        self.assertEqual(self.builder.state["groups"]["user"]["rejected"], [RULES[0]])

    def test_empty_baseline_and_first_preset_do_not_disable_http3_for_next_preset(self):
        for name in ("general", "general (ALT12)"):
            (self.root / "strategies" / f"{name}.conf").write_text("PORTS_UDP=443\n")
        self.builder.new(("youtube",))
        self.builder.refresh_media()
        groups = self.builder.state["groups"]
        for data in groups.values():
            data.update(sites=[], status="incomplete", external_reference=GOOD)
        discovered = []
        host = "rr1.googlevideo.com"

        def discover(session, reuse, trial):
            self.assertFalse(reuse)
            self.assertTrue(trial)
            profile = self.runtime.calls[-1][1][0].stem
            discovered.append(profile)
            if profile == "general":
                return {"youtube": [], cb.QUIC_PHASE: []}
            return {"youtube": [(host, "v2", "media")], cb.QUIC_PHASE: [(host, "v2", "quic")]}

        with mock.patch.object(self.runtime, "youtube_targets", side_effect=discover), \
                mock.patch.object(self.runtime, "probe", wraps=self.runtime.probe) as probe_spy:
            self.assertTrue(self.builder.try_presets())
        self.assertEqual(discovered, ["general", "general (ALT12)"])
        self.assertTrue(any(c.args[0][0] == host and c.args[0][3] == "quic" for c in probe_spy.call_args_list))
        self.assertEqual(self.builder.state["offered_preset"], "general (ALT12)")

    def test_preset_with_working_http3_preferred_over_tcp_only(self):
        for name in ("general", "general (ALT12)"):
            (self.root / "strategies" / f"{name}.conf").write_text("PORTS_UDP=443\n")
        self.builder.new(("youtube",))
        self.builder.refresh_media()
        groups = self.builder.state["groups"]
        for group, data in groups.items():
            kind = "quic" if group == cb.QUIC_PHASE else "media"
            ep = ["media.example.org", "192.0.2.1", "video", kind]
            data.update(endpoints=[ep], baseline=[{"endpoint": ep, "metric": GOOD}],
                        status="healthy", required_missing=False)

        def validate(data, *args, **kwargs):
            name = self.runtime.calls[-1][1][0].stem
            return data["endpoints"][0][3] != "quic" or name == "general (ALT12)", []

        with mock.patch.object(self.builder, "trial_media_groups", return_value=groups), \
                mock.patch.object(self.builder, "validate", side_effect=validate):
            self.assertTrue(self.builder.try_presets())
        self.assertEqual(self.builder.state["offered_preset"], "general (ALT12)")

    def test_udp_domain_rules_include_google_in_stock_and_archive(self):
        profiles = {p.name: p.read_text() for p in cb.preset_paths(ROOT)}
        profiles.update({name + " (archive)": content for name, content in cb.legacy_presets(ROOT).items()})
        for name, content in profiles.items():
            sections = [section for section in content.split("--new")
                        if "--hostlist=%LISTS%/list-general.txt" in section.split()
                        and {"--filter-udp=443", "--filter-l7=quic"}.intersection(section.split())]
            with self.subTest(profile=name):
                self.assertTrue(sections)
                for section in sections:
                    self.assertIn("--hostlist=%LISTS%/list-google.txt", section.split())

    def test_quic_search_after_tcp_selection_with_empty_baseline(self):
        self.builder.new(("youtube",))
        self.builder.refresh_media()
        groups = self.builder.state["groups"]
        groups["youtube"].update(selected=RULES[0], status="selected")
        self.runtime.quic = True
        attempted = []

        def screen(group, data, selected, indexes, tested):
            self.assertEqual(selected["youtube"], RULES[0])
            attempted.extend(indexes)
            tested.update(dict.fromkeys(indexes, False))

        with mock.patch.object(self.builder, "screen_catalogue", side_effect=screen), \
                mock.patch.object(self.builder, "exhaustive_search", side_effect=AssertionError):
            self.builder.search_groups()
        self.assertCountEqual(attempted, range(len(RULES)))
        self.assertEqual(groups[cb.QUIC_PHASE]["status"], "exhausted")
        self.assertEqual(self.builder.selected(), {"youtube": RULES[0]})

    def test_http3_report_prefers_final_transfer_over_empty_baseline(self):
        self.builder.new(("youtube",))
        self.builder.refresh_media()
        data = self.builder.state["groups"][cb.QUIC_PHASE]
        data.update(status="incomplete", required_missing=True)
        self.builder.state["http3_confirmed"] = True
        self.builder.write_report()
        section = (self.builder.report / "report.md").read_text().split("## YouTube · HTTP/3")[1]
        self.assertIn("Результат — загрузка подтверждена", section)
        self.assertNotIn("incomplete", section)
        self.assertNotIn("Нет подходящих метаданных", section)

    def test_udp_candidate_requires_successful_http3_on_combined_profile(self):
        self.builder.new(("youtube",))
        self.builder.refresh_media()
        data = self.builder.state["groups"][cb.QUIC_PHASE]
        data["required_missing"] = False
        with mock.patch.object(self.builder, "integration", return_value=True):
            self.builder.last_http3 = False
            self.assertFalse(self.builder.qualify(cb.QUIC_PHASE, data, {}, RULES[0]))
            self.builder.last_http3 = True
            self.assertTrue(self.builder.qualify(cb.QUIC_PHASE, data, {}, RULES[0]))
        self.assertEqual(data["selected"], RULES[0])

    def test_udp_screen_uses_fresh_address_once_before_stability_checks(self):
        self.builder.new(("youtube",))
        self.builder.refresh_media()
        groups = self.builder.state["groups"]
        host = "rr1.googlevideo.com"
        sites = {"youtube": [(host, "v", "media")], cb.QUIC_PHASE: [(host, "v", "quic")]}
        with mock.patch.object(self.runtime, "youtube_targets", return_value=sites), \
                mock.patch.object(self.builder, "trial"), \
                mock.patch.object(self.runtime, "probe", return_value=GOOD) as probe_spy:
            result = self.builder.measure(cb.QUIC_PHASE, groups[cb.QUIC_PHASE], {}, RULES[0], 0, 1)
        self.assertTrue(result["ok"])
        self.assertEqual(probe_spy.call_count, 3)
        self.assertEqual(len({entry["endpoint"][1] for entry in result["stability"]}), 3)

    def test_ready_preset_with_unavailable_or_failing_quic(self):
        (self.root / "strategies/general.conf").write_text("PORTS_TCP=443\n")
        for endpoints in ([], [["media.example.org", "192.0.2.1", "/", "quic"]]):
            with self.subTest(endpoints=endpoints):
                self.builder.new(("user",))
                groups = self.builder.state["groups"]
                site = ["www.example.org", "192.0.2.2", "/", "https"]
                groups["user"].update(endpoints=[site], status="healthy",
                                      baseline=[{"endpoint": site, "metric": GOOD}])
                groups[cb.QUIC_PHASE] = dict(groups["user"], endpoints=endpoints, required_missing=not endpoints,
                                             status="incomplete")
                self.builder.state["http_checked"] = True
                def validate(data, *args, **kwargs):
                    return data["endpoints"] == groups["user"]["endpoints"], []
                with mock.patch.object(self.builder, "validate", side_effect=validate):
                    self.assertTrue(self.builder.try_presets())
                self.assertEqual(self.builder.state["offered_preset"], "general")

    def test_final_video_reply_is_separate_from_transport(self):
        self.builder.new(("youtube",))
        self.builder.state["http3_confirmed"] = True
        for code, result in [(b"1", "passed"), (b"0", "short"), (b"?", "unknown"), (b"", "unknown")]:
            read, write = os.pipe()
            self.addCleanup(os.close, read)
            self.builder.video_fd = read
            os.write(write, code)
            os.close(write)
            self.builder.confirm_video()
            self.assertEqual(self.builder.state["video_result"], result)
            self.assertTrue(self.builder.state["http3_confirmed"])

    def test_cancel_during_final_video(self):
        self.builder.new(("youtube",))
        self.builder.video_fd = 0
        self.runtime.stopped = True
        with self.assertRaises(cb.Interrupted):
            self.builder.confirm_video()

    def test_network_search_does_not_prepare_a_headless_player(self):
        self.builder.new(("youtube",))
        with mock.patch.object(self.runtime, "browser_prepare", side_effect=AssertionError):
            self.builder.refresh_media()
        self.assertNotIn("browser_setup", self.builder.state)

    def test_http_phase_requires_port_80_and_distinct_filter(self):
        group = cb.HTTP_PHASE
        spec = {"groups": {group: {"baseline": [], "domains": ["example.org"]}}}
        config = cb.render_profile(spec, {group: ("http_domcase",)}, "%PROFILE%/auto")
        self.assertIn("PORTS_TCP=80\n", config)
        self.assertIn("--filter-tcp=80 --filter-l7=http --payload=http_req", config)
        self.assertNotIn("443", config)

    def test_syn_profile_uses_only_group_exclusive_addresses(self):
        data = {"baseline": [], "domains": ["example.org"], "endpoints": [
            ["example.org", "192.0.2.1", "/", "https"], ["example.org", "192.0.2.2", "/", "https"]]}
        conflicting = {"endpoints": [["discord.com", "192.0.2.2", "/", "https"]]}
        config = cb.render_profile({"groups": {"user": data, "discord": conflicting}},
                                   {"user": ("syndata",)}, "%PROFILE%/auto")
        self.assertIn("--ipset-ip=192.0.2.1 --payload=all", config)
        self.assertNotIn("192.0.2.2", config)

    def test_discord_voice_matches_legacy_default(self):
        data = {"baseline": [], "domains": ["discord.com"]}
        config = cb.render_profile({"groups": {"discord": data}}, {"discord": RULES[0]}, "%PROFILE%/auto")
        self.assertIn(cb.DISCORD_VOICE, cb.legacy_presets(ROOT)["general"])
        self.assertIn(cb.DISCORD_VOICE, config)
        self.assertIn("PORTS_UDP=19294-19344,50000-50100", config)

    def test_attachment_links_used_as_private_identifiers(self):
        source = self.root / "discord-attachments.txt"
        url = "https://cdn.discordapp.com/attachments/42/43/test.png"
        source.write_text(f"{url}?ex=ffffffff&hm=private\n{url}?ex=0123&hm=expired\n")
        runtime = cb.Runtime(self.root, self.root)
        targets = runtime.load_attachments()
        self.assertEqual(len(targets), 1)
        self.assertNotIn("private", str(targets))
        self.assertIn("private", runtime.attachments[targets[0][1]])

    def test_discord_resume_adds_gif_without_signed_links(self):
        self.builder.runtime = cb.Runtime(self.root, self.root)
        self.builder.new(("discord",))
        group = self.builder.state["groups"]["discord"]
        group.update(required_missing=True, tried=[{"ok": False}], exhaustive={"best": 1})
        self.builder.state["presets_done"] = True
        self.builder.refresh_attachments()
        self.assertIn(cb.DISCORD_GIF, group["sites"])
        self.assertFalse(group["required_missing"])
        self.assertEqual(group["status"], "pending")
        self.assertEqual(group["tried"], [])
        self.assertNotIn("exhaustive", group)
        self.assertNotIn("presets_done", self.builder.state)
        self.builder.refresh_attachments()
        self.assertEqual(group["sites"].count(cb.DISCORD_GIF), 1)

    def test_excluded_dpi_endpoint_is_removed_from_fresh_and_resumed_runs(self):
        blocked = "5fd8bdae.nip.io"
        remaining = "dpi.example.org"
        hosts = [blocked, "95.216.189.174", remaining]
        self.assertEqual(cb.suite_hosts(json.dumps([{"host": host} for host in hosts])), [remaining])

        self.builder.new(("dpi", "user"))
        user = self.builder.state["groups"]["user"]
        self.builder.state["groups"]["dpi"].update(
            domains=hosts, sites=[(host, "/", "dpi") for host in hosts],
            endpoints=[[blocked, hosts[1], "/", "dpi"]],
            tried=[{"ok": False}], exhaustive={"cursor": 1040}, status="search",
        )
        self.builder.state["presets_done"] = True
        self.builder.refresh_dpi_targets()
        group = self.builder.state["groups"]["dpi"]
        self.assertEqual(group["domains"], [remaining])
        self.assertEqual(group["sites"], [(remaining, "/", "dpi")])
        self.assertEqual(group["status"], "pending")
        self.assertEqual(group["endpoints"], [])
        self.assertEqual(group["tried"], [])
        self.assertNotIn("exhaustive", group)
        self.assertNotIn("presets_done", self.builder.state)
        self.assertIs(user, self.builder.state["groups"]["user"])
        self.builder.refresh_dpi_targets()
        self.assertIs(group, self.builder.state["groups"]["dpi"])

    def test_status_cli_remains_unprivileged(self):
        result = subprocess.run([ROOT / "zapret", "build", "--status"], check=True, text=True,
                                stdout=subprocess.PIPE, env={"ZAPRET_STATE": str(self.root)})
        self.assertEqual(json.loads(result.stdout), {"status": "empty"})


class ProbeTest(unittest.TestCase):
    def test_discord_gif_requires_a_complete_bounded_download(self):
        with tempfile.TemporaryDirectory() as scratch:
            executable = Path(scratch) / "curl"
            executable.write_text(r"""#!/usr/bin/python3
import os
from pathlib import Path
import sys
argv = sys.argv
assert "--range" not in argv and "--location" not in argv
assert "Accept-Encoding: identity" in argv and argv[argv.index("--max-filesize") + 1] == "524288"
headers = "HTTP/1.1 200 OK\r\n" + os.environ["GIF_HEADERS"].replace("|", "\r\n") + "\r\n\r\n"
Path(argv[argv.index("--dump-header") + 1]).write_bytes(headers.encode())
sys.stdout.buffer.write(b"x" * int(os.environ["GIF_SIZE"]))
sys.stderr.write("200 0.05 0.10 0.20 0 10000")
""")
            executable.chmod(0o700)
            host, path, kind = cb.DISCORD_GIF
            for label, headers, size, error in (
                ("complete", "Content-Type: image/gif|Content-Length: 204800", 204800, None),
                ("chunked", "Content-Type: image/gif|Transfer-Encoding: chunked", 204800, None),
                ("short", "Content-Type: image/gif|Content-Length: 204801", 204800, "incomplete_gif"),
                ("tiny", "Content-Type: image/gif|Content-Length: 100", 100, "incomplete_gif"),
                ("unknown length", "Content-Type: image/gif", 204800, "missing_gif_length"),
                ("HTML", "Content-Type: text/html|Content-Length: 204800", 204800, "invalid_gif_response"),
                ("oversize", "Content-Type: image/gif|Transfer-Encoding: chunked", 524289, "gif_too_large"),
            ):
                with self.subTest(label=label), mock.patch.dict(
                        os.environ, {"PATH": scratch, "GIF_HEADERS": headers, "GIF_SIZE": str(size)}):
                    result = probe.curl_probe(host, "192.0.2.1", path, kind, scratch)
                    self.assertEqual(result["ok"], error is None, result)
                    self.assertEqual(result.get("error"), error)

    def test_tcp_media_validates_exact_range_and_content(self):
        with tempfile.TemporaryDirectory() as scratch:
            executable = Path(scratch) / "curl"
            executable.write_text("""#!/usr/bin/python3
import os
from pathlib import Path
import sys
argv = sys.argv
first, last = argv[argv.index("--range") + 1].split("-")
first, last = int(first), int(last)
server_range = "bytes {}-{}/16777216".format(first + int(os.environ["SHIFT_RANGE"]), last)
headers = ("HTTP/1.1 103 Early Hints\\r\\nLink: </unused>\\r\\n\\r\\n"
           "HTTP/1.1 206 Partial Content\\r\\nContent-Type: video/mp4\\r\\n"
           "Content-Range: " + server_range + "\\r\\n\\r\\n")
Path(argv[argv.index("--dump-header") + 1]).write_bytes(headers.encode())
sys.stdout.buffer.write(b"x" * (last - first + 1))
sys.stderr.write("206 0.05 0.10 0.20 0 10000")
""")
            executable.chmod(0o700)
            media = {"url": "https://example.org/example", "filesize": 16 * 1024 * 1024}
            for shift in (0, 1):
                with mock.patch.dict(os.environ, {"PATH": scratch, "SHIFT_RANGE": str(shift)}):
                    result = probe.curl_probe("example.org", "192.0.2.1", "", "media", scratch, media)
                self.assertEqual(result["ok"], not shift, result)
                self.assertEqual(result["bytes"], 8 * 1024 * 1024)



if __name__ == "__main__":
    unittest.main()
