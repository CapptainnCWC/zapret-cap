"""Exercise DevTools framing, playback qualification and log redaction without a browser."""
from contextlib import ExitStack
import gzip
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import builder_browser as browser


class BrowserTest(unittest.TestCase):
    def test_pipe_reassembles_frames_and_routes_events(self):
        source, send = os.pipe()
        incoming, output = os.pipe()
        for fd in (source, send, incoming, output):
            self.addCleanup(os.close, fd)
        requests = []
        events = []

        def reply():
            message = bytearray()
            while not message.endswith(b"\0"):
                message.extend(os.read(source, 4096))
            requests.append(json.loads(message[:-1]))
            os.write(output, b'{"method":"Network.responseReceived","params":{}}\0{"id":')
            os.write(output, b'1,"result":{"answer":42}}\0')

        server = threading.Thread(target=reply, daemon=True)
        server.start()
        result = browser.Pipe(incoming, send, events.append).call("Runtime.evaluate", {"x": 1}, session="tab")
        server.join(timeout=1)
        self.assertEqual(result, {"answer": 42})
        self.assertEqual(requests[0]["sessionId"], "tab")
        self.assertEqual(events[0]["method"], "Network.responseReceived")

    def test_early_fetch_errors_are_separate_from_playback_failure(self):
        network = browser.Network()
        for key in ("dns", "cancel"):
            network.observe({"method": "Network.requestWillBeSent", "params": {"requestId": key,
                             "request": {"url": "https://cdn.googlevideo.com/v?secret"}}})
            network.observe({"method": "Network.loadingFailed", "params": {"requestId": key,
                             "type": "Fetch", "canceled": key == "cancel", "errorText": "net::ERR_NAME_NOT_RESOLVED"}})
        self.assertEqual(network.early_errors, {"net::ERR_NAME_NOT_RESOLVED": 1})
        self.assertEqual(network.errors, 0)
        self.assertFalse(network.pending)

    def test_transport_counts_ongoing_media_and_fallback(self):
        network = browser.Network()
        for key, protocol in (("wanted", "h3"), ("fallback", "h2")):
            network.observe({"method": "Network.responseReceived", "params": {"requestId": key, "type": "XHR",
                            "response": {"url": "https://video.googlevideo.com/range?signature=private",
                                         "status": 206, "protocol": protocol}}})
            network.observe({"method": "Network.dataReceived", "params": {"requestId": key, "encodedDataLength": 300}})
        self.assertEqual(network.protocols(), {"h3", "h2"})
        self.assertNotIn("private", json.dumps(network.media))

    def test_playback_accepts_progress_and_rejects_buffering(self):
        for wait_ms in (0, 900):
            with self.subTest(wait_ms=wait_ms):
                now = 0.0

                def advance(duration):
                    nonlocal now
                    now += duration

                def call(method, params=None, session=None):
                    if method == "Target.createTarget":
                        return {"targetId": "t"}
                    if method == "Target.attachToTarget":
                        return {"sessionId": "s"}
                    self.assertNotEqual(method, "Network.setUserAgentOverride")
                    if method == "Runtime.evaluate":
                        return {"result": {"value": {"time": 30 + now, "paused": False, "error": None,
                                                     "maxWait": wait_ms if now > 1 else 0}}}
                    return {}

                with ExitStack() as stack:
                    stack.enter_context(mock.patch.object(browser, "PLAYBACK", 4))
                    stack.enter_context(mock.patch.object(browser.time, "monotonic", side_effect=lambda: now))
                    stack.enter_context(mock.patch.object(browser.time, "sleep", side_effect=advance))
                    ok, samples, _ = browser.playback(mock.Mock(call=call), "https://example.org")
                    self.assertEqual(ok, wait_ms == 0)
                    self.assertGreater(len(samples), 2)

    def test_player_error_retains_sample_after_the_position_resets(self):
        sample = {"time": 0, "playerError": "ump.spsrejectfailure"}
        responses = {"Target.createTarget": {"targetId": "t"},
                     "Target.attachToTarget": {"sessionId": "s"},
                     "Runtime.evaluate": {"result": {"value": sample}}}
        pipe = mock.Mock()
        pipe.call.side_effect = lambda method, *args, **kwargs: responses.get(method, {})
        ok, samples, reason = browser.playback(pipe, "https://example.org")
        self.assertFalse(ok)
        self.assertIn("ump.spsrejectfailure", reason)
        self.assertEqual(samples[-1]["time"], 0)

    def test_rejection_reports_buffer_before_reset_and_excludes_start_offset(self):
        samples = iter([dict(time=t, paused=False, error=None, maxWait=0, buffered=[[60, 85]])
                        for t in (60, 61, 62)] + [dict(playerError="ump.spsrejectfailure", time=0)])
        def call(method, *args, **kwargs):
            if method == "Runtime.evaluate":
                return {"result": {"value": next(samples)}}
            return {"targetId": "t", "sessionId": "s"}
        with mock.patch.object(browser.time, "sleep"):
            ok, _, reason = browser.playback(mock.Mock(call=call), "https://example.org")
        self.assertFalse(ok)
        self.assertIn("воспроизведено 1.0", reason)
        self.assertIn("оставалось 23.0", reason)

    def test_netlog_is_compressed_and_drops_url_parameters(self):
        with tempfile.TemporaryDirectory() as directory:
            source, output = (Path(directory) / name for name in ("netlog.json", "netlog.json.gz"))
            source.write_text(json.dumps({"events": [{"time": "100", "type": 3,
                                                     "params": {"url": "https://example.org/?signature=secret"}}]}))
            browser.compress_netlog(source, output)
            with gzip.open(output, "rt") as stream:
                data = json.load(stream)
            self.assertEqual(data["events"], [{"time": "100", "type": 3}])


if __name__ == "__main__":
    unittest.main()
