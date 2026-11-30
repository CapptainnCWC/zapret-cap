#!/usr/bin/env bash
# Compare worker counts against one disposable origin. Never use the host network.
set -euo pipefail
ROOT="$(dirname "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")")"

if [ "${1:-}" != --inside ]; then
	for tool in unshare ip nft setpriv make curl python3; do command -v "$tool" >/dev/null; done
	unshare --user --map-root-user --net true || exit 77
	WORK="$(mktemp -d)"
	trap 'rm -rf -- "$WORK"' EXIT
	chmod 755 "$WORK"
	mkdir "$WORK/app"
	( cd "$ROOT" && tar cf - --exclude=./.git --exclude=./state --exclude=./dist --exclude=./utils/builder . ) |
		tar xf - -C "$WORK/app"
	make -s -C "$WORK/app/core/nfq2" -j"$(nproc)"
	uid_map=(--map-auto --map-root-user)
	if ! unshare --user "${uid_map[@]}" true 2>/dev/null; then
		uid_map=(--map-root-user)
		export BUILDER_SINGLE_UID=1
	fi
	exec_argv=(unshare --user "${uid_map[@]}" --mount --net --pid --fork --mount-proc --kill-child)
	"${exec_argv[@]}" bash "$ROOT/tests/builder-parallel-netns.sh" --inside "$WORK"
	exit
fi

[ "$$" = 1 ] && [ "$(id -u)" = 0 ] || exit 1
WORK="$2"
case "$(readlink -f "$WORK")" in /tmp/*) ;; *) exit 1 ;; esac
mount -t tmpfs tmpfs /run
mkdir /run/netns
ip netns add origin
ip -n origin link set lo up
ip link add edge0 type veth peer name origin0 netns origin
ip addr add 192.0.2.1/30 dev edge0
ip -n origin addr add 192.0.2.2/30 dev origin0
ip -n origin addr add 203.0.113.2/32 dev lo
ip link set edge0 up
ip -n origin link set origin0 up
ip route add 203.0.113.2/32 via 192.0.2.2
test "$(cat /proc/sys/net/ipv4/conf/edge0/forwarding)" = 0

ip netns exec origin python3 -I -u - "$WORK" <<'PY' >"$WORK/origin.log" 2>&1 &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import time

class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        time.sleep(0.35)
        body = b"parallel fixture"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

server = ThreadingHTTPServer(("0.0.0.0", 80), Origin)
(Path(sys.argv[1]) / "origin.ready").touch()
server.serve_forever()
PY
trap 'kill "$origin" 2>/dev/null || true' EXIT
origin=$!
for _ in {1..50}; do
	[ ! -f "$WORK/origin.ready" ] || break
	kill -0 "$origin" || { cat "$WORK/origin.log" >&2; exit 1; }
	sleep 0.1
done
[ -f "$WORK/origin.ready" ]
python3 -I -B "$WORK/app/tests/builder_parallel_netns.py" "$WORK"
test "$(ip netns list | awk '{ print $1 }')" = origin
test "$(cat /proc/sys/net/ipv4/conf/edge0/forwarding)" = 0
