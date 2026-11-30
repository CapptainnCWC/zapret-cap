#!/usr/bin/env bash
# Runs only inside new user, mount, PID and network namespaces. No host interfaces or sudo.
set -euo pipefail
ROOT="$(dirname "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")")"

if [ "${1:-}" != --inside ]; then
	for tool in unshare ip nft tc setpriv make pkg-config openssl curl python3; do command -v "$tool" >/dev/null; done
	if ! unshare --user --map-root-user --net true; then
		echo "Недоступны непривилегированные пространства имён Linux." >&2
		exit 77
	fi
	python3 -I -c 'import aioquic' || { echo "Установите python3-aioquic для стенда." >&2; exit 77; }
	WORK="$(mktemp -d)"
	trap 'rm -rf -- "$WORK"' EXIT
	chmod 755 "$WORK"
	mkdir "$WORK/app"
	( cd "$ROOT" && tar cf - --exclude=./.git --exclude=./state --exclude=./dist --exclude=./utils/builder . ) | tar xf - -C "$WORK/app"
	make -s -C "$WORK/app/core/nfq2" -j"$(nproc)"
	uid_map=(--map-auto --map-root-user)
	if ! unshare --user "${uid_map[@]}" true 2>/dev/null; then
		uid_map=(--map-root-user)
		export BUILDER_SINGLE_UID=1
	fi
	unshare --user "${uid_map[@]}" --mount --net --pid --fork --mount-proc --kill-child \
		bash "$ROOT/tests/builder-netns.sh" --inside "$WORK"
	exit
fi

WORK="$2"
ROOT="$WORK/app"
# Verify all namespaces are private to this test before any network mutation.
[ "$$" = 1 ] && [ "$(id -u)" = 0 ] || exit 1
case "$(readlink -f "$WORK")" in /tmp/*) ;; *) exit 1 ;; esac
mount -t tmpfs tmpfs /run
mkdir /run/netns
for namespace in client router1 router2 server; do
	ip netns add "$namespace"
	ip -n "$namespace" link set lo up
done

connect_pair()
{
	local first="$1" first_if="$2" first_ip="$3" second="$4" second_if="$5" second_ip="$6"
	ip -n "$first" link add "$first_if" type veth peer name "$second_if" netns "$second"
	ip -n "$first" addr add "$first_ip/30" dev "$first_if"
	ip -n "$second" addr add "$second_ip/30" dev "$second_if"
	ip -n "$first" link set "$first_if" up
	ip -n "$second" link set "$second_if" up
}

connect_pair client eth0 198.51.100.1 router1 lan0 198.51.100.2
connect_pair router1 wan0 198.51.100.5 router2 lan0 198.51.100.6
connect_pair router2 wan0 198.51.100.9 server eth0 198.51.100.10
ip -n client route add default via 198.51.100.2
ip -n server route add default via 198.51.100.9
ip -n router1 route add 198.51.100.8/30 via 198.51.100.6
ip -n router2 route add 198.51.100.0/30 via 198.51.100.5
for address in 203.0.113.10 203.0.113.11; do
	ip -n server addr add "$address/32" dev lo
	ip -n router1 route add "$address/32" via 198.51.100.6
	ip -n router2 route add "$address/32" via 198.51.100.10
done
for router in router1 router2; do ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1; done

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
	-subj /CN=blocked.builder.test -addext 'subjectAltName=DNS:blocked.builder.test,DNS:control.builder.test,IP:198.51.100.10' \
	>/dev/null 2>&1
if [ "${BUILDER_SKIP_BROWSER:-0}" != 1 ] && command -v ffmpeg >/dev/null && command -v chromium >/dev/null; then
	ffmpeg -nostdin -v error -f lavfi -i 'testsrc2=size=160x96:rate=10' -t 180 -an \
		-c:v libvpx -y "$WORK/clip.webm"
fi
ip netns exec server python3 -I "$ROOT/tests/builder_fixture_server.py" "$WORK" >"$WORK/origin.log" 2>&1 &
ORIGIN=$!
CENSOR=""
censor_priv=()
censor_uid=(--uid=65534:65534)
if [ "${BUILDER_SINGLE_UID:-0}" = 1 ]; then
	censor_priv=(setpriv --bounding-set=-setuid,-setgid)
	censor_uid=()
fi
cleanup()
{
	local rc=$?
	if [ "$rc" -ne 0 ]; then
		grep -E 'hostname:|routed|replay|unable|error' "$WORK/censor-debug.log" 2>/dev/null | tail -n 25 >&2 || true
		for log in curl censor origin censor-debug; do
			if [ -s "$WORK/$log.log" ]; then tail -n 25 "$WORK/$log.log" >&2; fi
		done
	fi
	[ -z "$CENSOR" ] || kill "$CENSOR" 2>/dev/null || true
	kill "$ORIGIN" 2>/dev/null || true
}
trap cleanup EXIT
for _ in {1..50}; do
	[ ! -f "$WORK/ready" ] || break
	kill -0 "$ORIGIN" || { cat "$WORK/origin.log" >&2; exit 1; }
	sleep 0.1
done
[ -f "$WORK/ready" ]
ip netns exec router1 nft -f - <<'RULES'
table inet fixture {
	chain forward {
		type filter hook forward priority 0; policy accept;
		ip saddr 198.51.100.1 ip daddr 198.51.100.10 tcp dport 443 queue num 311 bypass
		ip saddr 198.51.100.10 ip daddr 198.51.100.1 tcp sport 443 queue num 311 bypass
		ip saddr 198.51.100.1 ip daddr 198.51.100.10 udp dport 443 queue num 311 bypass
	}
}
RULES

start_censor()
{
	local scenario="$1"
	local reassembly=()
	case "$scenario" in
		timeout|reset|pass|flaky|ban) reassembly=(--reasm-disable=tls_client_hello) ;;
	esac
	if [ -n "$CENSOR" ]; then
		kill "$CENSOR" 2>/dev/null || true
		wait "$CENSOR" 2>/dev/null || true
	fi
	rm -f "$WORK/censor-debug.log"
	ip netns exec router1 "${censor_priv[@]}" "$WORK/app/core/nfq2/nfqws2" --qnum=311 "${censor_uid[@]}" "${reassembly[@]}" "--debug=@$WORK/censor-debug.log" \
		"--lua-init=@$ROOT/core/lua/zapret-lib.lua" "--lua-init=@$ROOT/core/lua/zapret-antidpi.lua" \
		"--lua-init=@$ROOT/tests/builder-censor.lua" --in-range=a --payload=all "--lua-desync=builder_censor:scenario=$scenario" \
		>"$WORK/censor.log" 2>&1 &
	CENSOR=$!
	sleep 0.2
	kill -0 "$CENSOR" || { cat "$WORK/censor.log" >&2; return 1; }
}

fetch()
{
	local host="$1"
	shift
	ip netns exec client curl -qfsS --http1.1 --tls-max 1.2 --noproxy '*' --resolve "$host:443:198.51.100.10" \
		--cacert "$WORK/cert.pem" --max-time 2 "$@" -o /dev/null "https://$host/" 2>"$WORK/curl.log"
}

expect_failure()
{
	if "$@"; then
		echo "Проверка неожиданно прошла: $*" >&2
		exit 1
	fi
}

echo "check baseline HTTPS"
fetch blocked.builder.test
for mode in timeout reset reassembly; do
	echo "check $mode"
	start_censor "$mode"
	expect_failure fetch blocked.builder.test
	fetch control.builder.test
	echo "ok $mode"
done
start_censor size
expect_failure fetch blocked.builder.test
echo "ok size"

start_censor pass
ip netns exec router1 tc qdisc replace dev lan0 root tbf rate 192kbit burst 4kb latency 300ms
expect_failure fetch blocked.builder.test
ip netns exec router1 tc qdisc del dev lan0 root
fetch blocked.builder.test
echo "ok shaping"

start_censor initial
ip netns exec client python3 -I - "$ROOT" <<'PY'
import sys
sys.path.insert(0, sys.argv[1] + "/lib")
from builder_probe import quic_initial

result = quic_initial("blocked.builder.test", "198.51.100.10")
assert result["real"] == "timeout", result
assert result["without_sni"] == "response", result
PY
echo "ok initial"

ip netns exec client python3 -I - "$ROOT" "$WORK/cert.pem" <<'PYTEST'
import sys
sys.path.insert(0, sys.argv[1] + "/lib")
from builder_probe import quic_probe

report = quic_probe("198.51.100.10", None, None,
                    benchmark="https://control.builder.test/__down", ca_file=sys.argv[2])
assert report["ok"] and report["protocol"] == "h3" and report["bytes"] == 8388608, report
print("ok external-format HTTP/3 benchmark")
PYTEST

start_censor flaky
success=0
fail=0
for _ in {1..24}; do
	if fetch blocked.builder.test; then success=$((success + 1)); else fail=$((fail + 1)); fi
done
[ "$success" -gt 0 ] && [ "$fail" -gt 0 ]
echo "ok flaky"

start_censor ban
expect_failure fetch blocked.builder.test
expect_failure fetch control.builder.test
sleep 6
fetch control.builder.test
echo "ok ban"

start_censor timeout
ip netns exec client env BUILDER_NETNS_FIXTURE=client python3 -I "$ROOT/tests/builder_netns_run.py" "$ROOT" "$WORK"


if [ -f "$WORK/clip.webm" ]; then
	spki="$(openssl x509 -in "$WORK/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A)"
	if [ "${BUILDER_SINGLE_UID:-0}" = 1 ]; then
		install -d -m 700 "$WORK/browser"
		client_user=(unshare --user --map-user=65534 setpriv --no-new-privs)
	else
		install -d -m 700 -o 65534 -g 65534 "$WORK/browser"
		client_user=(setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs)
	fi
	ip netns exec client "${client_user[@]}" python3 -I - "$ROOT" "$WORK/browser" "$spki" <<'PYTEST'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1] + "/lib")
import builder_browser as browser

path = Path(sys.argv[2])
for mode in ("tcp", "quic", "standard"):
    report = browser.browser_probe(browser.find_browser(path), mode, "https://198.51.100.10/player",
                                   path / f"{mode}.json", sys.argv[3])
    assert report["ok"], report
print("ok browser tcp/quic/standard")
PYTEST
else
	echo "skip browser fixture: skipped explicitly or ffmpeg/Chromium unavailable"
fi
