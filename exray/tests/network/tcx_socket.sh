#!/bin/sh
# Run as root in the local test environment. Every interface is in a temporary namespace.
set -eu
[ "$#" -ge 3 ] && [ "$#" -le 4 ] || { echo "usage: $0 XRAY TCX_PROBE BPF_OBJECT [xray-core|xray-rust]" >&2; exit 2; }
engine=${4:-xray-core}
case "$engine" in
    xray-core|xray-rust) ;;
    *) echo "unknown engine: $engine" >&2; exit 2 ;;
esac
xray=$(realpath "$1")
loader=$(realpath "$2")
object=$(realpath "$3")
work=$(mktemp -d)
client=exray-client-$$
proxy=exray-proxy-$$
server=exray-server-$$
xray_pid=
probe_pid=
server_pid=
cleanup() {
    for pid in "$probe_pid" "$xray_pid" "$server_pid"; do
        if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
    done
    for ns in "$client" "$proxy" "$server"; do ip netns del "$ns" 2>/dev/null || :; done
    if [ -f "$work/probe.log" ]; then cat "$work/probe.log"; fi
    if [ -f "$work/xray.log" ]; then cat "$work/xray.log"; fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for ns in "$client" "$proxy" "$server"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done
ip -n "$proxy" link add exray-lab type veth peer name lan netns "$client"
ip -n "$proxy" link add exray-wan type veth peer name wan netns "$server"
ip -n "$proxy" addr add 10.222.0.1/24 dev exray-lab
ip -n "$proxy" addr add fd22::1/64 dev exray-lab nodad
ip -n "$client" addr add 10.222.0.2/24 dev lan
ip -n "$client" addr add fd22::2/64 dev lan nodad
ip -n "$proxy" addr add 198.18.0.1/24 dev exray-wan
ip -n "$proxy" addr add 2001:db8::1/64 dev exray-wan nodad
ip -n "$server" addr add 198.18.0.10/24 dev wan
ip -n "$server" addr add 2001:db8::10/64 dev wan nodad
ip -n "$proxy" link set exray-lab up
ip -n "$proxy" link set exray-wan up
ip -n "$server" link set wan up
ip -n "$client" link set lan up
ip -n "$client" route add default via 10.222.0.1
ip -n "$client" -6 route add default via fd22::1
ip netns exec "$proxy" sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0

cat > "$work/xray.json" <<'JSON'
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "port": 12345, "listen": "::", "protocol": "dokodemo-door",
    "settings": {"network": "tcp,udp", "followRedirect": true},
    "streamSettings": {"sockopt": {"tproxy": "tproxy"}}
  }],
  "outbounds": [{"protocol": "freedom"}]
}
JSON
if [ "$engine" = xray-rust ]; then
    python3 - "$work/xray.json" <<'PYTHON'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
config = json.loads(path.read_text())
ipv6 = config["inbounds"][0]
ipv6["tag"] = "transparent-v6"
config["inbounds"].append(dict(ipv6, tag="transparent-v4", listen="0.0.0.0"))
path.write_text(json.dumps(config))
PYTHON
    ip netns exec "$proxy" "$xray" config check --config "$work/xray.json"
else
    ip netns exec "$proxy" "$xray" run -test -config "$work/xray.json"
fi

cat > "$work/server.py" <<'PY'
import socket
import threading

def serve(sock, expected):
    if sock.type == socket.SOCK_STREAM:
        sock.listen()
        while True:
            peer, address = sock.accept()
            with peer:
                assert address[0] == expected, address
                for _ in range(2):
                    data = peer.recv(128)
                    peer.sendall(data)
    else:
        while True:
            data, address = sock.recvfrom(128)
            assert address[0] == expected, address
            sock.sendto(data, address)

for family, address, expected in [(socket.AF_INET, "198.18.0.10", "198.18.0.1"),
                                  (socket.AF_INET6, "2001:db8::10", "2001:db8::1")]:
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        sock = socket.socket(family, kind)
        sock.bind((address, 18080))
        threading.Thread(target=serve, args=(sock, expected)).start()
PY

cat > "$work/client.py" <<'PY'
import socket
for family, address in [(socket.AF_INET, "198.18.0.10"), (socket.AF_INET6, "2001:db8::10")]:
    for kind, protocol in [(socket.SOCK_STREAM, "TCP"), (socket.SOCK_DGRAM, "UDP")]:
        with socket.socket(family, kind) as sock:
            sock.settimeout(3)
            sock.connect((address, 18080))
            for data in (b"first packet", b"second packet"):
                sock.sendall(data)
                assert sock.recv(128) == data
            print(f"{address} {protocol} round trip passed", flush=True)
PY
ip netns exec "$server" python3 "$work/server.py" &
server_pid=$!
ip netns exec "$proxy" "$xray" run -config "$work/xray.json" >"$work/xray.log" 2>&1 &
xray_pid=$!
ip netns exec "$proxy" "$loader" "$object" >"$work/probe.log" 2>&1 &
probe_pid=$!
for i in $(seq 1 40); do
    if grep -q 'TCX attached' "$work/probe.log"; then break; fi
    kill -0 "$probe_pid"
    sleep .1
done
grep -q 'TCX attached' "$work/probe.log"
ip netns exec "$client" python3 "$work/client.py"
kill "$xray_pid"
wait "$xray_pid" || :
xray_pid=
ip netns exec "$proxy" "$xray" run -config "$work/xray.json" >>"$work/xray.log" 2>&1 &
xray_pid=$!
sleep .5
ip netns exec "$client" python3 "$work/client.py"
kill "$probe_pid"
wait "$probe_pid"
probe_pid=
for family in -4 -6; do
    if ip -n "$proxy" "$family" rule show | grep -q '15481:'; then
        echo "Policy rule leaked after shutdown" >&2
        exit 1
    fi
    if ip -n "$proxy" "$family" route show table all | grep -q 'table 15481'; then
        echo "Policy route leaked after shutdown" >&2
        exit 1
    fi
done
echo "Xray restart and rtnetlink cleanup verified"
