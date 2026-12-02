#!/bin/sh
# Run only on the test router; restores the two offload options on every exit.
set -eu
base=/tmp/xray-router-smoke
namespace=xray-router-smoke-ns
device=xrouter-test0
ip link show "$device" >/dev/null 2>&1 && exit 1
ip netns list | grep -q "^$namespace " && exit 1
[ -z "$(uci changes firewall)" ] || { echo "Refusing test with pending firewall changes"; exit 1; }
offload=$(uci -q get firewall.@defaults[0].flow_offloading || echo missing)
hardware=$(uci -q get firewall.@defaults[0].flow_offloading_hw || echo missing)
pid=
cleanup() {
	trap - EXIT HUP INT TERM
	if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
	ip netns del "$namespace" 2>/dev/null || :
	ip link del "$device" 2>/dev/null || :
	if [ "$offload" = missing ]; then uci -q delete firewall.@defaults[0].flow_offloading || :; else uci set firewall.@defaults[0].flow_offloading="$offload"; fi
	if [ "$hardware" = missing ]; then uci -q delete firewall.@defaults[0].flow_offloading_hw || :; else uci set firewall.@defaults[0].flow_offloading_hw="$hardware"; fi
	uci commit firewall
	/sbin/fw4 reload >/dev/null 2>&1 || :
}
trap cleanup EXIT HUP INT TERM
uci set firewall.@defaults[0].flow_offloading=0
uci set firewall.@defaults[0].flow_offloading_hw=0
uci commit firewall
ip netns add "$namespace"
ip link add "$device" type veth peer name xrouter-client
ip link set xrouter-client netns "$namespace"
ip addr add 10.250.238.1/30 dev "$device"
ip link set "$device" up
ip netns exec "$namespace" ip link set lo up
ip netns exec "$namespace" ip addr add 10.250.238.2/30 dev xrouter-client
ip netns exec "$namespace" ip link set xrouter-client up
ip netns exec "$namespace" ip route add default via 10.250.238.1
mkdir -p "$base/transparent-config"
cp "$base/config/xray-router" "$base/transparent-config/xray-router"
uci -c "$base/transparent-config" set xray-router.main.ebpf_enabled=1
uci -c "$base/transparent-config" set xray-router.main.lan_interface="$device"
uci -c "$base/transparent-config" commit xray-router
export XRAY_ROUTER_UCI_DIR="$base/transparent-config"
"$base/xray-router" run &
pid=$!
sleep 3
kill -0 "$pid"
echo 0 > /proc/sys/net/ipv4/conf/xraytun/rp_filter
ip netns exec "$namespace" curl --connect-timeout 5 --max-time 15 --resolve www.gstatic.com:443:142.250.72.99 -fs -o /dev/null -w 'TRANSPARENT_HTTP=%{http_code}\\n' https://www.gstatic.com/generate_204
"$base/xray-router" statistics
