#!/bin/sh
# Authorized brief LAN switchover. Automatically restores daed and offload settings.
set -eu
base=/tmp/xray-router-smoke
[ -z "$(uci changes firewall)" ] || exit 1
[ ! -e /sys/class/net/xraytun ] || exit 1
offload=$(uci -q get firewall.@defaults[0].flow_offloading || echo missing)
hardware=$(uci -q get firewall.@defaults[0].flow_offloading_hw || echo missing)
was_daed=$(ubus call service list '{"name":"daed"}' | jsonfilter -e '@.daed.instances[*].running')
pid=
cleanup() {
	trap - EXIT HUP INT TERM
	if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
	"$base/xray-router" release || :
	if [ "$offload" = missing ]; then uci -q delete firewall.@defaults[0].flow_offloading || :; else uci set firewall.@defaults[0].flow_offloading="$offload"; fi
	if [ "$hardware" = missing ]; then uci -q delete firewall.@defaults[0].flow_offloading_hw || :; else uci set firewall.@defaults[0].flow_offloading_hw="$hardware"; fi
	uci commit firewall
	/sbin/fw4 reload >/dev/null 2>&1 || :
	if [ "$was_daed" = true ]; then /etc/init.d/daed start; fi
	echo LAN_TEST_RESTORED
}
trap cleanup EXIT HUP INT TERM
rm -f "$base/stop" "$base/fault" "$base/resume"
mkdir -p "$base/lan-config"
cp "$base/config/xray-router" "$base/lan-config/xray-router"
uci -c "$base/lan-config" set xray-router.main.ebpf_enabled=1
uci -c "$base/lan-config" set xray-router.main.lan_interface=br-lan
uci -c "$base/lan-config" commit xray-router
uci set firewall.@defaults[0].flow_offloading=0
uci set firewall.@defaults[0].flow_offloading_hw=0
uci commit firewall
if [ "$was_daed" = true ]; then /etc/init.d/daed stop; fi
export XRAY_ROUTER_UCI_DIR="$base/lan-config"
export XRAY_ROUTER_EBPF_OBJECT="$base/xray-router-ebpf.o"
"$base/xray-router" run &
pid=$!
sleep 3
kill -0 "$pid"
echo 0 > /proc/sys/net/ipv4/conf/xraytun/rp_filter
echo LAN_TEST_READY
if [ "${1:-}" = recovery ]; then
	ticks=0
	while [ "$ticks" -lt 60 ] && [ ! -e "$base/fault" ]; do sleep 1; ticks=$((ticks+1)); done
	[ -e "$base/fault" ] || exit 1
	kill -KILL "$pid"
	wait "$pid" 2>/dev/null || :
	pid=
	sleep 1
	[ ! -e /sys/class/net/xraytun ] || { echo ORPHAN_TUN_DETECTED; exit 1; }
	echo FAULT_GUARD_READY
	ticks=0
	while [ "$ticks" -lt 30 ] && [ ! -e "$base/resume" ]; do sleep 1; ticks=$((ticks+1)); done
	[ -e "$base/resume" ] || exit 1
	"$base/xray-router" run &
	pid=$!
	sleep 3
	kill -0 "$pid"
	echo RECOVERY_READY
fi
ticks=0
while [ "$ticks" -lt 40 ] && [ ! -e "$base/stop" ]; do
	sleep 1
	ticks=$((ticks+1))
done
"$base/xray-router" statistics
