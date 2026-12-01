#!/bin/sh
set -eu
base=/tmp/exray-smoke
[ -z "$(uci changes dhcp)" ] || exit 1
before=$(uci export dhcp | sha256sum)
mkdir -p "$base/managed-dns"
cp "$base/config/exray" "$base/managed-dns/exray"
uci -c "$base/managed-dns" set exray.main.dnsmasq_integration=1
uci -c "$base/managed-dns" commit exray
export EXRAY_UCI_DIR="$base/managed-dns"
pid=
cleanup() {
	trap - EXIT HUP INT TERM
	if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
	"$base/exray" release
	after=$(uci export dhcp | sha256sum)
	[ "$before" = "$after" ] && echo DNSMASQ_CONFIGURATION_RESTORED
}
trap cleanup EXIT HUP INT TERM
"$base/exray" run &
pid=$!
ticks=0
while [ "$ticks" -lt 12 ]; do
	kill -0 "$pid"
	if [ "$(jsonfilter -i /var/run/exray/state.json -e '@.pid' 2>/dev/null || :)" = "$pid" ]; then break; fi
	sleep 1
	ticks=$((ticks+1))
done
timeout 10 nslookup example.com 127.0.0.1
"$base/exray" dns-query example.com
"$base/exray" dns-query example.com
sleep 5
"$base/exray" statistics
