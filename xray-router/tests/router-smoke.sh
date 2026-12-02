#!/bin/sh
set -eu
base=/tmp/xray-router-smoke
export XRAY_ROUTER_UCI_DIR="$base/config"
"$base/xray-router" ebpf-verify "$base/xray-router-ebpf.o"
"$base/xray-router" check
"$base/xray-router" run &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :' EXIT HUP INT TERM
sleep 2
kill -0 "$pid"
curl --connect-timeout 5 --max-time 15 --socks5-hostname 127.0.0.1:11808 \
	-fs -o /dev/null -w 'XRAY_ROUTER_SOCKS_HTTP=%{http_code}\\n' https://www.gstatic.com/generate_204
"$base/xray-router" dns-query example.com
sleep 5
"$base/xray-router" statistics
