#!/bin/sh
set -eu
base=/tmp/exray-smoke
export EXRAY_UCI_DIR="$base/config"
"$base/exray" ebpf-verify "$base/exray-ebpf.o"
"$base/exray" check
"$base/exray" run &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :' EXIT HUP INT TERM
sleep 2
kill -0 "$pid"
curl --connect-timeout 5 --max-time 15 --socks5-hostname 127.0.0.1:11808 \
	-fs -o /dev/null -w 'EXRAY_SOCKS_HTTP=%{http_code}\\n' https://www.gstatic.com/generate_204
"$base/exray" dns-query example.com
sleep 5
"$base/exray" statistics
