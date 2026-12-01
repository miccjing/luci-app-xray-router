# Module implementation and limits

## eBPF

Aya TC ingress classifier attaches only to the configured LAN interface.
Public IPv4/IPv6 TCP and UDP enter the Xray TUN; private/local destinations
remain in the kernel. VLAN tags (up to two) are decoded. IPv6 extension
headers are currently dropped for protected destinations. Per-CPU counters
track ingress packets/bytes for direct, proxy and block decisions. They do
not represent bidirectional business traffic or Xray outbound traffic.

The program passed the WSL Linux verifier and an isolated veth/TUN test for
public UDP redirection and private IPv4 bypass. OpenWrt kernel verification,
forwarded reply routing/firewall acceptance, IPv6, fragmentation, MTU and
long-running tests remain required. Existing flow offloading can bypass TC.
The loader detaches its own links on exit but leaves the shared clsact qdisc.
Persistent fail-closed behavior during daemon crashes is not implemented.
Keep experimental interception disabled until router integration testing.

## DNS

DNS listens on loopback UDP/TCP port 1053 by default. Requests matching
configured domain suffixes use a connected UDP socket to direct DNS.
All other names use DNS-over-TCP through the local Xray SOCKS listener.
Proxy failures return SERVFAIL; they never retry through direct DNS.
Concurrency is capped at 128 and requests time out. Upstream addresses must
be IP:port (IPv6 uses brackets). dnsmasq retains DHCP/local names; explicitly
configure its external upstream as 127.0.0.1#1053 after testing the listener.
No automatic dnsmasq edits are performed. Cache, DoH/DoT/DoQ/DoH3, GeoSite
selection and DNS-to-BPF dynamic maps are not implemented.

## Subscriptions

HTTPS only, no redirects, 30-second timeout, 2 MiB input and 1024-node limits.
Supports Xray JSON outbound arrays/configs and their Base64 encoding;
validates allowed protocols, deduplicates nodes and atomically replaces
/etc/exray/subscription.json only after successful validation.
Select "Subscription node" and a zero-based index in LuCI to use a node.
Sharing URL formats, scheduled updates, per-node latency selection and
automatic failover are not implemented.

## Build and tests

On the development host (never the router), install Rust nightly with
rust-src and bpf-linker. Tested linker: bpf-linker 0.9.15 with rustup LLVM.

```sh
cd package/exray/ebpf
cargo +nightly build --locked --release --target bpfel-unknown-none -Z build-std=core
cd ..
cargo test --locked
cargo clippy --locked -- -D warnings
# Requires root; unshare isolates all network changes:
unshare -n python3 tests/ebpf_smoke.py "$PWD/target/debug/exray" "$PWD/ebpf/target/bpfel-unknown-none/release/exray-ebpf"
```

The OpenWrt package installs the prebuilt eBPF object above; override
EXRAY_EBPF_OBJECT for another build output. The regular exray userspace binary
uses the OpenWrt Rust build framework. Automated SDK eBPF toolchain packaging
is still outstanding.
