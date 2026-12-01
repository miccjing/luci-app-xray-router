# exray — 2026.11.21

This file supersedes the initial implementation notes in modules.md.

Implemented:

- Native LuCI management pages, minimal rpcd ACL and procd service.
- Independent official Xray process, configuration checking, private files,
  process lock, parent-death cleanup and known-good UCI recovery.
- Manual outbound JSON, sharing URL/Base64 import, HTTPS subscriptions,
  bounded downloads, deduplication, scheduled downloads, stable node selectors.
- Node tests and random/round-robin/least-ping Xray groups.
- IPv4/IPv6 TC ingress interception, VLAN parsing, CIDR LPM direct/block
  rules, source CIDR/MAC access controls, per-CPU LRU flow decisions.
- TCP state/expiry tracking and flow snapshots.
- Kernel-retained strict guard after daemon failure and atomic replacement
  during restart. Explicit stop releases owned rules.
- Direct/proxy DNS, UDP/TCP/DoH/DoT/DoQ/DoH3, genuine SOCKS UDP transport,
  TTL/negative caching, request coalescing and bounded concurrency.
- GeoIP/GeoSite protobuf loading, domain/regex matching.
- Conservative DNS-to-BPF proxy hints. Shared IP observations never create
  global DIRECT exemptions.
- Optional dnsmasq upstream ownership/restoration, bootstrap DNS.
- Ingress counters and Xray gRPC bidirectional traffic counters/rates.
- Connections, bounded event logs, database inspection and diagnostics.

Verified on the test router:

- Kernel accepted the classifier; SOCKS and LAN transparent HTTPS returned 204.
- Proxy DNS UDP, TLS, HTTPS, QUIC and AdGuard HTTP/3 returned answers.
- Killing the daemon blocked protected traffic while LAN management remained
  reachable; restarting recovered HTTPS. No orphan TUN remained.
- dnsmasq forwarding resolved queries and its UCI export was restored exactly.
- daed and both flow-offload options were restored after testing.

Remaining limitations against the full original brief:

- No eBPF egress/local-origin interception or general policy-routing manager.
- No complete NAT/DNAT, multi-WAN, PBR/WireGuard coexistence certification.
- Per-device/per-interface bidirectional accounting is not complete.
- GeoData file watching and atomic hot reload are not complete.
- The OpenWrt package builds the BPF object from source. The build host still
  needs rustup with the channel and `rust-src` specified in `ebpf/rust-toolchain.toml`,
  plus `bpf-linker` (tested with 0.9.15). Set `EXRAY_RUSTUP_BIN` if those
  executables are outside `~/.cargo/bin`. Multi-architecture release CI remains.
- Long-duration stability, exhaustive fragmentation/IPv6/MTU tests and
  comparative performance benchmarks have not been completed.
- Flow offloading must be disabled for interception. Encrypted external DNS
  cannot reliably supply domain decisions to IP-only classifiers.

The source is not claimed to fulfill every item of the original development
brief. Permanent deployment still needs a TUN package matching the installed
firmware's kernel package ABI; do not force kernel package dependencies.
