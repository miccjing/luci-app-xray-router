# exray

Current implementation and verification status: [STATUS.md](docs/STATUS.md).

Rust manager for a dedicated official Xray Core process.

Implemented: UCI node selection, outbound JSON validation, localhost SOCKS5
TCP/UDP inbound, optional TUN creation, Xray routing rules, configuration
validation before activation, private runtime configuration, signal handling,
child reaping, procd restart and bounded crash recovery.

Experimental eBPF LAN interception, dual-channel DNS, JSON/Base64 HTTPS
subscriptions and ingress/DNS statistics are now implemented.
See [module status](docs/modules.md) for configuration, verification and
remaining limitations. These modules do not yet fulfill the entire original
development brief; router integration and persistent fail-closed recovery
are still outstanding.

## Configuration

Install both packages. In LuCI add a named node with an official Xray outbound
JSON object, select that node, enable the service and save/apply. The SOCKS
listener binds to 127.0.0.1:10808 by default. Secrets belong in UCI and are
written to a mode-0600 runtime file; Xray output is suppressed to avoid
credential disclosure.

Commands: `exray check`, `exray generate`, `exray run`.
The generate command prints sensitive configuration; use it only locally.

## Development

```sh
cargo test --locked
cargo clippy --locked -- -D warnings
make package/exray/compile V=s
make package/luci-app-exray/compile V=s
```

The OpenWrt package uses its Rust host framework. A local AArch64 cross-build
was also checked using the existing OpenWrt GCC toolchain and the Rust
aarch64-unknown-linux-musl standard library. This does not constitute router
integration or end-to-end proxy testing.
