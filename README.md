# toshicloud/http

Pinned-IP SSRF-hardened HTTP and WebSocket client utilities in Rust.

| Crate | What it is |
| --- | --- |
| [`toshi-pinned-http`](crates/toshi-pinned-http) | An HTTP and WebSocket client that connects only to the resolved addresses its caller admits. |

The crate's [README](crates/toshi-pinned-http/README.md) covers its guarantees, its limits and how to use it.

## Development

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings
```

The minimum supported Rust version is 1.93.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
