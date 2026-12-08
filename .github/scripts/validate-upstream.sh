#!/usr/bin/env bash
set -euo pipefail
cargo fmt --all -- --check
cargo check --locked --all-targets --all-features
cargo check --locked --lib --no-default-features --features tokio-rt,ws
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --features emulation-serde,ws-json,ws-query,doh --lib --test profile_wire_compat --test emulate_chrome --test emulate_firefox --test emulate_okhttp --test emulate_safari
