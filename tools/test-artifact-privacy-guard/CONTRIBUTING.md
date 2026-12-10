# Contributing

## Prerequisites

- Rust toolchain `>= 1.88.0` (Edition 2024) with `rustfmt` and `clippy`.

## Verification Commands

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```
