# SigmaOS-needrestart

Pure-Rust daemon and kernel restart scanner (`#![forbid(unsafe_code)]`, `GPL-3.0-or-later`).

## Capabilities

- Scans `/proc/*/maps` for mapped `(deleted)` shared libraries after package upgrades.
- Compares running `uname` kernel release against installed `/lib/modules` and `/boot` images.
- Flags processes whose executable changed on disk since process start.

## Usage

```sh
sigmaos-needrestart [scan|kernel]
```

## Verification

- `cargo fmt --all -- --check`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test --offline` (3 unit + 2 CLI AAA integration tests in `tests/cli.rs`)

## Roadmap

- Add JSON output (`--json`) and post-upgrade APT hook (`DPkg::Post-Invoke`) integration.
