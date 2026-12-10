# Contributing

## Development setup

Install the platform prerequisites first:

- **Linux:** `sudo apt install libfuse3-dev pkg-config`
- **macOS:** `brew install --cask macfuse` (5.5.0 works), then enable the macFUSE File System Extension in **System Settings > General > Login Items & Extensions > File System Extensions**. The `fuser` revision pinned in `Cargo.toml` uses macFUSE's FSKit backend, so no third-party kernel extension is needed and macOS 27+ is required. macFUSE is only needed to actually mount a filesystem; it is not required to build or test the crate.

Rust 1.85 or newer (edition 2024) is required.

```sh
cargo build
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```

CI runs the same checks on `ubuntu-latest` and `macos-latest` with stable Rust.

## Architecture

- `src/globus/mod.rs` defines the `GlobusRemote` contract and the metadata/error types shared by the whole crate. It contains no HTTP code so that the FUSE layer can be tested against in-memory fakes. Treat these types as a stability boundary: changes to them require coordinated changes to the client, the filesystem, and the tests.
- `src/globus/client.rs` implements `GlobusRemote` using the Transfer API for metadata and the collection HTTPS data interface for bytes.
- `src/config.rs` loads TOML configuration and applies environment overrides.
- `src/cache.rs` and `src/inode.rs` back the whole-file staging model.
- `src/fs.rs` wires the FUSE operations to the remote and cache.

The consistency model is whole-file: reads download a file on first access, and writes are staged locally and uploaded when the file is flushed or released. It is not safe for concurrent writers.

## Tests

- `tests/contract.rs` exercises only the `globus` module contracts. Keep it free of dependencies on config, fs, or cache internals.
- `tests/common/mod.rs` provides `FakeRemote`, an in-memory `GlobusRemote` used by the contract tests. Extend it when a contract test needs another behavior; it records `stat`, `ls`, `download`, and `upload` call counts.

Add a contract test whenever you change a `GlobusRemote` method, `RemoteError::errno()` mapping, or `RemoteKind::type_bits()`.

When adding integration tests, use `tempfile` for filesystem paths and avoid touching a real Globus collection.

## Pull requests

- Keep changes focused and explain any change to the `GlobusRemote` contract in the PR description.
- Do not commit credentials, tokens, or `config.toml` files containing real values.
- Ensure `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test` all pass before requesting review.
