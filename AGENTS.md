# AGENTS.md

## Repository

`podping-gossipwatcher` is a single-binary Rust/tokio daemon that watches the
`gossipping/v1/all` Iroh gossip topic for podcast feed update notifications
("podpings"). It is a Rust workspace with **one member**; the old `dtt/`
vendored fork is gone.

```
Cargo.toml                      # workspace: members = ["podping-gossipwatcher"]
podping-gossipwatcher/          # the binary (v0.15.1)
  src/main.rs                   # CLI, startup, gossip receive loop, reconnect/watchdogs
  src/archive.rs                # SQLite notification archive + archive-sync ALPN
  src/sse.rs                    # axum SSE server with bounded replay bus
  src/memwatch.rs               # adaptive RSS watchdog (iroh leak mitigation)
Dockerfile                      # self-contained source build (local/CI)
Dockerfile.release              # CI-only packaging of prebuilt artifacts/
flake.nix / flake.lock          # crane-based Nix build for x86_64-linux
.github/workflows/ci.yml        # check, clippy, test, debug build, Docker build
.github/workflows/release.yml   # tag-only multi-arch release + images
```

Feature branches are based on `origin/main` and merged through pull requests
(the `build/platform-hardening` workstream for #19–#22 is one such branch).
Releases are tag-driven; there is no release path from a `main` push.

## Build

```sh
cargo build --release --locked -p podping-gossipwatcher
```

- `--locked` is **mandatory**: `Cargo.lock` pins pre-release transitive deps
  (`ed25519-dalek 3.0.0-pre.1` → `ed25519 3.0.0-rc.4`, `pkcs8 0.11.0-rc.11`,
  `spki 0.8.0-rc.4`). Never re-resolve.
- `-p podping-gossipwatcher` is required because this is a workspace.
- Keep `bytes` as a direct dependency even though the current binary only uses
  it transitively: the security workstream's tests construct synthetic gossip
  messages with `bytes::Bytes`. Removing it breaks that merge.

Nix build (x86_64-linux only):

```sh
nix build .# --no-link
nix run .# -- --help
```

`flake.lock` was refreshed deliberately; do not update it as part of an
unrelated change.

## Tests and lint

```sh
cargo check --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked
```

- The main crate now has unit tests (SSE replay/filter/lag/bind, config
  validation, version comparison, node-key permissions, memwatch page size,
  peer bookkeeping). They run with plain `cargo test` and need no Docker.
- Clippy warnings do **not** fail CI yet: there are pre-existing warnings
  (`too_many_arguments`, `io::Error::other`, etc.). Do not add `-D warnings`
  or unrelated lint fixes to a focused PR.
- Do **not** add `cargo fmt --check` or run a mass `cargo fmt`: upstream code
  is not rustfmt-clean and formatting the repository would create conflicts.
  Match local style instead.
- CI also builds the self-contained `Dockerfile` (`docker` job). Keep it
  buildable; `Dockerfile.release` is not built on PRs because it needs staged
  cross-compiled artifacts.

## CLI and configuration

`cli` uses clap derive with environment fallbacks. CLI flags override env
vars; there is no config file. `--help`, `-h`, `--version`, `-v`, and `-V` are
handled by clap's built-in Help/Version actions — do not add raw-argv
pre-scans. The full variable/flag table lives in `README.md`.

Important validation behavior:

- `SSE_BUFFER_SIZE` must be `1..=10000` (0 would panic `broadcast::channel`);
  invalid values fail argument parsing.
- `SSE_BIND_ADDR` is parsed as a socket address and binding happens before
  startup continues; an invalid address or an in-use port aborts the process.
- `ISOLATION_CHECK_INTERVAL` / `ISOLATION_MIN_UNIQUE_PEERS`: `0` disables the
  isolation detector.
- `ALLOW_UNTRUSTED` / `--allow-untrusted` bypasses only the publisher
  allowlist; ed25519 signatures are always mandatory. A missing/unreadable/
  malformed trusted-publishers file aborts startup unless this flag is set;
  an existing empty file means deny-all.
- `PODPING_MEMWATCH=off` disables the memory watchdog; thresholds can be
  overridden with `PODPING_MEM_SOFT_MB` / `PODPING_MEM_HARD_MB`.
- New node keys are created with mode `0600`. The committed
  `gossip_listener_node.key` is a public test-only sample and triggers a
  warning; never deploy with it.

## Architecture notes

- `main.rs` is a single async binary: build endpoint, subscribe to the topic,
  spawn receive/announce/endorse/watchdog/reconnect tasks, then wait for
  Ctrl-C. Reconnect replaces the gossip actor and receive task; a generation
  counter stops stale receive tasks.
- Notifications are accepted only after signature validation and the
  trusted-publishers allowlist check (unless `--allow-untrusted` bypasses the
  allowlist); accepted notifications are archived if enabled and published to
  the SSE bus. Signature/trust acceptance is owned by the security workstream
  — do not change those semantics here.
- `sse.rs` keeps a bounded replay ring. `subscribe()` snapshots the ring and
  registers the live broadcast receiver under the same lock, so replay and
  live delivery cannot gap or duplicate. Slow subscribers get `event: lagged`
  with a dropped count.
- `memwatch.rs` samples RSS every 500 ms, recycles the endpoint at the soft
  ceiling, and re-execs at the hard ceiling. RSS pages are converted with
  `sysconf(_SC_PAGESIZE)`, not a hard-coded 4096.
- Archive sync is paginated and size-capped (1,000 rows per page);
  `archive::Archive` stores notification-time ordering for catch-up and can
  sweep rows older than `ARCHIVE_RETENTION_DAYS` (0 disables). Catch-up retries
  up to five times with exponential backoff at startup when no archive-sync
  peer is reachable; only the first attempt waits for a `NeighborUp`.
- SIGTERM and Ctrl-C both trigger graceful shutdown with a bounded endpoint
  close, so container stops do not hang on a wedged connection.

## Platform

**Linux only.** Uses `/proc/self/statm`, `/proc/self/stat`,
`/proc/self/status`, `/proc/uptime`, `/proc/meminfo`, cgroup memory files,
and `libc::fstat`/`sysconf`. It will not compile or run on macOS/Windows.

## Dev shell

```sh
nix develop    # or direnv allow (flake.nix provides rust-stable, cargo-watch, rust-analyzer)
```

## Debug tracing

`TRACE_FD3=1` redirects tracing (log spam from iroh internals) to file
descriptor 3 instead of stderr:

```sh
RUST_LOG=debug TRACE_FD3=1 cargo run -p podping-gossipwatcher 3>trace.log
```

## Release

Tag `vX.Y.Z` from a commit on `main` after bumping
`podping-gossipwatcher/Cargo.toml`. The release workflow is tag-only, builds
three Linux targets with `cross`, creates the GitHub release, and pushes
multi-arch images to GHCR (Docker Hub when its secrets are configured).
Stable tags move `:latest`; `alpha`/`beta`/`rc` tags are pre-releases.
