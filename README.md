# podping-gossipwatcher

Receives podcast feed update notifications ("podpings") over
[Iroh](https://iroh.computer/) p2p gossip — no blockchain account or API key
required.

## What it does

`podping-gossipwatcher` joins the `gossipping/v1/all` gossip topic, discovers
peers via a compiled-in bootstrap list and a learned known-peers file, and
prints notifications to stdout. Optionally it can:

- archive notifications to SQLite (`ARCHIVE_ENABLED`),
- catch up on missed notifications from peer archives after downtime
  (`CATCHUP_ENABLED`),
- re-serve notifications to local consumers as Server-Sent Events
  (`SSE_ENABLED`, default port 8089: `GET /` health, `GET /events` stream).

It also participates in the swarm's discovery and trust layers: it saves
`PeerAnnounce`/`NeighborUp` node IDs for bootstrap, accepts signed
`PeerEndorse` messages from already-trusted senders, and re-bootstraps from
known peers if no notification arrives within 180 seconds.

## Security model

- **What is signed.** Podping notifications carry an ed25519 signature and the
  sender's public key. The watcher verifies every notification and drops
  missing or invalid signatures before printing, streaming, archiving, or
  counting it. There is no unsigned mode.
- **Publisher allowlist.** A non-empty `TRUSTED_PUBLISHERS_FILE` accepts only
  senders whose pubkey appears in it (hex comparison is case-insensitive). A
  missing, unreadable, or malformed trust file aborts startup; an existing but
  empty file starts in **deny-all** mode, logs a warning, and accepts no
  notifications until it is populated.
- **Untrusted opt-out.** `--allow-untrusted` / `ALLOW_UNTRUSTED` (default off)
  bypasses only the publisher allowlist: any sender with a valid ed25519
  signature is accepted, and a missing/unusable trust file no longer prevents
  startup. It never accepts unsigned notifications. Use it deliberately, not
  as a default.
- **Trust propagation.** `PeerEndorse` messages are signed by the sender's
  node key and are only acted on when the sender is already trusted. They can
  add publisher keys, which are persisted atomically back to the
  trusted-publishers file. `PeerSuggest` topology hints are only accepted from
  `TRUSTED_MONITORS_FILE` and must be signed and recent.
- **Node identity.** Node keys are created with mode `0600`. The
  `gossip_listener_node.key` checked into this repository is a public,
  test-only sample; the watcher warns when it uses that path. Set
  `IROH_NODE_KEY_FILE` to a private path (or use `GOSSIP_KEY_SEED`) for any
  real deployment.
- **Transport.** Gossip payloads are public to the topic's participants.
  Iroh encrypts transport connections, but this is not a confidential
  messaging system; do not publish secrets in notifications.

## Running with Docker

```sh
docker run -d --name gossip-watcher \
  -v $(pwd)/data:/data/gossip \
  -e NODE_FRIENDLY_NAME="MySpecialPodcastNode" \
  -e IROH_NODE_KEY_FILE=/data/gossip/node.key \
  -e KNOWN_PEERS_FILE=/data/gossip/known_peers.txt \
  -e TRUSTED_PUBLISHERS_FILE=/data/gossip/trusted_publishers.txt \
  -e TRUSTED_MONITORS_FILE=/data/gossip/trusted_monitors.txt \
  -e ARCHIVE_PATH=/data/gossip/listener_archive.db \
  -e SSE_ENABLED=true -p 8089:8089 \
  podcastindexorg/podping-gossipwatcher:latest
```

The image runs as UID/GID 1000 and owns `/data` and
`/opt/podping-gossipwatcher`. Mount persistent state under `/data/gossip` (as
above) so the node key, known peers, trust lists, and archive survive
container replacement.

The trusted-publishers file is required: if
`/data/gossip/trusted_publishers.txt` does not exist, startup fails. Populate
it with the publisher keys you trust, or add `-e ALLOW_UNTRUSTED=true` to
accept any sender with a valid ed25519 signature while you bootstrap (unsigned
notifications are still rejected). An existing but empty file means deny-all.

## Consuming the output

Three ways to feed notifications into another tool:

**SSE endpoint (recommended).** With `SSE_ENABLED=true` and port 8089
published, any process outside the container can consume a clean,
machine-readable stream:

```sh
curl -N http://localhost:8089/events | your-tool
```

Each notification arrives as an `event: podping` carrying the full JSON
payload (including `sig_status` and `sender_name`). The stream supports
server-side filtering via query parameters (`?medium=`, `?reason=`,
`?sender=`; sender is a prefix match).

Replay and loss semantics:

- The watcher keeps the last `SSE_BUFFER_SIZE` notification payloads in a
  bounded in-memory ring (default 1000, maximum 10000).
- Every new subscriber atomically snapshots that ring and registers for live
  events, then receives the backlog (oldest first) followed by live
  notifications. A payload is delivered either from the snapshot or live,
  never both within one subscription.
- Reconnecting creates a new subscription, so the whole retained buffer is
  replayed again. Consumers should be idempotent or de-duplicate on the
  notification identity.
- A slow consumer that falls behind the live broadcast receives
  `event: lagged` with JSON data such as
  `{"error":"lagged","dropped":42}`. The stream then resumes with the oldest
  payload still buffered; it is not silently truncated.
- `SSE_BUFFER_SIZE=0` and values above 10000 are rejected at startup. An
  invalid `SSE_BIND_ADDR` is rejected by the CLI parser, and a bind failure
  (for example, the port is in use) aborts startup rather than running
  without the configured endpoint.

`GET /` returns a small version string for health checks and `GET /events` is
the stream. Multiple consumers can connect at once and are independent.

**Piping stdout (foreground).** Without `-d`, the container's stdout is your
stdout. Notifications print as `PODPING: [{json}]` lines, interleaved with
status output, so filter on the prefix:

```sh
docker run ... podcastindexorg/podping-gossipwatcher:latest \
  | grep --line-buffered '^PODPING:' | your-tool
```

Output is line-buffered, so lines arrive promptly through a pipe.

**`docker logs` (detached).** With `-d`, pipe the log stream instead:

```sh
docker logs -f gossip-watcher | grep --line-buffered '^PODPING:' | your-tool
```

For programmatic use prefer the SSE endpoint — stdout is a human/debug
surface and its non-`PODPING` lines may change between releases.

## Building from source

```sh
cargo build --release --locked -p podping-gossipwatcher
./target/release/podping-gossipwatcher
```

`--locked` is required: `Cargo.lock` pins pre-release transitive dependencies
that must not be re-resolved casually.

With Nix (the flake targets `x86_64-linux`):

```sh
nix build .# --no-link          # result/bin/podping-gossipwatcher
nix run .# -- --help
nix develop                     # rust-stable, cargo-watch, rust-analyzer
```

## Dockerfiles and CI

- `Dockerfile` is self-contained: it builds the binary from source in a
  `rust:latest` stage and copies it into a slim Debian runtime image. CI
  builds this file on every push and pull request, so local-image breakage is
  caught.
- `Dockerfile.release` is CI-only packaging. It does not compile anything; it
  copies the binaries produced by the release workflow's `cross` build from
  `artifacts/`. Do not run it from a fresh checkout — use `Dockerfile` for a
  local build.
- `.github/workflows/ci.yml` runs `cargo check`, `cargo clippy
  --workspace --all-targets`, `cargo test`, a debug build, and the
  self-contained Docker build. Clippy warnings do not fail the build yet;
  there are pre-existing warnings and no mass formatting pass has been done
  (so `cargo fmt --check` is intentionally not a gate).
- `.github/workflows/release.yml` is tag-driven only. There is no release
  from a `main` push.

## Peer discovery

No DHT is used. Peer discovery is seed-based: 5 compiled-in podping.cloud
writer node IDs (overridable via `BOOTSTRAP_PEER_IDS`), persisted to
`KNOWN_PEERS_FILE` (capped at 15 entries) as new peers are seen, plus
periodic `PeerAnnounce` gossip messages that let already-connected peers
learn about each other.

A topology-isolation detector samples unique notification sources every
`ISOLATION_CHECK_INTERVAL` seconds and triggers a full reconnect when fewer
than `ISOLATION_MIN_UNIQUE_PEERS` were seen. Both values are configurable;
set either to `0` to disable the detector. This is useful for small or
private swarms that legitimately hear from only one or two publishers.

## Configuration

Configuration is available via environment variables or equivalent CLI flags.
CLI flags override environment variables. Use `podping-gossipwatcher --help`
for the full options list (`-h/--help`, `-v/-V/--version`).

| Variable | CLI flag | Default | Purpose |
|---|---|---|---|
| `BOOTSTRAP_PEER_IDS` | `--bootstrap-peer-ids` | 5 podping.cloud writer nodes | Comma-separated iroh node IDs to join directly. Set to an empty string to rely solely on `KNOWN_PEERS_FILE` and inbound connections |
| `IROH_NODE_KEY_FILE` | `--iroh-node-key-file` | `gossip_listener_node.key` | Iroh transport key (created with mode `0600` if missing) |
| `KNOWN_PEERS_FILE` | `--known-peers-file` | `gossip_listener_known_peers.txt` | Learned-peer cache for fast restarts (max 15) |
| `TRUSTED_PUBLISHERS_FILE` | `--trusted-publishers-file` | `trusted_publishers.txt` | ed25519 pubkeys allowed to publish; missing/unreadable/malformed aborts startup unless `ALLOW_UNTRUSTED`, empty file means deny-all |
| `TRUSTED_MONITORS_FILE` | `--trusted-monitors-file` | `trusted_monitors.txt` | Pubkeys allowed to send swarm-management (`peer_suggest`) messages |
| `PEER_ANNOUNCE_INTERVAL` | `--peer-announce-interval` | `300` | Seconds between self-announcements (`0` disables) |
| `PEER_ENDORSE_INTERVAL` | `--peer-endorse-interval` | `45` | Seconds between trust endorsements (`0` disables) |
| `ISOLATION_CHECK_INTERVAL` | `--isolation-check-interval` | `300` | Seconds between isolation checks (`0` disables) |
| `ISOLATION_MIN_UNIQUE_PEERS` | `--isolation-min-unique-peers` | `3` | Unique notification sources required per check; below this triggers a reconnect (`0` disables) |
| `ARCHIVE_ENABLED` | `--archive-enabled` (alias `--archive`) | `false` | Archive notifications to SQLite |
| `ARCHIVE_PATH` | `--archive-path` | `listener_archive.db` | SQLite archive location |
| `ARCHIVE_RETENTION_DAYS` | `--archive-retention-days` | `0` | Delete archived notifications older than this many days at startup and every 6 hours (`0` disables) |
| `CATCHUP_ENABLED` | `--catchup-enabled` (alias `--catchup`) | `false` | Fetch missed notifications from peer archives on join |
| `SSE_ENABLED` | `--sse-enabled` (alias `--sse`) | `false` | Serve notifications as SSE |
| `SSE_BIND_ADDR` | `--sse-bind-addr` | `0.0.0.0:8089` | SSE listen address (invalid values abort startup) |
| `SSE_BUFFER_SIZE` | `--sse-buffer-size` | `1000` | Replay-ring size, `1`–`10000` |
| `ALLOW_UNTRUSTED` | `--allow-untrusted` | `false` | Accept any sender with a valid ed25519 signature (never unsigned) and allow startup without a usable trust file |
| `NODE_FRIENDLY_NAME` | `--node-friendly-name` | (unset) | Human-readable name shown to the rest of the swarm |
| `TRACE_FD3` | `--trace-fd3` | (off) | Send tracing output to file descriptor 3 instead of stderr |
| `GOSSIP_KEY_SEED` | (env only) | (unset) | Derive the node key deterministically from an operator secret instead of reading a key file |
| `GOSSIP_KEY_DISCRIMINATOR` | (env only) | `$HOSTNAME` / kernel hostname | Per-instance suffix for `GOSSIP_KEY_SEED`; required if no hostname is available |
| `PODPING_MEMWATCH` | (env only) | enabled | Set to `off` to disable the memory watchdog |
| `PODPING_MEM_SOFT_MB` | (env only) | scaled from effective memory | Soft RSS ceiling in MB; crossing it recycles the iroh endpoint |
| `PODPING_MEM_HARD_MB` | (env only) | scaled from effective memory | Hard RSS ceiling in MB; crossing it re-execs the process |
| `PODPING_WATCHDOG_RESTARTS` | (env only) | `0` | Internal counter set by the watchdog's re-exec; not normally set by operators |
| `RUST_LOG` | (env only) | (unset) | `tracing-subscriber` filter for debug logging |

### Memory watchdog

The watcher carries an adaptive RSS watchdog for an upstream iroh path-open
leak. It samples `/proc/self/statm` every 500 ms and converts pages using the
runtime page size (`sysconf(_SC_PAGESIZE)`), so 64 KB-page arm64 kernels are
accounted correctly. Thresholds scale with host RAM capped by the cgroup
limit, with environment overrides available. Crossing the soft ceiling
recycles the iroh endpoint; crossing the hard ceiling — or failing to recover
after a soft breach — re-execs the process in place. This is why the process
may log `[MEMWATCH]` and restart itself without the container restarting.

### Catch-up and archive notes

Archive storage and catch-up internals are owned by a separate workstream.
Catch-up fetches bounded pages ordered by notification time (with a hard page
cap) and makes one attempt shortly after startup; it does not yet retry with
backoff, so a slow startup can leave a gap until the next restart. Archive-sync
responses are paginated and size-capped, and concurrent sync serving is
limited. `ARCHIVE_RETENTION_DAYS` (default `0`, disabled) deletes older archived
rows at startup and every 6 hours. `ARCHIVE_PATH` open failures log a warning
and continue without an archive rather than aborting startup.

`SIGTERM` (Docker/Kubernetes/systemd) and Ctrl-C both trigger graceful
shutdown; endpoint close is bounded so a stuck connection cannot hold the
process open indefinitely.

## Releases

Releases are tag-driven only:

1. Bump `version` in `podping-gossipwatcher/Cargo.toml` and merge to `main`.
2. Push a matching tag, e.g. `git tag v0.15.1 && git push origin v0.15.1`.
3. The release workflow cross-builds `x86_64-unknown-linux-gnu`,
   `aarch64-unknown-linux-gnu`, and `armv7-unknown-linux-gnueabihf`, creates a
   GitHub release with `.tar.gz` and `.sha256` assets, and publishes a
   multi-arch (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) container image.

Images are always pushed to
`ghcr.io/<owner>/podping-gossipwatcher` (the repository owner); Docker Hub
(`docker.io/podcastindexorg/podping-gossipwatcher`) is pushed too when the
`DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` secrets are configured. Stable tags
also move `:latest`; tags containing `alpha`, `beta`, or `rc` are published as
pre-releases and do not move `:latest`. Release runs are serialized per ref by
a workflow `concurrency` group.
