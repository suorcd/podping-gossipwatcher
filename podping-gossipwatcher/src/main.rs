mod archive;
mod memwatch;
mod sse;

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use std::io::Write;
use std::os::unix::io::FromRawFd;
use clap::Parser;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use futures_lite::StreamExt;
use iroh::protocol::Router;
use iroh::SecretKey;
use iroh_gossip::api::{Event, GossipReceiver, GossipSender};
use iroh_gossip::net::Gossip;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, Semaphore};

const TOPIC_STRING: &str = "gossipping/v1/all";
// First 32 bytes of SHA-512(TOPIC_STRING) — the same derivation dtt's
// RecordTopic used. Must never change: this is the wire-level gossip topic
// the deployed fleet is subscribed to.
const TOPIC_ID_BYTES: [u8; 32] = [
    0xd2, 0x50, 0x50, 0x12, 0x44, 0x19, 0xf4, 0xc5, 0x71, 0x18, 0xc5, 0x99,
    0xdc, 0xb8, 0x98, 0x53, 0x22, 0x42, 0xa2, 0x30, 0x62, 0xab, 0xc4, 0x24,
    0x80, 0x17, 0x01, 0x37, 0x7f, 0x36, 0xc8, 0xb5,
];
const DEFAULT_NODE_KEY_FILE: &str = "gossip_listener_node.key";
const DEFAULT_KNOWN_PEERS_FILE: &str = "gossip_listener_known_peers.txt";
const MAX_KNOWN_PEERS: usize = 15;
// Stable podping.cloud writer nodes, used when BOOTSTRAP_PEER_IDS is unset.
// Set BOOTSTRAP_PEER_IDS to override, or to an empty string to rely on
// inbound connections and the known-peers file only.
const DEFAULT_BOOTSTRAP_PEER_IDS: &str = concat!(
    "85db0701f52fddbe251734cff653aeed22e1b7f2dce4a190981afcb74df84b0e,",
    "8fd0624d8373fa42bbebe9dca14dcb36c2973aa78bac542e595660d68a594c8b,",
    "8f96a85f84a72dfea7a8730c165f797fe30427670560c05d43103b43deb30062,",
    "6cbec939629fde22956ff9c24b77388c9130e0419f878ac2d11c6d32a159d4b3,",
    "156a91eaa4266d0819c12c7ef80501d117932ebad9e069c1d77fe9012c77e52d"
);
const DEFAULT_TRUSTED_PUBLISHERS_FILE: &str = "trusted_publishers.txt";
const DEFAULT_TRUSTED_MONITORS_FILE: &str = "trusted_monitors.txt";
const DEFAULT_ARCHIVE_PATH: &str = "listener_archive.db";
const DEFAULT_PEER_ANNOUNCE_INTERVAL: u64 = 300;
const DEFAULT_PEER_ENDORSE_INTERVAL: u64 = 45;
const REBOOTSTRAP_TIMEOUT: u64 = 180;
const REJOIN_INTERVAL_SECS: u64 = 1800; // Re-join peers every 30 minutes to prevent topology drift
const DEFAULT_ISOLATION_CHECK_INTERVAL_SECS: u64 = 300; // Check for topology isolation every 5 minutes
const DEFAULT_ISOLATION_MIN_UNIQUE_PEERS: usize = 3;    // Minimum unique source peers to consider healthy
const ENDPOINT_RESET_AFTER_RECONNECTS: u32 = 3; // Create fresh endpoint after N consecutive reconnects
const RECONNECT_AFTER_FAILURES: u64 = 5;
const RECONNECT_SHUTDOWN_TIMEOUT_SECS: u64 = 30; // Cap on old gossip actor shutdown during reconnect
const RECONNECT_JOIN_TIMEOUT_SECS: u64 = 60;     // Cap on gossip re-join during reconnect; a hung join must not wedge the reconnect task
const ENDPOINT_CLOSE_TIMEOUT_SECS: u64 = 10;     // Cap on old endpoint close during fresh-endpoint reset
const PERIODIC_RESET_INTERVAL_SECS: u64 = 12 * 3600; // Recycle iroh endpoint every 12h to bound memory growth
const BROADCAST_TIMEOUT_SECS: u64 = 10;
const JOIN_PEERS_TIMEOUT_SECS: u64 = 10;
const ARCHIVE_SYNC_ALPN: &[u8] = b"/podping-archive-sync/1";
const DEFAULT_SSE_BIND_ADDR: &str = "0.0.0.0:8089";
const DEFAULT_SSE_BUFFER_SIZE: usize = 1000;

// Archive-sync resource bounds. Live gossip messages are capped at 64 KiB;
// catch-up must never accept more than that, and each request returns at most
// one bounded page so a large archive cannot be materialised in one go.
const MAX_GOSSIP_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_ARCHIVE_SYNC: usize = 4;
const ARCHIVE_SYNC_PAGE_SIZE: usize = archive::MAX_ARCHIVE_PAGE_SIZE;
const ARCHIVE_SYNC_IO_TIMEOUT_SECS: u64 = 15;
const ARCHIVE_SYNC_STREAM_TIMEOUT_SECS: u64 = 120;
const ARCHIVE_SYNC_IDLE_TIMEOUT_SECS: u64 = 30;
const ARCHIVE_SYNC_OFFSET_PROBE_MILLIS: u64 = 250;
const CATCHUP_MAX_PAGES: u32 = 1_000;
const CATCHUP_RETRY_ATTEMPTS: u32 = 5;
const CATCHUP_RETRY_BASE_SECS: u64 = 5;
const CATCHUP_RETRY_MAX_SECS: u64 = 300;
// Re-fetch a small tail of history on every restart. Catch-up is ordered by
// publisher-supplied notification timestamps, so a peer whose clock is behind
// ours (or a late-arriving row) could otherwise fall below the local cursor and
// never be fetched. Duplicate rows are ignored by content hash.
const CATCHUP_CURSOR_OVERLAP_SECS: u64 = 3600;
const ARCHIVE_RETENTION_SWEEP_SECS: u64 = 6 * 3600;

#[derive(Parser, Debug, Clone)]
#[command(
    name = env!("CARGO_PKG_NAME"),
    about = "iroh p2p gossip watcher for podping",
    version,
    disable_version_flag = true
)]
struct CliArgs {
    /// Print version information and exit (clap's built-in Version action).
    #[arg(short = 'v', short_alias = 'V', long = "version", action = clap::ArgAction::Version, help = "Print version information and exit")]
    _version: Option<bool>,

    #[arg(long, env = "BOOTSTRAP_PEER_IDS", default_value = DEFAULT_BOOTSTRAP_PEER_IDS)]
    bootstrap_peer_ids: String,

    #[arg(long, env = "IROH_NODE_KEY_FILE", default_value = DEFAULT_NODE_KEY_FILE)]
    iroh_node_key_file: String,

    #[arg(long, env = "KNOWN_PEERS_FILE", default_value = DEFAULT_KNOWN_PEERS_FILE)]
    known_peers_file: String,

    #[arg(long, env = "TRUSTED_PUBLISHERS_FILE", default_value = DEFAULT_TRUSTED_PUBLISHERS_FILE)]
    trusted_publishers_file: String,

    #[arg(long, env = "TRUSTED_MONITORS_FILE", default_value = DEFAULT_TRUSTED_MONITORS_FILE)]
    trusted_monitors_file: String,

    #[arg(long, env = "ALLOW_UNTRUSTED", value_parser = parse_boolish, num_args = 0..=1, default_missing_value = "true",
        help = "Accept any notification with a valid ed25519 signature, even if its sender is not in the trusted-publishers file. Never accepts unsigned notifications.")]
    allow_untrusted: Option<bool>,

    #[arg(long, env = "PEER_ANNOUNCE_INTERVAL", default_value_t = DEFAULT_PEER_ANNOUNCE_INTERVAL)]
    peer_announce_interval: u64,

    #[arg(long, env = "PEER_ENDORSE_INTERVAL", default_value_t = DEFAULT_PEER_ENDORSE_INTERVAL)]
    peer_endorse_interval: u64,

    #[arg(long, env = "ISOLATION_CHECK_INTERVAL", default_value_t = DEFAULT_ISOLATION_CHECK_INTERVAL_SECS)]
    isolation_check_interval: u64,

    #[arg(long, env = "ISOLATION_MIN_UNIQUE_PEERS", default_value_t = DEFAULT_ISOLATION_MIN_UNIQUE_PEERS)]
    isolation_min_unique_peers: usize,

    #[arg(long = "archive-enabled", visible_alias = "archive", env = "ARCHIVE_ENABLED", value_parser = parse_boolish, num_args = 0..=1, default_missing_value = "true")]
    archive_enabled: Option<bool>,

    #[arg(long, env = "ARCHIVE_PATH", default_value = DEFAULT_ARCHIVE_PATH)]
    archive_path: String,

    #[arg(long, env = "ARCHIVE_RETENTION_DAYS", default_value_t = 0)]
    archive_retention_days: u64,

    #[arg(long = "catchup-enabled", visible_alias = "catchup", env = "CATCHUP_ENABLED", value_parser = parse_boolish, num_args = 0..=1, default_missing_value = "true")]
    catchup_enabled: Option<bool>,

    #[arg(long = "sse-enabled", visible_alias = "sse", env = "SSE_ENABLED", value_parser = parse_boolish, num_args = 0..=1, default_missing_value = "true")]
    sse_enabled: Option<bool>,

    #[arg(long, env = "SSE_BIND_ADDR", default_value = DEFAULT_SSE_BIND_ADDR, value_parser = sse::parse_bind_addr)]
    sse_bind_addr: std::net::SocketAddr,

    #[arg(long, env = "SSE_BUFFER_SIZE", default_value_t = DEFAULT_SSE_BUFFER_SIZE, value_parser = parse_sse_buffer_size)]
    sse_buffer_size: usize,

    #[arg(long, env = "NODE_FRIENDLY_NAME")]
    node_friendly_name: Option<String>,

    #[arg(long, env = "TRACE_FD3", value_parser = parse_boolish, num_args = 0..=1, default_missing_value = "true")]
    trace_fd3: Option<bool>,
}

fn parse_sse_buffer_size(s: &str) -> Result<usize, String> {
    let size = s
        .trim()
        .parse::<usize>()
        .map_err(|e| format!("invalid SSE_BUFFER_SIZE '{s}': {e}"))?;
    sse::validate_buffer_size(size)
}

fn parse_boolish(s: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean value '{s}' (expected: true/false/1/0/yes/no)")),
    }
}

//Structs ------------------------------------------------------------------------------------------

// PeerAnnounce: periodic node ID announcement over gossip so that other nodes
// have a chance to see who is connected to the topic and save those as
// bootstrap nodes for later use.
// Also used for peer_endorse messages (trust propagation).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerAnnounce {
    #[serde(rename = "type")]
    msg_type: String,
    node_id: String,
    version: String,
    timestamp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_list: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    friendly_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cpu_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thread_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    neighbor_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uptime_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    msgs_received: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    msgs_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_msg_age_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reconnect_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    build_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    iroh_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    watchdog_restarts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint_resets: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    neighbors_direct: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    neighbors_relayed: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    neighbors: Option<Vec<String>>,
}

/// Runtime counters passed to PeerAnnounce for health reporting.
#[derive(Default, Clone)]
struct AnnounceMetrics {
    neighbor_count: Option<u32>,
    neighbors: Option<Vec<String>>,
    uptime_secs: Option<u64>,
    msgs_received: Option<u64>,
    msgs_sent: Option<u64>,
    last_msg_age_secs: Option<u64>,
    reconnect_count: Option<u64>,
    endpoint_resets: Option<u64>,
    neighbors_direct: Option<u32>,
    neighbors_relayed: Option<u32>,
}

// Canonical form for peer_endorse signing (alphabetical by serialized key name)
#[derive(Serialize)]
struct CanonicalPeerEndorse<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    friendly_name: Option<&'a str>,
    node_id: &'a str,
    node_list: &'a Vec<String>,
    sender: &'a str,
    timestamp: u64,
    #[serde(rename = "type")]
    msg_type: &'a str,
    version: &'a str,
}

// PeerSuggest: topology suggestion from a trusted gossip-monitor.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerSuggest {
    #[serde(rename = "type")]
    msg_type: String,
    sender: String,
    target_node_id: String,
    suggested_peers: Vec<String>,
    reason: String,
    timestamp: u64,
    signature: String,
}

#[derive(Serialize)]
struct CanonicalPeerSuggest<'a> {
    reason: &'a str,
    sender: &'a str,
    suggested_peers: &'a Vec<String>,
    target_node_id: &'a str,
    timestamp: u64,
    #[serde(rename = "type")]
    msg_type: &'a str,
}

impl PeerSuggest {
    fn verify_signature(&self) -> Result<bool, String> {
        let pubkey_bytes: [u8; 32] = hex::decode(&self.sender)
            .map_err(|e| format!("Bad sender hex: {e}"))?
            .try_into()
            .map_err(|_| "Sender not 32 bytes".to_string())?;
        let sig_bytes: [u8; 64] = hex::decode(&self.signature)
            .map_err(|e| format!("Bad signature hex: {e}"))?
            .try_into()
            .map_err(|_| "Signature not 64 bytes".to_string())?;

        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pubkey_bytes)
            .map_err(|e| format!("Bad pubkey: {e}"))?;
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        let canonical = CanonicalPeerSuggest {
            reason: &self.reason,
            sender: &self.sender,
            suggested_peers: &self.suggested_peers,
            target_node_id: &self.target_node_id,
            timestamp: self.timestamp,
            msg_type: &self.msg_type,
        };
        let canonical_bytes = serde_json::to_vec(&canonical).map_err(|e| format!("JSON error: {e}"))?;

        match verifying_key.verify(&canonical_bytes, &signature) {
            Ok(()) => Ok(true),
            Err(e) => Err(format!("Signature verification failed: {e}")),
        }
    }
}

impl PeerAnnounce {
    fn new(node_id: &str, version: &str, friendly_name: Option<String>, metrics: AnnounceMetrics) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (cpu_percent, memory_mb, thread_count) = Self::gather_metrics();
        Self {
            msg_type: "peer_announce".to_string(),
            node_id: node_id.to_string(),
            version: version.to_string(),
            timestamp,
            sender: None,
            node_list: None,
            signature: None,
            friendly_name,
            cpu_percent,
            memory_mb,
            thread_count,
            neighbor_count: metrics.neighbor_count,
            uptime_secs: metrics.uptime_secs,
            msgs_received: metrics.msgs_received,
            msgs_sent: metrics.msgs_sent,
            last_msg_age_secs: metrics.last_msg_age_secs,
            reconnect_count: metrics.reconnect_count,
            os: Some(std::env::consts::OS.to_string()),
            arch: Some(std::env::consts::ARCH.to_string()),
            build_type: Some(if cfg!(debug_assertions) { "debug" } else { "release" }.to_string()),
            iroh_version: option_env!("IROH_VERSION").map(str::to_string),
            watchdog_restarts: Some(memwatch::restart_count()),
            endpoint_resets: metrics.endpoint_resets,
            neighbors_direct: metrics.neighbors_direct,
            neighbors_relayed: metrics.neighbors_relayed,
            neighbors: metrics.neighbors,
        }
    }

    fn new_endorse(node_id: &str, version: &str, sender: &str, endorsed_keys: Vec<String>, friendly_name: Option<String>) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self {
            msg_type: "peer_endorse".to_string(),
            node_id: node_id.to_string(),
            version: version.to_string(),
            timestamp,
            sender: Some(sender.to_string()),
            node_list: Some(endorsed_keys),
            signature: None,
            friendly_name,
            cpu_percent: None,
            memory_mb: None,
            thread_count: None,
            neighbor_count: None,
            uptime_secs: None,
            msgs_received: None,
            msgs_sent: None,
            last_msg_age_secs: None,
            reconnect_count: None,
            os: None,
            arch: None,
            build_type: None,
            iroh_version: None,
            watchdog_restarts: None,
            endpoint_resets: None,
            neighbors_direct: None,
            neighbors_relayed: None,
            neighbors: None,
        }
    }

    /// Read CPU usage, RSS memory, and thread count from /proc/self.
    fn gather_metrics() -> (Option<f32>, Option<u64>, Option<u32>) {
        let thread_count = fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Threads:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<u32>().ok())
            });

        let memory_mb = fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmRSS:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb / 1024)
            });

        // CPU: read /proc/self/stat for utime+stime ticks, divide by uptime
        let cpu_percent = (|| {
            let stat = fs::read_to_string("/proc/self/stat").ok()?;
            let fields: Vec<&str> = stat.rsplit(')').next()?.split_whitespace().collect();
            // fields[11] = utime, fields[12] = stime (0-indexed after the closing paren)
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            let total_ticks = utime + stime;

            let uptime_str = fs::read_to_string("/proc/uptime").ok()?;
            let uptime_secs: f64 = uptime_str.split_whitespace().next()?.parse().ok()?;

            let start_time: u64 = fields.get(19)?.parse().ok()?;
            let ticks_per_sec: u64 = 100; // sysconf(_SC_CLK_TCK), almost always 100
            let process_secs = uptime_secs - (start_time as f64 / ticks_per_sec as f64);

            if process_secs > 0.0 {
                Some((total_ticks as f64 / ticks_per_sec as f64 / process_secs * 100.0) as f32)
            } else {
                None
            }
        })();

        (cpu_percent, memory_mb, thread_count)
    }

    fn canonical_endorse_bytes(&self) -> Vec<u8> {
        let canonical = CanonicalPeerEndorse {
            friendly_name: self.friendly_name.as_deref(),
            node_id: &self.node_id,
            node_list: self.node_list.as_ref().expect("node_list required for endorse"),
            sender: self.sender.as_ref().expect("sender required for endorse"),
            timestamp: self.timestamp,
            msg_type: &self.msg_type,
            version: &self.version,
        };
        serde_json::to_vec(&canonical).expect("Canonical JSON serialization should not fail")
    }

    fn sign_endorse(&mut self, signing_key: &SigningKey) {
        let canonical = self.canonical_endorse_bytes();
        let sig = signing_key.sign(&canonical);
        self.signature = Some(hex::encode(sig.to_bytes()));
    }

    fn verify_endorse_signature(&self) -> Result<bool, String> {
        let sig_hex = match &self.signature {
            Some(s) => s,
            None => return Ok(false),
        };
        let sender_hex = match &self.sender {
            Some(s) => s,
            None => return Err("No sender field".to_string()),
        };

        let pubkey_bytes: [u8; 32] = hex::decode(sender_hex)
            .map_err(|e| format!("Bad sender hex: {e}"))?
            .try_into()
            .map_err(|_| "Sender is not 32 bytes".to_string())?;

        let sig_bytes: [u8; 64] = hex::decode(sig_hex)
            .map_err(|e| format!("Bad signature hex: {e}"))?
            .try_into()
            .map_err(|_| "Signature is not 64 bytes".to_string())?;

        let verifying_key =
            VerifyingKey::from_bytes(&pubkey_bytes).map_err(|e| format!("Bad pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);

        let canonical = self.canonical_endorse_bytes();
        match verifying_key.verify(&canonical, &signature) {
            Ok(()) => Ok(true),
            Err(e) => Err(format!("Signature verification failed: {e}")),
        }
    }
}

//GossipNotification to match existing writer format
#[derive(Debug, Clone, Deserialize, Serialize)]
struct GossipNotification {
    version: String,
    sender: String,
    timestamp: u64,
    medium: String,
    reason: String,
    iris: Vec<String>,
    #[serde(default)]
    seq: Option<u64>,
    signature: Option<String>,
}

// Canonical form with fields in alphabetical order for signature verification
#[derive(Debug, Serialize)]
struct CanonicalNotification<'a> {
    iris: &'a Vec<String>,
    medium: &'a str,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
    sender: &'a str,
    timestamp: u64,
    version: &'a str,
}

impl GossipNotification {
    fn canonical_bytes(&self) -> Vec<u8> {
        let canonical = CanonicalNotification {
            iris: &self.iris,
            medium: &self.medium,
            reason: &self.reason,
            seq: self.seq,
            sender: &self.sender,
            timestamp: self.timestamp,
            version: &self.version,
        };
        serde_json::to_vec(&canonical).expect("Canonical JSON serialization should not fail")
    }

    fn verify_signature(&self) -> Result<bool, String> {
        let sig_hex = match &self.signature {
            Some(s) => s,
            None => return Ok(false),
        };

        let pubkey_bytes: [u8; 32] = hex::decode(&self.sender)
            .map_err(|e| format!("Bad sender hex: {e}"))?
            .try_into()
            .map_err(|_| "Sender is not 32 bytes".to_string())?;

        let sig_bytes: [u8; 64] = hex::decode(sig_hex)
            .map_err(|e| format!("Bad signature hex: {e}"))?
            .try_into()
            .map_err(|_| "Signature is not 64 bytes".to_string())?;

        let verifying_key =
            VerifyingKey::from_bytes(&pubkey_bytes).map_err(|e| format!("Bad pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);

        let canonical = self.canonical_bytes();
        match verifying_key.verify(&canonical, &signature) {
            Ok(()) => Ok(true),
            Err(e) => Err(format!("Signature verification failed: {e}")),
        }
    }
}

//ArchiveSyncHandler - serves archived notifications to peers over a custom ALPN protocol
#[derive(Debug, Clone)]
struct ArchiveSyncHandler {
    db: Arc<Mutex<archive::Archive>>,
    // Bounds how many peers can hold an archive-sync connection at once.
    sync_permits: Arc<Semaphore>,
}

/// Read exactly `buf.len()` bytes with a hard per-operation timeout. Without
/// this a peer can hold a handler slot open indefinitely by trickling bytes.
async fn read_exact_timed(
    recv: &mut iroh::endpoint::RecvStream,
    buf: &mut [u8],
    what: &str,
) -> Result<(), std::io::Error> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(ARCHIVE_SYNC_IO_TIMEOUT_SECS),
        recv.read_exact(buf),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("{what}: {e}"),
        )),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("{what}: timed out after {ARCHIVE_SYNC_IO_TIMEOUT_SECS}s"),
        )),
    }
}

async fn write_all_timed(
    send: &mut iroh::endpoint::SendStream,
    buf: &[u8],
    what: &str,
) -> Result<(), std::io::Error> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(ARCHIVE_SYNC_IO_TIMEOUT_SECS),
        send.write_all(buf),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            format!("{what}: {e}"),
        )),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("{what}: timed out after {ARCHIVE_SYNC_IO_TIMEOUT_SECS}s"),
        )),
    }
}

impl iroh::protocol::ProtocolHandler for ArchiveSyncHandler {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> Result<(), iroh::protocol::AcceptError> {
        // Reject before doing any work when the handler budget is exhausted.
        let permit = match self.sync_permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                eprintln!(
                    "\x1b[35m[SYNC] Rejecting archive-sync connection: {} concurrent handler(s) active\x1b[0m",
                    MAX_CONCURRENT_ARCHIVE_SYNC
                );
                connection.close(2u32.into(), b"busy");
                return Ok(());
            }
        };

        let result = self.serve_connection(&connection).await;
        // Explicitly close the connection so its QUIC receive buffer is freed
        // now rather than orphaned until the idle timeout fires. Dropping the
        // handle alone (the previous behavior) abandons the connection.
        connection.close(0u32.into(), b"sync complete");
        drop(permit);
        result
    }
}

impl ArchiveSyncHandler {
    /// Serve page requests on one connection until the peer goes away or the
    /// connection sits idle. Each page is bounded; the client sends a follow-up
    /// request (new bidi stream) to continue past a full page.
    async fn serve_connection(
        &self,
        connection: &iroh::endpoint::Connection,
    ) -> Result<(), iroh::protocol::AcceptError> {
        loop {
            let stream = tokio::time::timeout(
                std::time::Duration::from_secs(ARCHIVE_SYNC_IDLE_TIMEOUT_SECS),
                connection.accept_bi(),
            )
            .await;

            let (mut send, mut recv) = match stream {
                Ok(Ok(streams)) => streams,
                // Peer closed the connection, or the idle budget expired.
                Ok(Err(_)) | Err(_) => break,
            };

            match tokio::time::timeout(
                std::time::Duration::from_secs(ARCHIVE_SYNC_STREAM_TIMEOUT_SECS),
                self.sync_stream(&mut send, &mut recv),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    eprintln!("\x1b[35m[SYNC] Request failed: {}\x1b[0m", e);
                    break;
                }
                Err(_) => {
                    eprintln!(
                        "\x1b[35m[SYNC] Request timed out after {}s\x1b[0m",
                        ARCHIVE_SYNC_STREAM_TIMEOUT_SECS
                    );
                    break;
                }
            }
        }

        Ok(())
    }

    async fn sync_stream(
        &self,
        send: &mut iroh::endpoint::SendStream,
        recv: &mut iroh::endpoint::RecvStream,
    ) -> Result<(), std::io::Error> {
        // Read 8-byte big-endian u64 since_timestamp
        let mut ts_buf = [0u8; 8];
        read_exact_timed(recv, &mut ts_buf, "read timestamp").await?;
        let since = u64::from_be_bytes(ts_buf);

        // Optional 8-byte big-endian offset, appended by paginating clients.
        // Older clients send only the timestamp and finish the stream, which
        // makes this probe fail immediately and leaves offset at zero. Ignoring
        // the extra bytes also keeps old servers compatible with new clients.
        let mut offset = 0usize;
        let mut offset_buf = [0u8; 8];
        if let Ok(Ok(())) = tokio::time::timeout(
            std::time::Duration::from_millis(ARCHIVE_SYNC_OFFSET_PROBE_MILLIS),
            recv.read_exact(&mut offset_buf),
        )
        .await
        {
            offset = u64::from_be_bytes(offset_buf) as usize;
        }

        println!(
            "\x1b[36m[SYNC] Peer requested catch-up since {} ({}s ago), offset {}\x1b[0m",
            since,
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs().saturating_sub(since),
            offset
        );

        let payloads = {
            let db = self.db.lock().map_err(|e| {
                std::io::Error::other(format!("archive lock poisoned: {e}"))
            })?;
            let page_result = if offset == 0 {
                db.messages_since(since, ARCHIVE_SYNC_PAGE_SIZE)
            } else {
                db.messages_page(since, offset, ARCHIVE_SYNC_PAGE_SIZE)
            };
            page_result.map_err(|e| {
                std::io::Error::other(format!("archive query failed: {e}"))
            })?
        };

        let mut sent = 0usize;
        for payload in &payloads {
            // Defensive: messages_page already filters oversized legacy rows.
            if !archive_sync_payload_len_ok(payload.len()) {
                continue;
            }
            let len = (payload.len() as u32).to_be_bytes();
            write_all_timed(send, &len, "write length").await?;
            write_all_timed(send, payload, "write payload").await?;
            sent += 1;
        }

        // A zero-length frame marks a clean end of page. Old clients already
        // treat `len == 0` as end-of-stream, so this stays wire-compatible.
        write_all_timed(send, &0u32.to_be_bytes(), "write page terminator").await?;
        // `finish` is synchronous in iroh's SendStream API; it only marks the
        // stream complete locally.
        send.finish().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, format!("finish: {e}"))
        })?;

        println!(
            "\x1b[36m[SYNC] Sent {} archived notifications (page size {})\x1b[0m",
            sent, ARCHIVE_SYNC_PAGE_SIZE
        );

        Ok(())
    }
}

//Catch-up client - connects to a peer and downloads missed notifications
async fn run_catchup(
    endpoint: &iroh::Endpoint,
    since: u64,
    peers_file: &str,
    bootstrap_str: &str,
    neighbor_rx: &mut tokio::sync::mpsc::Receiver<iroh::EndpointId>,
    trusted_publishers: &Arc<RwLock<HashSet<String>>>,
    allow_untrusted: bool,
    last_notification_time: &Arc<AtomicU64>,
    db: &Option<Arc<Mutex<archive::Archive>>>,
    sse_bus: &Option<Arc<sse::SseBus>>,
    wait_for_neighbor: bool,
) -> bool {
    println!("\x1b[36m[CATCHUP] Starting catch-up from {}s ago\x1b[0m",
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs().saturating_sub(since));

    // Build candidate peer list
    let mut candidate_peers: Vec<iroh::EndpointId> = bootstrap_str
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let file_peers = load_known_peers(peers_file);
    for p in file_peers {
        if !candidate_peers.contains(&p) {
            candidate_peers.push(p);
        }
    }

    // Try each known peer
    let mut conn: Option<iroh::endpoint::Connection> = None;
    for peer_id in &candidate_peers {
        println!("\x1b[36m[CATCHUP] Trying peer {}...\x1b[0m", peer_id);
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            endpoint.connect(*peer_id, ARCHIVE_SYNC_ALPN),
        ).await {
            Ok(Ok(c)) => {
                println!("\x1b[32m[CATCHUP] Connected to {}\x1b[0m", peer_id);
                conn = Some(c);
                break;
            }
            Ok(Err(e)) => println!("\x1b[33m[CATCHUP] Peer {} refused: {}\x1b[0m", peer_id, e),
            Err(_) => println!("\x1b[33m[CATCHUP] Peer {} timed out\x1b[0m", peer_id),
        }
    }

    // Fallback: wait for first NeighborUp. Only the first attempt waits; a
    // retry should fail fast and let the backoff schedule the next attempt.
    if conn.is_none() && wait_for_neighbor {
        println!("\x1b[33m[CATCHUP] No known peers responded, waiting for NeighborUp...\x1b[0m");
        match tokio::time::timeout(
            std::time::Duration::from_secs(120),
            neighbor_rx.recv(),
        ).await {
            Ok(Some(peer_id)) => {
                println!("\x1b[36m[CATCHUP] Trying NeighborUp peer {}...\x1b[0m", peer_id);
                match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    endpoint.connect(peer_id, ARCHIVE_SYNC_ALPN),
                ).await {
                    Ok(Ok(c)) => {
                        println!("\x1b[32m[CATCHUP] Connected to {}\x1b[0m", peer_id);
                        conn = Some(c);
                    }
                    Ok(Err(e)) => println!("\x1b[35m[CATCHUP] NeighborUp peer refused: {}\x1b[0m", e),
                    Err(_) => println!("\x1b[35m[CATCHUP] NeighborUp peer timed out\x1b[0m"),
                }
            }
            Ok(None) => println!("\x1b[35m[CATCHUP] NeighborUp channel closed\x1b[0m"),
            Err(_) => println!("\x1b[35m[CATCHUP] Timed out waiting for NeighborUp\x1b[0m"),
        }
    }

    let conn = match conn {
        Some(c) => c,
        None => {
            println!("\x1b[35m[CATCHUP] No archive-sync peer available for this attempt.\x1b[0m");
            return false;
        }
    };

    // Ask for one bounded page at a time. The request stays compatible with
    // the original wire format: the first 8 bytes are the `since` timestamp;
    // paginating clients append an 8-byte row offset that old servers ignore.
    // Each response is a sequence of length-prefixed payloads, terminated by a
    // zero-length frame on new servers (old clients already stop on `len == 0`).
    //
    // The archive cursor is not advanced explicitly: it is MAX(notified_at) of
    // the rows we successfully stored. Because pages are ordered by
    // (notified_at, hash), a partial/interrupted catch-up always resumes at or
    // before the first unfetched row on the next start.
    let mut offset = 0usize;
    let mut total_received = 0u64;
    let mut accepted = 0u64;
    let mut pages = 0u32;
    let mut completed = false;
    let mut stop_reason = String::new();
    let mut prev_page_sig: Option<blake3::Hash> = None;

    loop {
        if pages >= CATCHUP_MAX_PAGES {
            stop_reason = format!("stopped after {CATCHUP_MAX_PAGES} pages");
            break;
        }
        pages += 1;

        let (mut send, mut recv) = match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            conn.open_bi(),
        )
        .await
        {
            Ok(Ok(streams)) => streams,
            Ok(Err(e)) => {
                stop_reason = format!("open stream failed: {e}");
                break;
            }
            Err(_) => {
                stop_reason = "open stream timed out".to_string();
                break;
            }
        };

        let mut request = [0u8; 16];
        request[..8].copy_from_slice(&since.to_be_bytes());
        request[8..].copy_from_slice(&(offset as u64).to_be_bytes());
        match tokio::time::timeout(
            std::time::Duration::from_secs(ARCHIVE_SYNC_IO_TIMEOUT_SECS),
            send.write_all(&request),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                stop_reason = format!("write request failed: {e}");
                break;
            }
            Err(_) => {
                stop_reason = "write request timed out".to_string();
                break;
            }
        }
        let _ = send.finish();

        let page_started = Instant::now();
        let mut page_count = 0usize;
        let mut page_hasher = blake3::Hasher::new();
        let mut saw_terminator = false;
        let mut clean_stream_end = false;
        let mut page_error: Option<String> = None;

        loop {
            if page_started.elapsed()
                > std::time::Duration::from_secs(ARCHIVE_SYNC_STREAM_TIMEOUT_SECS)
            {
                page_error = Some(format!(
                    "page timed out after {}s",
                    ARCHIVE_SYNC_STREAM_TIMEOUT_SECS
                ));
                break;
            }

            let mut len_buf = [0u8; 4];
            match tokio::time::timeout(
                std::time::Duration::from_secs(ARCHIVE_SYNC_IO_TIMEOUT_SECS),
                recv.read_exact(&mut len_buf),
            )
            .await
            {
                Ok(Ok(())) => {}
                // A clean stream finish is how pre-pagination servers (which
                // send no zero-length terminator) end a response.
                Ok(Err(iroh::endpoint::ReadExactError::FinishedEarly(_))) => {
                    clean_stream_end = true;
                    break;
                }
                Ok(Err(e)) => {
                    page_error = Some(format!("read length failed: {e}"));
                    break;
                }
                Err(_) => {
                    page_error = Some(format!(
                        "read length timed out after {}s",
                        ARCHIVE_SYNC_IO_TIMEOUT_SECS
                    ));
                    break;
                }
            }

            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 {
                saw_terminator = true;
                break;
            }
            // Reject before allocating: the live gossip transport caps
            // messages at 64 KiB, so anything larger is not a valid podping.
            if !archive_sync_payload_len_ok(len) {
                page_error = Some(format!(
                    "peer sent an invalid {len}-byte payload (max {MAX_GOSSIP_MESSAGE_BYTES})"
                ));
                break;
            }

            let mut payload = vec![0u8; len];
            match tokio::time::timeout(
                std::time::Duration::from_secs(ARCHIVE_SYNC_IO_TIMEOUT_SECS),
                recv.read_exact(&mut payload),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    page_error = Some(format!("read payload failed: {e}"));
                    break;
                }
                Err(_) => {
                    page_error = Some(format!(
                        "read payload timed out after {}s",
                        ARCHIVE_SYNC_IO_TIMEOUT_SECS
                    ));
                    break;
                }
            }

            // Count every frame, including ones we filter out: the server's
            // page offset advances by rows sent, not rows accepted.
            page_count += 1;
            total_received += 1;
            page_hasher.update(&payload);

            let authorized = {
                let tp = trusted_publishers.read().unwrap();
                parse_authorized_notification(&payload, &tp, allow_untrusted)
            };
            if let Some(notif) = authorized {
                let sender_display = sender_prefix(&notif.sender);
                let json = print_notification(&notif, &sender_display);
                if let Some(ref bus) = sse_bus {
                    bus.publish(json);
                }
                if let Some(ref db_arc) = db {
                    let db_lock = db_arc.lock().unwrap();
                    match db_lock.store(
                        &payload,
                        &notif.sender,
                        &notif.medium,
                        &notif.reason,
                        notif.timestamp,
                        notif.iris.len(),
                    ) {
                        Ok(true) => println!("\x1b[36m[ARCHIVE] Stored (catchup)\x1b[0m"),
                        Ok(false) => {}
                        Err(e) => eprintln!("\x1b[35m[WARN] Archive error: {}\x1b[0m", e),
                    }
                }
                accepted += 1;
            }
        }

        if let Some(err) = page_error {
            stop_reason = err;
            break;
        }

        if page_count < ARCHIVE_SYNC_PAGE_SIZE {
            // Short page (including an explicit empty page) is the end of the
            // available history for this `since` value.
            completed = true;
            break;
        }

        let page_sig = page_hasher.finalize();
        if prev_page_sig == Some(page_sig) {
            stop_reason =
                "peer returned an identical page; it likely ignores the pagination offset (old version)"
                    .to_string();
            break;
        }
        prev_page_sig = Some(page_sig);

        // Do not advance the offset unless the whole page was consumed. On a
        // mid-page failure the next start re-queries from the last stored
        // notification timestamp instead of skipping the remainder.
        if saw_terminator || clean_stream_end {
            offset = offset.saturating_add(page_count);
        } else {
            stop_reason = "page ended unexpectedly".to_string();
            break;
        }
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    if accepted > 0 {
        last_notification_time.store(now, Ordering::Relaxed);
    }
    if completed {
        println!(
            "\x1b[32m[CATCHUP] Catch-up complete: received {} notifications ({} accepted, {} page(s))\x1b[0m",
            total_received, accepted, pages
        );
    } else {
        eprintln!(
            "\x1b[33m[CATCHUP] Catch-up incomplete after {} page(s): received {} notifications ({} accepted); {}. \
             Archive cursor stays at the last stored notification and will resume on the next start.\x1b[0m",
            pages, total_received, accepted, stop_reason
        );
    }
    conn.close(
        if completed { 0u32 } else { 1u32 }.into(),
        if completed {
            b"catchup complete".as_slice()
        } else {
            b"catchup incomplete".as_slice()
        },
    );
    true
}

//Main ---------------------------------------------------------------------------------------------
fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async_main(args))
}

async fn async_main(args: CliArgs) -> anyhow::Result<()> {
    // Write tracing output to fd 3 only if TRACE_FD3=1 and fd 3 is a pipe or
    // regular file, otherwise stderr. Uses a non-blocking writer so log spam
    // (e.g., iroh path exhaustion retries) can't starve the tokio runtime.
    // Usage: TRACE_FD3=1 RUST_LOG=debug ./gossip-listener 3>trace.log
    let trace_writer: Box<dyn std::io::Write + Send + Sync> = unsafe {
        let mut stat: libc::stat = std::mem::zeroed();
        let fd3_ok = args.trace_fd3.unwrap_or(false)
            && libc::fstat(3, &mut stat) == 0
            && {
                let ft = stat.st_mode & libc::S_IFMT;
                ft == libc::S_IFIFO || ft == libc::S_IFREG
            };
        if fd3_ok {
            Box::new(std::fs::File::from_raw_fd(3))
        } else {
            Box::new(std::io::stderr())
        }
    };
    let (non_blocking, _guard) = tracing_appender::non_blocking(trace_writer);
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(non_blocking)
        .init();

    // Register SIGTERM early so a container stop during startup is not lost.
    // The handler is only awaited at the end of startup, which is fine: tokio
    // buffers the notification until then.
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    // WORKAROUND: iroh-quinn 0.16.1 panic resilience
    // iroh-quinn has a bug where a connection panic triggers a double-panic abort
    // (first panic poisons a mutex, destructor panics acquiring it, Rust aborts).
    // This hook logs the iroh-quinn context clearly before the inevitable abort so
    // operators can distinguish it from application bugs. Docker restart: unless-stopped
    // handles the actual recovery. Remove this when iroh-quinn is updated past 0.16.1.
    std::panic::set_hook(Box::new(|info| {
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown".to_string()
        };
        let location = info.location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".to_string());
        let is_iroh = location.contains("iroh-quinn") || payload.contains("drained connections");
        let is_actor_shutdown = payload.contains("actor stopped")
            || payload.contains("must not be polled after");
        if is_iroh {
            eprintln!("\x1b[1;31m[PANIC] Known iroh-quinn 0.16.1 bug at {}: {}\x1b[0m", location, payload);
            eprintln!("\x1b[1;31m[PANIC] This is an upstream bug, not a gossip-listener issue. Process will restart via Docker.\x1b[0m");
        } else if is_actor_shutdown {
            eprintln!("\x1b[33m[SHUTDOWN] DTT actor stopped (normal during shutdown)\x1b[0m");
        } else {
            eprintln!("\x1b[1;31m[PANIC] at {}: {}\x1b[0m", location, payload);
            let bt = std::backtrace::Backtrace::force_capture();
            eprintln!("{}", bt);
        }
    }));
    // END WORKAROUND

    println!("{} v{}\n", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));

    // Configure from CLI and environment (CLI overrides environment)
    let bootstrap_peer_ids_str = args.bootstrap_peer_ids;
    let node_key_file = args.iroh_node_key_file;
    let peers_file = args.known_peers_file;
    let trusted_publishers_file = args.trusted_publishers_file;
    let peer_endorse_interval: u64 = args.peer_endorse_interval;
    let archive_enabled = args.archive_enabled.unwrap_or(false);
    let archive_path = args.archive_path;
    let archive_retention_days = args.archive_retention_days;

    let allow_untrusted = args.allow_untrusted.unwrap_or(false);
    let trusted_publishers = Arc::new(RwLock::new(resolve_trusted_publishers(
        &trusted_publishers_file,
        allow_untrusted,
    )?));

    let trusted_monitors_file = args.trusted_monitors_file;
    let trusted_monitors: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(
        // Monitors only gate optional topology suggestions, so an unusable file
        // disables them (fail closed) instead of preventing startup.
        match load_trusted_keys(&trusted_monitors_file) {
            Ok(keys) => keys,
            Err(e) => {
                eprintln!("\x1b[33m[WARN] {e}; trusted monitors disabled\x1b[0m");
                HashSet::new()
            }
        }
    ));

    // Optionally open SQLite archive
    let db: Option<Arc<Mutex<archive::Archive>>> = if archive_enabled {
        match archive::Archive::open(&archive_path) {
            Ok(a) => {
                println!("  Archive DB ready: {}", archive_path);
                Some(Arc::new(Mutex::new(a)))
            }
            Err(e) => {
                eprintln!("\x1b[35m[WARN] Failed to open archive DB: {}\x1b[0m", e);
                None
            }
        }
    } else {
        None
    };

    let catchup_enabled = args.catchup_enabled.unwrap_or(false);

    let sse_enabled = args.sse_enabled.unwrap_or(false);
    // Parsed and range-checked by clap (`SSE_BIND_ADDR` / `SSE_BUFFER_SIZE`),
    // so a bad value is a startup error rather than a silent fallback.
    let sse_bind_addr = args.sse_bind_addr;
    let sse_buffer_size: usize = args.sse_buffer_size;
    let isolation_check_interval: u64 = args.isolation_check_interval;
    let isolation_min_unique_peers: usize = args.isolation_min_unique_peers;
    // Used by the reconnect task to decide when a series of reconnects has
    // stabilized. Zero disables the detector, not this stability window.
    let reconnect_stability_interval = if isolation_check_interval == 0 {
        DEFAULT_ISOLATION_CHECK_INTERVAL_SECS
    } else {
        isolation_check_interval
    };

    let friendly_name: Option<String> = args.node_friendly_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 64 {
                eprintln!("  Warning: NODE_FRIENDLY_NAME truncated to 64 characters");
                s.chars().take(64).collect::<String>()
            } else {
                s
            }
        });

    println!("  Topic: \"{}\"", TOPIC_STRING);
    println!("  Archive:      {}", if archive_enabled { &archive_path } else { "disabled" });
    println!(
        "  Archive retention: {}",
        if archive_retention_days == 0 {
            "disabled".to_string()
        } else {
            format!("{} day(s)", archive_retention_days)
        }
    );
    println!("  Catch-up:     {}", if catchup_enabled { "enabled" } else { "disabled" });
    if sse_enabled {
        println!("  SSE:          {} (replay buffer: {})", sse_bind_addr, sse_buffer_size);
    } else {
        println!("  SSE:          disabled");
    }
    if isolation_check_interval == 0 || isolation_min_unique_peers == 0 {
        println!("  Isolation:    disabled");
    } else {
        println!(
            "  Isolation:    reconnect if <{} unique peers per {}s",
            isolation_min_unique_peers, isolation_check_interval
        );
    }
    if let Some(ref name) = friendly_name {
        println!("  Friendly name: {}", name);
    }
    println!("  Trusted publishers file: {}", trusted_publishers_file);
    {
        let tp = trusted_publishers.read().unwrap();
        if allow_untrusted {
            println!("  Trust policy: allow-untrusted (any valid ed25519 signature is accepted)");
        } else if tp.is_empty() {
            println!("  Trust policy: deny-all (trusted publishers file contains no keys)");
            eprintln!(
                "\x1b[33m[WARN] No trusted publishers configured; all notifications will be rejected. Populate {} or pass --allow-untrusted to accept any valid signature.\x1b[0m",
                trusted_publishers_file
            );
        } else {
            println!("  Trust policy: trusted publishers only ({} senders)", tp.len());
        }
    }
    println!("  Trusted monitors: {}", trusted_monitors.read().unwrap().len());

    // Start SSE server if enabled. Binding is awaited before the rest of the
    // app starts, so an unavailable port aborts startup.
    let sse_bus: Option<Arc<sse::SseBus>> = if sse_enabled {
        Some(sse::start_sse_server(sse_bind_addr, sse_buffer_size).await?)
    } else {
        None
    };

    //Set up Iroh context
    let node_key = match env::var("GOSSIP_KEY_SEED").ok().filter(|s| !s.trim().is_empty()) {
        Some(seed) => {
            let disc = choose_discriminator(
                env::var("GOSSIP_KEY_DISCRIMINATOR").ok(),
                env::var("HOSTNAME").ok(),
                fs::read_to_string("/proc/sys/kernel/hostname").ok(),
            )
            .ok_or_else(|| anyhow::anyhow!(
                "GOSSIP_KEY_SEED is set but no discriminator found; set GOSSIP_KEY_DISCRIMINATOR (or HOSTNAME)"
            ))?;
            println!("  Deriving node key from GOSSIP_KEY_SEED (discriminator: {})", disc);
            SecretKey::from_bytes(&derive_key_from_seed(&seed, &disc))
        }
        None => load_or_create_node_key(&node_key_file)?,
    };
    let node_key_bytes = node_key.to_bytes();
    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(node_key)
        .bind()
        .await?;

    // Create ed25519 signing key for peer_endorse messages (derived from node key)
    let signing_key = SigningKey::from_bytes(&node_key_bytes);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    //Self assign an Iroh node id
    let my_node_id = endpoint.id();
    let peer_names: Arc<RwLock<HashMap<String, PeerNameEntry>>> = Arc::new(RwLock::new(HashMap::new()));
    println!("  Iroh Node ID: {}", my_node_id);
    println!("  Sender pubkey: {}", pubkey_hex);

    //Launch Iroh modules
    let gossip = Gossip::builder()
        .max_message_size(65536)
        .spawn(endpoint.clone());
    let mut router_builder = Router::builder(endpoint.clone())
        .accept(iroh_gossip::ALPN, gossip.clone());
    // Shared across router replacements after a reconnect so the limit holds
    // for the lifetime of the process.
    let archive_sync_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_ARCHIVE_SYNC));

    if let Some(ref db_arc) = db {
        let handler = ArchiveSyncHandler {
            db: db_arc.clone(),
            sync_permits: archive_sync_permits.clone(),
        };
        router_builder = router_builder.accept(ARCHIVE_SYNC_ALPN, handler);
        println!("  Archive sync: serving on ALPN {}", std::str::from_utf8(ARCHIVE_SYNC_ALPN).unwrap());
    }

    let router = router_builder.spawn();

    let topic_id = iroh_gossip::proto::TopicId::from(TOPIC_ID_BYTES);
    println!("  Topic ID: {}", hex::encode(TOPIC_ID_BYTES));

    let bootstrap_peers = gather_bootstrap_peers(&bootstrap_peer_ids_str, &peers_file, my_node_id);
    if bootstrap_peers.is_empty() {
        println!("  Warning: no bootstrap peers configured — waiting for inbound connections only.");
    } else {
        println!("  Subscribing with {} bootstrap peers...", bootstrap_peers.len());
    }
    let topic = gossip.subscribe(topic_id, bootstrap_peers).await?;
    let (gossip_sender, gossip_receiver) = topic.split();
    println!("  Subscribed to gossip topic.");

    // Shared sender so all tasks use the same sender (and reconnect can replace it)
    let shared_sender: Arc<tokio::sync::RwLock<GossipSender>> =
        Arc::new(tokio::sync::RwLock::new(gossip_sender));
    // Track the current Gossip actor so reconnect can shut down the old one
    let shared_gossip: Arc<tokio::sync::RwLock<Gossip>> =
        Arc::new(tokio::sync::RwLock::new(gossip));
    let broadcast_failures = Arc::new(AtomicU64::new(0));
    let notifications_received = Arc::new(AtomicU64::new(0));
    let reconnect_count = Arc::new(AtomicU64::new(0));
    let neighbor_count = Arc::new(AtomicU32::new(0));
    let neighbor_ids: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(HashSet::new()));
    let unique_sources: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let last_seq_per_sender: Arc<Mutex<HashMap<String, SenderSequence>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let start_instant = std::time::Instant::now();
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let reconnect_requested = Arc::new(AtomicBool::new(false));
    let reconnect_notify = Arc::new(Notify::new());
    let force_endpoint_reset = Arc::new(AtomicBool::new(false));
    let endpoint_reset_count = Arc::new(AtomicU64::new(0));
    // Current endpoint handle, replaced by the reconnect task on endpoint recycles
    // so the announce task can query path info on the live endpoint
    let shared_endpoint: Arc<tokio::sync::RwLock<iroh::Endpoint>> =
        Arc::new(tokio::sync::RwLock::new(endpoint.clone()));
    let receive_generation = Arc::new(AtomicU64::new(0));

    // --- Optional archive retention ---
    if archive_retention_days > 0 {
        if let Some(ref db_arc) = db {
            let retention_secs = archive_retention_days.saturating_mul(86_400);
            let run_cleanup = |db_arc: &Arc<Mutex<archive::Archive>>| {
                let cutoff = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    .saturating_sub(retention_secs);
                match db_arc.lock() {
                    Ok(archive) => match archive.cleanup_older_than(cutoff) {
                        Ok(removed) => {
                            println!(
                                "[ARCHIVE] Retention cleanup removed {} message(s) older than {} day(s)",
                                removed, archive_retention_days
                            );
                        }
                        Err(e) => {
                            eprintln!("\x1b[35m[WARN] Archive retention cleanup failed: {}\x1b[0m", e)
                        }
                    },
                    Err(e) => {
                        eprintln!("\x1b[35m[WARN] Archive lock poisoned during retention: {}\x1b[0m", e)
                    }
                }
            };

            run_cleanup(db_arc);

            let cleanup_db = db_arc.clone();
            let cleanup_shutdown = shutdown_flag.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(
                        ARCHIVE_RETENTION_SWEEP_SECS,
                    ))
                    .await;
                    if cleanup_shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    let cutoff = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs()
                        .saturating_sub(retention_secs);
                    match cleanup_db.lock() {
                        Ok(archive) => match archive.cleanup_older_than(cutoff) {
                            Ok(removed) if removed > 0 => {
                                println!(
                                    "[ARCHIVE] Retention cleanup removed {} message(s)",
                                    removed
                                );
                            }
                            Ok(_) => {}
                            Err(e) => eprintln!(
                                "\x1b[35m[WARN] Archive retention cleanup failed: {}\x1b[0m",
                                e
                            ),
                        },
                        Err(e) => eprintln!(
                            "\x1b[35m[WARN] Archive lock poisoned during retention: {}\x1b[0m",
                            e
                        ),
                    }
                }
            });
        }
    }

    // --- Adaptive memory watchdog (iroh #4390 leak mitigation) ---
    if memwatch::enabled() {
        let (thresholds, source) = memwatch::thresholds_from_env();
        let restarts = memwatch::restart_count();
        println!(
            "  Memory watchdog: soft {}MB (endpoint recycle) / hard {}MB (self-restart) — {}{}",
            thresholds.soft / (1024 * 1024),
            thresholds.hard / (1024 * 1024),
            source,
            if restarts > 0 { format!("; watchdog restarts so far: {}", restarts) } else { String::new() },
        );
        memwatch::spawn(
            thresholds,
            force_endpoint_reset.clone(),
            reconnect_requested.clone(),
            reconnect_notify.clone(),
            shutdown_flag.clone(),
        );
    } else {
        println!("  Memory watchdog: disabled (PODPING_MEMWATCH=off)");
    }

    // --- Re-bootstrap watchdog timer ---
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let last_notification_time = Arc::new(AtomicU64::new(now_secs));

    //Periodically announce ourselves to the topic for the bootstrapping benefit of others
    let peer_announce_interval: u64 = args.peer_announce_interval;
    println!("  Announce interval: {}s", peer_announce_interval);
    println!("  Endorse interval: {}s", peer_endorse_interval);

    if peer_announce_interval > 0 {
        let announce_shared = shared_sender.clone();
        let announce_failures = broadcast_failures.clone();
        let announce_node_id = my_node_id.to_string();
        let announce_friendly = friendly_name.clone();
        let announce_notifs = notifications_received.clone();
        let announce_last_notif = last_notification_time.clone();
        let announce_reconnects = reconnect_count.clone();
        let announce_neighbors = neighbor_count.clone();
        let announce_neighbor_ids = neighbor_ids.clone();
        let announce_ep_resets = endpoint_reset_count.clone();
        let announce_endpoint = shared_endpoint.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(peer_announce_interval)).await;
                let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                let last_notif = announce_last_notif.load(Ordering::Relaxed);
                let neighbor_list: Vec<String> =
                    announce_neighbor_ids.read().unwrap().iter().cloned().collect();
                let ep = announce_endpoint.read().await.clone();
                let (direct, relayed) = classify_neighbor_paths(&ep, &neighbor_list).await;
                let metrics = AnnounceMetrics {
                    neighbor_count: Some(announce_neighbors.load(Ordering::Relaxed)),
                    neighbors: Some(neighbor_list),
                    uptime_secs: Some(start_instant.elapsed().as_secs()),
                    msgs_received: Some(announce_notifs.load(Ordering::Relaxed)),
                    msgs_sent: None,
                    last_msg_age_secs: Some(now_secs.saturating_sub(last_notif)),
                    reconnect_count: Some(announce_reconnects.load(Ordering::Relaxed)),
                    endpoint_resets: Some(announce_ep_resets.load(Ordering::Relaxed)),
                    neighbors_direct: Some(direct),
                    neighbors_relayed: Some(relayed),
                };
                let announce = PeerAnnounce::new(&announce_node_id, env!("CARGO_PKG_VERSION"), announce_friendly.clone(), metrics);
                match serde_json::to_vec(&announce) {
                    Ok(payload) => {
                        let sender = announce_shared.read().await;
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(BROADCAST_TIMEOUT_SECS),
                            sender.broadcast(payload.into()),
                        ).await {
                            Ok(Ok(_)) => {
                                announce_failures.store(0, Ordering::Relaxed);
                                println!("[info] Broadcast PeerAnnounce for {}", announce_node_id);
                            }
                            Ok(Err(e)) => {
                                let count = announce_failures.fetch_add(1, Ordering::Relaxed) + 1;
                                if count <= 3 {
                                    eprintln!("\x1b[35m[WARN] Failed to broadcast PeerAnnounce: {}\x1b[0m", e);
                                }
                            }
                            Err(_) => {
                                let count = announce_failures.fetch_add(1, Ordering::Relaxed) + 1;
                                if count <= 3 {
                                    eprintln!("\x1b[35m[WARN] PeerAnnounce broadcast timed out ({}s)\x1b[0m", BROADCAST_TIMEOUT_SECS);
                                }
                            }
                        }
                    }
                    Err(e) => eprintln!("[error] Failed to serialize PeerAnnounce: {}", e),
                }
            }
        });
    }

    // --- Periodic PeerEndorse broadcast task ---
    if peer_endorse_interval > 0 {
        let endorse_shared = shared_sender.clone();
        let endorse_failures = broadcast_failures.clone();
        let endorse_node_id = my_node_id.to_string();
        let endorse_pubkey = pubkey_hex.clone();
        let endorse_signing_key = signing_key.clone();
        let endorse_trusted = trusted_publishers.clone();
        let endorse_friendly = friendly_name.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(peer_endorse_interval)).await;
                let keys: Vec<String> = {
                    let tp = endorse_trusted.read().unwrap();
                    if tp.is_empty() {
                        continue;
                    }
                    tp.iter().cloned().collect()
                };
                let mut endorse = PeerAnnounce::new_endorse(
                    &endorse_node_id,
                    env!("CARGO_PKG_VERSION"),
                    &endorse_pubkey,
                    keys,
                    endorse_friendly.clone(),
                );
                endorse.sign_endorse(&endorse_signing_key);
                match serde_json::to_vec(&endorse) {
                    Ok(payload) => {
                        let sender = endorse_shared.read().await;
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(BROADCAST_TIMEOUT_SECS),
                            sender.broadcast(payload.into()),
                        ).await {
                            Ok(Ok(_)) => {
                                endorse_failures.store(0, Ordering::Relaxed);
                                println!("[info] Broadcast PeerEndorse ({} keys)", endorse.node_list.as_ref().map_or(0, |l| l.len()));
                            }
                            Ok(Err(e)) => {
                                let count = endorse_failures.fetch_add(1, Ordering::Relaxed) + 1;
                                if count <= 3 {
                                    eprintln!("\x1b[35m[WARN] Failed to broadcast PeerEndorse: {}\x1b[0m", e);
                                }
                            }
                            Err(_) => {
                                let count = endorse_failures.fetch_add(1, Ordering::Relaxed) + 1;
                                if count <= 3 {
                                    eprintln!("\x1b[35m[WARN] PeerEndorse broadcast timed out ({}s)\x1b[0m", BROADCAST_TIMEOUT_SECS);
                                }
                            }
                        }
                    }
                    Err(e) => eprintln!("[error] Failed to serialize PeerEndorse: {}", e),
                }
            }
        });
    }

    // --- Re-bootstrap watchdog: if no GossipNotification in 3 minutes, re-join peers ---
    {
        let watchdog_last = last_notification_time.clone();
        let watchdog_shared = shared_sender.clone();
        let watchdog_peers_file = peers_file.clone();
        let watchdog_bootstrap_str = bootstrap_peer_ids_str.clone();
        let watchdog_failures = broadcast_failures.clone();
        tokio::spawn(async move {
            let mut stall_count: u64 = 0;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(REBOOTSTRAP_TIMEOUT)).await;
                let last = watchdog_last.load(Ordering::Relaxed);
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                if now - last >= REBOOTSTRAP_TIMEOUT {
                    stall_count += 1;
                    println!("\x1b[33m[WATCHDOG] No gossip notifications for {}s, re-bootstrapping (stall #{})...\x1b[0m", now - last, stall_count);

                    let mut peers: Vec<iroh::EndpointId> = watchdog_bootstrap_str
                        .split(',')
                        .filter(|s| !s.trim().is_empty())
                        .filter_map(|s| s.trim().parse().ok())
                        .collect();
                    let file_peers = load_known_peers(&watchdog_peers_file);
                    for p in file_peers {
                        if !peers.contains(&p) {
                            peers.push(p);
                        }
                    }

                    if peers.is_empty() {
                        println!("\x1b[33m[WATCHDOG] No known peers to re-bootstrap with\x1b[0m");
                    } else {
                        println!("\x1b[33m[WATCHDOG] Re-joining {} peers...\x1b[0m", peers.len());
                        let sender = watchdog_shared.read().await;
                        if let Err(e) = join_peers_timeout(&sender, peers).await {
                            eprintln!("\x1b[35m[WARN] Re-bootstrap failed: {}\x1b[0m", e);
                        }
                    }

                    // If join_peers hasn't helped after two consecutive stalls, escalate to
                    // a full reconnect by tripping the reconnect monitor's threshold
                    if stall_count >= 2 {
                        println!("\x1b[33m[WATCHDOG] Stall persists after re-bootstrap, triggering full reconnect...\x1b[0m");
                        watchdog_failures.store(RECONNECT_AFTER_FAILURES, Ordering::Relaxed);
                        stall_count = 0;
                    }
                } else {
                    stall_count = 0;
                }
            }
        });
    }

    // --- Periodic re-join: proactively re-join peers to prevent gossip topology drift ---
    {
        let rejoin_shared = shared_sender.clone();
        let rejoin_peers_file = peers_file.clone();
        let rejoin_bootstrap_str = bootstrap_peer_ids_str.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(REJOIN_INTERVAL_SECS)).await;

                let mut peers: Vec<iroh::EndpointId> = rejoin_bootstrap_str
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .filter_map(|s| s.trim().parse().ok())
                    .collect();
                let file_peers = load_known_peers(&rejoin_peers_file);
                for p in file_peers {
                    if !peers.contains(&p) {
                        peers.push(p);
                    }
                }

                if !peers.is_empty() {
                    println!("\x1b[33m[REJOIN] Proactive re-join with {} peers to refresh gossip topology\x1b[0m", peers.len());
                    let sender = rejoin_shared.read().await;
                    if let Err(e) = join_peers_timeout(&sender, peers).await {
                        eprintln!("\x1b[35m[WARN] Periodic re-join failed: {}\x1b[0m", e);
                    }
                }
            }
        });
    }

    // --- Reconnection monitor: watches for consecutive broadcast failures ---
    {
        let reconnect_shutdown = shutdown_flag.clone();
        let reconnect_failures = broadcast_failures.clone();
        let reconnect_requested = reconnect_requested.clone();
        let reconnect_notify = reconnect_notify.clone();
        let reconnect_force_reset = force_endpoint_reset.clone();
        let reconnect_counter = reconnect_count.clone();
        let reconnect_neighbor_count = neighbor_count.clone();
        let reconnect_neighbor_ids = neighbor_ids.clone();
        let reconnect_unique_sources = unique_sources.clone();
        let reconnect_last_seq = last_seq_per_sender.clone();
        let reconnect_trusted_monitors = trusted_monitors.clone();
        let reconnect_shared = shared_sender.clone();
        let reconnect_gossip_handle = shared_gossip.clone();
        let reconnect_endpoint = endpoint.clone();
        let reconnect_ep_resets = endpoint_reset_count.clone();
        let reconnect_shared_endpoint = shared_endpoint.clone();
        let reconnect_node_key_bytes = node_key_bytes;
        let reconnect_bootstrap_ids = bootstrap_peer_ids_str.clone();
        let reconnect_peers_file = peers_file.clone();
        let reconnect_my_node_id = my_node_id;
        let reconnect_trusted = trusted_publishers.clone();
        let reconnect_trusted_file = trusted_publishers_file.clone();
        let reconnect_allow_untrusted = allow_untrusted;
        let reconnect_last_notif = last_notification_time.clone();
        let reconnect_peer_names = peer_names.clone();
        let reconnect_db = db.clone();
        let reconnect_sse_bus = sse_bus.clone();
        let reconnect_archive_permits = archive_sync_permits.clone();
        let reconnect_notif_count = notifications_received.clone();
        let reconnect_receive_generation = receive_generation.clone();
        tokio::spawn(async move {
            // Keep the router alive in this task; on reconnect we replace it
            // (dropping the old router aborts its accept loop without closing the endpoint)
            let mut _current_router = router;
            let mut _current_endpoint = reconnect_endpoint.clone();
            let mut last_reconnect = std::time::Instant::now();
            let mut consecutive_reconnects: u32 = 0;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
                    _ = reconnect_notify.notified() => {}
                }
                if reconnect_shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let failures = reconnect_failures.load(Ordering::Relaxed);
                let requested = reconnect_requested.swap(false, Ordering::Relaxed);
                let forced = reconnect_force_reset.swap(false, Ordering::Relaxed);
                if !(failures >= RECONNECT_AFTER_FAILURES || requested || forced) {
                    // No reconnect needed this cycle — gossip is stable
                    if consecutive_reconnects > 0
                        && last_reconnect.elapsed() > std::time::Duration::from_secs(reconnect_stability_interval)
                    {
                        consecutive_reconnects = 0;
                    }
                    continue;
                }
                {
                    // Reset failures immediately to prevent re-entrant reconnects
                    reconnect_failures.store(0, Ordering::Relaxed);

                    if !forced && last_reconnect.elapsed() < std::time::Duration::from_secs(30) {
                        eprintln!("\x1b[33m[RECONNECT] Skipping — reconnect cooldown active\x1b[0m");
                        continue;
                    }

                    consecutive_reconnects += 1;
                    if forced {
                        // Health-thread-driven recycle: force the fresh-endpoint branch
                        consecutive_reconnects = ENDPOINT_RESET_AFTER_RECONNECTS + 1;
                    }

                    // If we've reconnected multiple times without recovery, the endpoint
                    // itself may be degraded (e.g., iroh path exhaustion). Create a fresh one.
                    if consecutive_reconnects > ENDPOINT_RESET_AFTER_RECONNECTS {
                        eprintln!(
                            "\x1b[1;35m[RECONNECT] {} consecutive reconnects without recovery — creating fresh endpoint\x1b[0m",
                            consecutive_reconnects
                        );
                        let node_key = iroh::SecretKey::from_bytes(&reconnect_node_key_bytes);
                        match iroh::Endpoint::builder(iroh::endpoint::presets::N0)
                            .secret_key(node_key)
                            .bind()
                            .await
                        {
                            Ok(new_ep) => {
                                // Close the old endpoint and AWAIT it so its QUIC connections
                                // and receive buffers are actually freed. A detached close leaks
                                // the endpoint if it outlives a short timeout. Closing it before
                                // the gossip shutdown below also makes the actor's Disconnect
                                // sends fail fast instead of hanging.
                                let old_ep = _current_endpoint.clone();
                                _current_endpoint = new_ep;
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_secs(ENDPOINT_CLOSE_TIMEOUT_SECS),
                                    old_ep.close(),
                                )
                                .await;
                                reconnect_ep_resets.fetch_add(1, Ordering::Relaxed);
                                *reconnect_shared_endpoint.write().await = _current_endpoint.clone();
                                eprintln!("\x1b[32m[RECONNECT] Fresh endpoint created successfully.\x1b[0m");
                            }
                            Err(e) => {
                                eprintln!("\x1b[1;31m[RECONNECT] Failed to create fresh endpoint: {}. Reusing old one.\x1b[0m", e);
                            }
                        }
                    } else {
                        eprintln!("\x1b[1;31m[RECONNECT] {} consecutive broadcast failures — reconnecting gossip topic (attempt {})...\x1b[0m", failures, consecutive_reconnects);
                    }

                    // Shut down the old Gossip actor so it stops its connection loops and
                    // frees peer/topic state. Await it so the drain actually completes; the
                    // timeout is a safety net, not a silent discard — on timeout we log and
                    // fall through (the handle is replaced below and the endpoint is closed,
                    // so the actor still terminates once all handles are gone).
                    {
                        let old_gossip = reconnect_gossip_handle.read().await;
                        if tokio::time::timeout(
                            std::time::Duration::from_secs(RECONNECT_SHUTDOWN_TIMEOUT_SECS),
                            old_gossip.shutdown(),
                        )
                        .await
                        .is_err()
                        {
                            eprintln!(
                                "\x1b[33m[RECONNECT] Gossip shutdown timed out after {}s; dropping handle to force cleanup\x1b[0m",
                                RECONNECT_SHUTDOWN_TIMEOUT_SECS
                            );
                        }
                    }

                    // Spawn a fresh Gossip actor on the current endpoint
                    let new_gossip = Gossip::builder()
                        .max_message_size(65536)
                        .spawn(_current_endpoint.clone());
                    // Re-register the new gossip (and archive sync if active) with a fresh Router
                    let mut new_router_builder = Router::builder(_current_endpoint.clone())
                        .accept(iroh_gossip::ALPN, new_gossip.clone());
                    if let Some(ref db_arc) = reconnect_db {
                        let handler = ArchiveSyncHandler {
                            db: db_arc.clone(),
                            sync_permits: reconnect_archive_permits.clone(),
                        };
                        new_router_builder = new_router_builder.accept(ARCHIVE_SYNC_ALPN, handler);
                    }
                    // Replace the router: dropping the old one stops its accept loop,
                    // the new one routes incoming connections to the fresh actor
                    _current_router = new_router_builder.spawn();
                    // Time-capped (kept from v0.11.1): subscribe is near-instant, but the
                    // cap guards a sick gossip actor/endpoint from wedging this task.
                    let bootstrap_peers = gather_bootstrap_peers(
                        &reconnect_bootstrap_ids,
                        &reconnect_peers_file,
                        reconnect_my_node_id,
                    );
                    let join_result = tokio::time::timeout(
                        std::time::Duration::from_secs(RECONNECT_JOIN_TIMEOUT_SECS),
                        new_gossip.subscribe(
                            iroh_gossip::proto::TopicId::from(TOPIC_ID_BYTES),
                            bootstrap_peers,
                        ),
                    )
                    .await;
                    match join_result {
                        Ok(Ok(new_topic)) => {
                            let (new_sender, new_receiver) = new_topic.split();
                                // Replace the shared sender and gossip handle
                                {
                                    let mut sender_guard = reconnect_shared.write().await;
                                    *sender_guard = new_sender;
                                }
                                {
                                    let mut gossip_guard = reconnect_gossip_handle.write().await;
                                    *gossip_guard = new_gossip.clone();
                                }
                                reconnect_failures.store(0, Ordering::Relaxed);

                                // Spawn a fresh receive task
                                spawn_receive_task(
                                    new_receiver,
                                    reconnect_peers_file.clone(),
                                    reconnect_my_node_id,
                                    reconnect_trusted.clone(),
                                    reconnect_trusted_file.clone(),
                                    reconnect_allow_untrusted,
                                    reconnect_last_notif.clone(),
                                    reconnect_db.clone(),
                                    Arc::new(Mutex::new(None)),
                                    reconnect_peer_names.clone(),
                                    reconnect_sse_bus.clone(),
                                    reconnect_notif_count.clone(),
                                    reconnect_failures.clone(),
                                    reconnect_requested.clone(),
                                    reconnect_notify.clone(),
                                    reconnect_receive_generation.clone(),
                                    reconnect_receive_generation.fetch_add(1, Ordering::Relaxed) + 1,
                                    reconnect_shutdown.clone(),
                                    reconnect_neighbor_count.clone(),
                                    reconnect_neighbor_ids.clone(),
                                    reconnect_unique_sources.clone(),
                                    reconnect_last_seq.clone(),
                                    reconnect_trusted_monitors.clone(),
                                    reconnect_shared.clone(),
                                );

                                // Reset neighbor tracking — fresh subscription starts with 0 neighbors
                                reconnect_neighbor_ids.write().unwrap().clear();
                                // Reset neighbor count
                                reconnect_neighbor_count.store(0, Ordering::Relaxed);
                                last_reconnect = std::time::Instant::now();
                                reconnect_counter.fetch_add(1, Ordering::Relaxed);
                                // Don't reset consecutive_reconnects here — wait for the
                                // isolation detector to confirm we're actually receiving.
                                // It will be reset when unique_sources > threshold.
                                println!("\x1b[32m[RECONNECT] Gossip topic reconnected successfully.\x1b[0m");
                            }
                        Ok(Err(e)) => {
                            eprintln!("\x1b[1;31m[RECONNECT] Failed to re-join gossip topic: {}. Will retry.\x1b[0m", e);
                            reconnect_failures.store(0, Ordering::Relaxed);
                        }
                        Err(_) => {
                            eprintln!("\x1b[1;31m[RECONNECT] Gossip re-join timed out after {}s. Will retry.\x1b[0m", RECONNECT_JOIN_TIMEOUT_SECS);
                            reconnect_failures.store(0, Ordering::Relaxed);
                        }
                    }
                }
            }
        });
    }

    // --- Isolation detection: trigger reconnect if too few unique source peers ---
    if isolation_check_interval == 0 || isolation_min_unique_peers == 0 {
        println!("  Isolation detector disabled (interval/min peers is 0)");
    } else {
        let iso_unique_sources = unique_sources.clone();
        let iso_notifs = notifications_received.clone();
        let iso_failures = broadcast_failures.clone();
        let iso_requested = reconnect_requested.clone();
        let iso_notify = reconnect_notify.clone();
        let iso_shutdown = shutdown_flag.clone();
        tokio::spawn(async move {
            // Skip the first check to allow the swarm to stabilize after startup
            tokio::time::sleep(std::time::Duration::from_secs(isolation_check_interval)).await;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(isolation_check_interval)).await;
                if iso_shutdown.load(Ordering::Relaxed) {
                    break;
                }

                let (peer_count, notifs) = {
                    let mut sources = iso_unique_sources.lock().unwrap();
                    let count = sources.len();
                    sources.clear();
                    (count, iso_notifs.load(Ordering::Relaxed))
                };

                if notifs == 0 {
                    // Haven't received any notifications yet, skip check
                    continue;
                }

                if peer_count < isolation_min_unique_peers {
                    eprintln!(
                        "\x1b[1;31m[ISOLATION] Only {} unique source peers in last {}s (min: {}). \
                         Gossip topology may be isolated — triggering full reconnect.\x1b[0m",
                        peer_count, isolation_check_interval, isolation_min_unique_peers
                    );
                    iso_failures.store(RECONNECT_AFTER_FAILURES, Ordering::Relaxed);
                    iso_requested.store(true, Ordering::Relaxed);
                    iso_notify.notify_one();
                } else {
                    println!(
                        "\x1b[90m[ISOLATION] Topology OK: {} unique source peers in last {}s\x1b[0m",
                        peer_count, isolation_check_interval
                    );
                }
            }
        });
    }

    // --- Periodic health report ---
    {
        let h_notifs = notifications_received.clone();
        let h_failures = broadcast_failures.clone();
        let h_last_notif = last_notification_time.clone();
        let h_force_reset = force_endpoint_reset.clone();
        let h_reconnect_requested = reconnect_requested.clone();
        let h_reconnect_notify = reconnect_notify.clone();
        tokio::spawn(async move {
            let mut prev_notifs: u64 = 0;
            let mut prev_failures: u64 = 0;
            let mut last_reset = std::time::Instant::now();
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let notifs = h_notifs.load(Ordering::Relaxed);
                let failures = h_failures.load(Ordering::Relaxed);
                let last_notif = h_last_notif.load(Ordering::Relaxed);
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                let since_last = now.saturating_sub(last_notif);
                let delta_notifs = notifs - prev_notifs;
                let delta_failures = failures.saturating_sub(prev_failures);
                let rss_bytes = memwatch::read_rss_bytes();

                let status = if since_last > REBOOTSTRAP_TIMEOUT {
                    "\x1b[1;31mSTALLED\x1b[0m"
                } else if delta_failures > 0 {
                    "\x1b[33mDEGRADED\x1b[0m"
                } else {
                    "\x1b[32mOK\x1b[0m"
                };

                println!(
                    "\x1b[90m[HEALTH] {} | recv={} | bcast_failures={} | last_notif={}s ago | rss={}MB\x1b[0m",
                    status, delta_notifs, delta_failures, since_last, rss_bytes / 1_048_576,
                );

                // Time-based periodic endpoint recycle (RSS ceilings live in memwatch)
                if last_reset.elapsed() >= std::time::Duration::from_secs(PERIODIC_RESET_INTERVAL_SECS) {
                    let reason = format!("{}h elapsed since last reset", last_reset.elapsed().as_secs() / 3600);
                    eprintln!("\x1b[1;35m[HEALTH] Triggering endpoint reset — {}\x1b[0m", reason);
                    h_force_reset.store(true, Ordering::Relaxed);
                    h_reconnect_requested.store(true, Ordering::Relaxed);
                    h_reconnect_notify.notify_one();
                    last_reset = std::time::Instant::now();
                }

                prev_notifs = notifs;
                prev_failures = failures;
            }
        });
    }

    println!(
        "\n  Listening for gossip notifications. This will take a minute. Patience grasshopper...\n"
    );

    // Channel for forwarding NeighborUp to catch-up task (if enabled)
    let neighbor_tx_for_event: Arc<Mutex<Option<tokio::sync::mpsc::Sender<iroh::EndpointId>>>> = if catchup_enabled {
        let catchup_endpoint = endpoint.clone();
        let catchup_peers_file = peers_file.clone();
        let catchup_bootstrap_str = bootstrap_peer_ids_str.clone();
        let catchup_trusted = trusted_publishers.clone();
        let catchup_allow_untrusted = allow_untrusted;
        let catchup_last = last_notification_time.clone();
        let catchup_db = db.clone();
        let catchup_sse_bus = sse_bus.clone();

        let latest = if let Some(ref db_arc) = db {
            db_arc
                .lock()
                .ok()
                .and_then(|db_lock| db_lock.latest_timestamp().ok().flatten())
        } else {
            None
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let since = catchup_since_from_latest(latest, now);
        println!(
            "[CATCHUP] Local archive cursor: {} (requesting since {}, with {}s overlap)",
            latest.map_or("none".to_string(), |ts| ts.to_string()),
            since,
            CATCHUP_CURSOR_OVERLAP_SECS
        );

        let (neighbor_tx, mut neighbor_rx) = tokio::sync::mpsc::channel::<iroh::EndpointId>(1);
        let tx_arc = Arc::new(Mutex::new(Some(neighbor_tx)));

        tokio::spawn(async move {
            let mut delay = CATCHUP_RETRY_BASE_SECS;
            for attempt in 1..=CATCHUP_RETRY_ATTEMPTS {
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                let connected = run_catchup(
                    &catchup_endpoint,
                    since,
                    &catchup_peers_file,
                    &catchup_bootstrap_str,
                    &mut neighbor_rx,
                    &catchup_trusted,
                    catchup_allow_untrusted,
                    &catchup_last,
                    &catchup_db,
                    &catchup_sse_bus,
                    attempt == 1,
                ).await;
                if connected {
                    break;
                }
                if attempt == CATCHUP_RETRY_ATTEMPTS {
                    eprintln!(
                        "\x1b[33m[CATCHUP] No archive-sync peer after {} attempts; continuing with live-only mode.\x1b[0m",
                        CATCHUP_RETRY_ATTEMPTS
                    );
                    break;
                }
                let next_delay = delay.saturating_mul(2).min(CATCHUP_RETRY_MAX_SECS);
                eprintln!(
                    "\x1b[33m[CATCHUP] Attempt {}/{} made no connection; retrying in {}s.\x1b[0m",
                    attempt,
                    CATCHUP_RETRY_ATTEMPTS,
                    next_delay
                );
                delay = next_delay;
            }
        });

        tx_arc
    } else {
        Arc::new(Mutex::new(None))
    };

    let initial_receive_generation = receive_generation.fetch_add(1, Ordering::Relaxed) + 1;
    spawn_receive_task(
        gossip_receiver,
        peers_file.clone(),
        my_node_id,
        trusted_publishers.clone(),
        trusted_publishers_file.clone(),
        allow_untrusted,
        last_notification_time.clone(),
        db.clone(),
        neighbor_tx_for_event.clone(),
        peer_names.clone(),
        sse_bus.clone(),
        notifications_received.clone(),
        broadcast_failures.clone(),
        reconnect_requested.clone(),
        reconnect_notify.clone(),
        receive_generation.clone(),
        initial_receive_generation,
        shutdown_flag.clone(),
        neighbor_count.clone(),
        neighbor_ids.clone(),
        unique_sources.clone(),
        last_seq_per_sender.clone(),
        trusted_monitors.clone(),
        shared_sender.clone(),
    );

    // SIGTERM is what Docker, Kubernetes, and systemd send by default; the
    // old code only awaited Ctrl-C, so the graceful path never ran in
    // container deployments.
    let shutdown_signal = async {
        #[cfg(unix)]
        {
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result?;
                    Ok::<&str, anyhow::Error>("SIGINT")
                }
                _ = sigterm.recv() => Ok("SIGTERM"),
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await?;
            Ok::<&str, anyhow::Error>("Ctrl-C")
        }
    };

    let shutdown_reason = shutdown_signal.await?;
    println!("\n[info] received {}, shutting down...", shutdown_reason);
    shutdown_flag.store(true, Ordering::Relaxed);

    // The reconnect task may have replaced the startup endpoint with a fresh
    // one. Close the handle it published, not the original endpoint.
    let closing_endpoint = shared_endpoint.read().await.clone();

    // Hard shutdown timeout — if endpoint.close() hangs (e.g., relay keeps
    // receiving packets from peers), force exit after 5 seconds.
    let shutdown_deadline = tokio::time::sleep(std::time::Duration::from_secs(5));
    tokio::pin!(shutdown_deadline);

    tokio::select! {
        _ = closing_endpoint.close() => {
            println!("[info] Clean shutdown complete.");
        }
        _ = &mut shutdown_deadline => {
            eprintln!("\x1b[33m[SHUTDOWN] Graceful shutdown timed out after 5s, forcing exit.\x1b[0m");
            std::process::exit(0);
        }
    }

    println!("[info] goodbye");
    Ok(())
}

//Incoming Iroh gossip event handler
fn handle_event(event: Event, peers_file: &str, my_node_id: &iroh::EndpointId, trusted_publishers: &Arc<RwLock<HashSet<String>>>, trusted_publishers_file: &str, last_notification_time: &Arc<AtomicU64>, db: &Option<Arc<Mutex<archive::Archive>>>, neighbor_tx: &Arc<Mutex<Option<tokio::sync::mpsc::Sender<iroh::EndpointId>>>>, peer_names: &Arc<RwLock<HashMap<String, PeerNameEntry>>>, sse_bus: &Option<Arc<sse::SseBus>>, notifications_received: &Arc<AtomicU64>, last_seq_per_sender: &Arc<Mutex<HashMap<String, SenderSequence>>>, unique_sources: &Arc<Mutex<HashSet<String>>>, allow_untrusted: bool) {
    match event {
        Event::Received(msg) => {
            let raw = &msg.content[..];
            // Try PeerAnnounce first
            if let Ok(announce) = serde_json::from_slice::<PeerAnnounce>(raw) {
                if announce.msg_type == "peer_announce" {
                    let metrics_str = match (announce.cpu_percent, announce.memory_mb, announce.thread_count) {
                        (Some(cpu), Some(mem), Some(thr)) => {
                            let mut s = format!(" [cpu={:.1}% mem={}MB thr={}", cpu, mem, thr);
                            if let Some(n) = announce.neighbor_count { s.push_str(&format!(" nbr={}", n)); }
                            if let Some(up) = announce.uptime_secs {
                                let hours = up / 3600;
                                let mins = (up % 3600) / 60;
                                s.push_str(&format!(" up={}h{}m", hours, mins));
                            }
                            if let Some(rx) = announce.msgs_received { s.push_str(&format!(" rx={}", rx)); }
                            if let Some(tx) = announce.msgs_sent { s.push_str(&format!(" tx={}", tx)); }
                            if let Some(age) = announce.last_msg_age_secs { s.push_str(&format!(" age={}s", age)); }
                            if let Some(rc) = announce.reconnect_count { s.push_str(&format!(" reconn={}", rc)); }
                            if let Some(wd) = announce.watchdog_restarts { s.push_str(&format!(" wd={}", wd)); }
                            if let Some(ep) = announce.endpoint_resets { s.push_str(&format!(" ep={}", ep)); }
                            if let (Some(d), Some(r)) = (announce.neighbors_direct, announce.neighbors_relayed) { s.push_str(&format!(" d/r={}/{}", d, r)); }
                            if let Some(ref iv) = announce.iroh_version { s.push_str(&format!(" iroh={}", sanitize_remote_display(iv))); }
                            if let Some(ref os) = announce.os { s.push_str(&format!(" {}", sanitize_remote_display(os))); }
                            if let Some(ref arch) = announce.arch { s.push_str(&format!("/{}", sanitize_remote_display(arch))); }
                            if let Some(ref bt) = announce.build_type { s.push_str(&format!("/{}", sanitize_remote_display(bt))); }
                            s.push(']');
                            s
                        }
                        _ => String::new(),
                    };
                    let display_node_id = sanitize_remote_display(&announce.node_id);
                    let display_version = sanitize_remote_display(&announce.version);
                    if let Some(ref name) = announce.friendly_name {
                        let display_name = sanitize_friendly_name(name);
                        println!("\x1b[33m[ANNOUNCE] PeerAnnounce from \"{}\" ({}) v{}{}\x1b[0m", display_name, display_node_id, display_version, metrics_str);
                    } else {
                        println!("\x1b[33m[ANNOUNCE] PeerAnnounce from {} v{}{}\x1b[0m", display_node_id, display_version, metrics_str);
                    }
                    if version_is_newer(&announce.version, env!("CARGO_PKG_VERSION")) {
                        println!("\x1b[1;41;37m *** A newer version (v{}) is available! You are running v{}. Please upgrade. *** \x1b[0m", display_version, env!("CARGO_PKG_VERSION"));
                    }
                    {
                        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                        let mut names = peer_names.write().unwrap();
                        let pruned = prune_stale_peer_names(&mut names, now);
                        let mut changed = false;
                        if let Some(ref name) = announce.friendly_name {
                            let sanitized = sanitize_friendly_name(name);
                            if !sanitized.is_empty() {
                                if let Some(node_id) = validated_announce_node_id(&announce.node_id, &msg.delivered_from) {
                                    changed = upsert_peer_name(&mut names, &node_id.to_string(), &sanitized, now);
                                }
                            }
                        }
                        let evicted = enforce_peer_name_cap(&mut names, MAX_PEER_NAMES);
                        if pruned > 0 {
                            println!("\x1b[36m[PEERS] Aged out {} peer(s) not heard from in {}s\x1b[0m", pruned, PEER_NAME_TTL_SECS);
                        }
                        if changed || pruned > 0 || evicted > 0 {
                            print_peer_table(&names);
                        }
                    }
                } else if announce.msg_type == "peer_endorse" {
                    // Verify signature
                    match announce.verify_endorse_signature() {
                        Ok(true) => {}
                        Ok(false) => {
                            eprintln!("\x1b[35m[WARN] PeerEndorse without signature, ignoring\x1b[0m");
                            return;
                        }
                        Err(e) => {
                            eprintln!("\x1b[35m[WARN] PeerEndorse bad signature: {e}\x1b[0m");
                            return;
                        }
                    }

                    let sender = match &announce.sender {
                        Some(s) => s.clone(),
                        None => return,
                    };
                    // Trust-file keys are normalised to lowercase. Normalise the
                    // signed sender for lookup too, so an uppercase-but-valid
                    // endorser is not rejected.
                    let sender_key = normalize_trusted_key(&sender).unwrap_or_else(|| sender.clone());

                    // Check if the endorser is trusted
                    let is_trusted = {
                        let tp = trusted_publishers.read().unwrap();
                        tp.contains(&sender_key)
                    };

                    if !is_trusted {
                        println!("\x1b[33m[ENDORSE] PeerEndorse from untrusted sender {}, ignoring\x1b[0m", sender_prefix(&sender));
                        return;
                    }

                    if let Some(ref name) = announce.friendly_name {
                        let sanitized = sanitize_friendly_name(name);
                        if !sanitized.is_empty() {
                            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                            let mut names = peer_names.write().unwrap();
                            // Store under both sender pubkey (for notification display)
                            // and node_id (for peer table consistency)
                            let mut changed = upsert_peer_name(&mut names, &sender_key, &sanitized, now);
                            if let Ok(node_id) = announce.node_id.parse::<iroh::EndpointId>() {
                                changed |= upsert_peer_name(&mut names, &node_id.to_string(), &sanitized, now);
                            }
                            let evicted = enforce_peer_name_cap(&mut names, MAX_PEER_NAMES);
                            if changed || evicted > 0 {
                                print_peer_table(&names);
                            }
                        }
                    }

                    // Add endorsed keys. A single message may contribute only a
                    // bounded number of keys, every key must be a 32-byte hex
                    // pubkey, and the network-fed trust set has a hard ceiling.
                    if let Some(ref node_list) = announce.node_list {
                        let (added, rejected) = {
                            let mut tp = trusted_publishers.write().unwrap();
                            apply_endorsements(&mut tp, node_list)
                        };
                        if rejected > 0 {
                            eprintln!(
                                "\x1b[33m[ENDORSE] Ignored {} invalid or over-cap endorsed key(s) from {}\x1b[0m",
                                rejected,
                                sender_prefix(&sender)
                            );
                        }
                        if added > 0 {
                            let tp = trusted_publishers.read().unwrap();
                            if let Err(e) = save_trusted_publishers(trusted_publishers_file, &tp) {
                                eprintln!(
                                    "\x1b[35m[WARN] Failed to persist trusted publishers to {}: {}\x1b[0m",
                                    trusted_publishers_file, e
                                );
                            }
                            println!("\x1b[32m[ENDORSE] {} new keys added, {} total trusted publishers\x1b[0m", added, tp.len());
                        }
                    }
                }
            } else {
                // Fall back to GossipNotification
                match serde_json::from_slice::<GossipNotification>(raw) {
                    Ok(notif) => {
                        let accepted = {
                            let tp = trusted_publishers.read().unwrap();
                            notification_is_authorized(&notif, &tp, allow_untrusted).is_ok()
                        };
                        if !accepted {
                            return;
                        }

                        // Health/watchdog/isolation state is only advanced for
                        // notifications that passed signature and trust checks.
                        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                        last_notification_time.store(now, Ordering::Relaxed);
                        notifications_received.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut sources) = unique_sources.lock() {
                            sources.insert(msg.delivered_from.to_string());
                        }

                        // Sequence gap detection
                        if let Some(seq) = notif.seq {
                            let mut last_seqs = last_seq_per_sender.lock().unwrap();
                            if let Some((last, missed)) = record_sender_sequence(
                                &mut last_seqs,
                                &notif.sender,
                                seq,
                                now,
                            ) {
                                eprintln!(
                                    "\x1b[1;33m[SEQ] Gap from {}: expected seq {}, got {} (missed {})\x1b[0m",
                                    sender_prefix(&notif.sender),
                                    last + 1,
                                    seq,
                                    missed
                                );
                            }
                        }
                        let sender_display = {
                            let names = peer_names.read().unwrap();
                            display_sender(&notif.sender, &names)
                        };
                        let json = print_notification(&notif, &sender_display);
                        if let Some(ref bus) = sse_bus {
                            bus.publish(json);
                        }
                        if let Some(ref db_arc) = db {
                            let db_lock = db_arc.lock().unwrap();
                            match db_lock.store(
                                raw,
                                &notif.sender,
                                &notif.medium,
                                &notif.reason,
                                notif.timestamp,
                                notif.iris.len(),
                            ) {
                                Ok(true) => println!("\x1b[36m[ARCHIVE] Stored (new)\x1b[0m"),
                                Ok(false) => {}
                                Err(e) => eprintln!("\x1b[35m[WARN] Archive error: {}\x1b[0m", e),
                            }
                        }
                    }
                    Err(e) => {
                        let preview = String::from_utf8_lossy(raw);
                        eprintln!(
                            "\x1b[35m[WARN] failed to parse notification: {e}\n  raw: {}\x1b[0m",
                            sanitize_remote_display(&preview)
                        );
                    }
                }
            }
        }
        Event::NeighborUp(node_id) => {
            let node_str = node_id.to_string();
            let display = {
                let names = peer_names.read().unwrap();
                match names.get(&node_str) {
                    Some(entry) => format!("\"{}\" ({})", entry.name, node_id),
                    None => node_str,
                }
            };
            println!("\x1b[32m[EVENT] NeighborUp: {display}\x1b[0m");
            save_peer_if_new(peers_file, &node_id, my_node_id);
            // Forward to catch-up task if waiting (std::sync::Mutex is fine here:
            // lock held briefly, no .await while held, called from sync function)
            let mut tx_guard = neighbor_tx.lock().unwrap();
            if let Some(tx) = tx_guard.as_ref() {
                let _ = tx.try_send(node_id);
                *tx_guard = None;
            }
        }
        Event::NeighborDown(node_id) => {
            let node_str = node_id.to_string();
            let display = {
                let names = peer_names.read().unwrap();
                match names.get(&node_str) {
                    Some(entry) => format!("\"{}\" ({})", entry.name, node_id),
                    None => node_str,
                }
            };
            println!("\x1b[31m[EVENT] NeighborDown: {display}\x1b[0m");
        }
        Event::Lagged => {
            eprintln!("\x1b[35m[WARN] lagged — missed some messages\x1b[0m");
        }
    }
}

/// Decide whether an incoming notification may be printed, streamed, archived,
/// or counted. The ed25519 signature is mandatory; the trusted-publisher set is
/// an additional restriction unless `allow_untrusted` is set.
fn notification_is_authorized(
    notif: &GossipNotification,
    trusted_publishers: &HashSet<String>,
    allow_untrusted: bool,
) -> Result<(), String> {
    match notif.verify_signature() {
        Ok(true) => {}
        Ok(false) => return Err("missing signature".to_string()),
        Err(e) => return Err(format!("invalid signature: {e}")),
    }
    if !allow_untrusted {
        let sender = notif.sender.to_ascii_lowercase();
        if !trusted_publishers.contains(&sender) {
            return Err("sender is not a trusted publisher".to_string());
        }
    }
    Ok(())
}

/// Parse and authenticate one archive-sync payload. Returns `None` for
/// malformed payloads, missing/invalid signatures, or untrusted senders.
fn parse_authorized_notification(
    payload: &[u8],
    trusted_publishers: &HashSet<String>,
    allow_untrusted: bool,
) -> Option<GossipNotification> {
    let notif = serde_json::from_slice::<GossipNotification>(payload).ok()?;
    notification_is_authorized(&notif, trusted_publishers, allow_untrusted).ok()?;
    Some(notif)
}

//Pretty print messages
fn print_notification(notif: &GossipNotification, sender_display: &str) -> String {
    let sig_status = match notif.verify_signature() {
        Ok(true) => "VALID",
        Ok(false) => "UNSIGNED",
        Err(_) => "INVALID",
    };

    let mut json = serde_json::to_value(notif).unwrap_or_default();
    if let Some(obj) = json.as_object_mut() {
        obj.insert("sig_status".to_string(), serde_json::Value::String(sig_status.to_string()));
        obj.insert("sender_name".to_string(), serde_json::Value::String(sender_display.to_string()));
    }
    let json_string = serde_json::to_string(&json).unwrap_or_default();
    println!("PODPING: [{}]", json_string);
    json_string
}

/// Longest remote-origin string kept for terminal/log display.
const REMOTE_DISPLAY_MAX_CHARS: usize = 256;

/// Sanitize a remote-origin string for terminal/log display. Control
/// characters are escaped so they can never emit ANSI sequences or newlines,
/// and the output is capped to bound log size.
fn sanitize_remote_display(input: &str) -> String {
    sanitize_remote_display_capped(input, REMOTE_DISPLAY_MAX_CHARS)
}

fn sanitize_remote_display_capped(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for c in input.chars() {
        for escaped in c.escape_debug() {
            if used >= max_chars {
                return out;
            }
            out.push(escaped);
            used += 1;
        }
    }
    out
}

/// Short, sanitized display form of a sender pubkey (or arbitrary claimed
/// sender string). Character-based so non-ASCII input can never split a
/// UTF-8 boundary.
fn sender_prefix(sender: &str) -> String {
    sanitize_remote_display_capped(sender, 8)
}

fn display_sender(sender: &str, names: &HashMap<String, PeerNameEntry>) -> String {
    let prefix = sender_prefix(sender);
    match names.get(sender) {
        Some(entry) => format!("\"{}\" ({prefix})", entry.name),
        None => prefix,
    }
}

/// Catch-up cursor derived from the local archive: the latest stored
/// notification timestamp minus an overlap window. The overlap re-fetches a
/// bounded tail so clock skew or late rows cannot strand history behind the
/// cursor; duplicates are ignored by content hash. With no archive, request the
/// last day as before.
fn catchup_since_from_latest(latest: Option<u64>, now: u64) -> u64 {
    match latest {
        Some(ts) => ts.saturating_sub(CATCHUP_CURSOR_OVERLAP_SECS),
        None => now.saturating_sub(86_400),
    }
}

/// Catch-up frames must fit the live gossip transport limit (64 KiB).
fn archive_sync_payload_len_ok(len: usize) -> bool {
    len > 0 && len <= MAX_GOSSIP_MESSAGE_BYTES
}

// Sanitize a friendly name received from a remote peer: escape control chars, limit to 64 chars
fn sanitize_friendly_name(name: &str) -> String {
    sanitize_remote_display_capped(name, 64).trim().to_string()
}

// Peer names arrive from the network, so the table is both capped and
// rate-limited: a peer rotating identities cannot produce O(N^2) log volume.
static LAST_PEER_TABLE_PRINT: Mutex<Option<Instant>> = Mutex::new(None);
static SUPPRESSED_PEER_TABLE_PRINTS: AtomicU64 = AtomicU64::new(0);

fn print_peer_table(names: &HashMap<String, PeerNameEntry>) {
    let now = Instant::now();
    let mut last = LAST_PEER_TABLE_PRINT.lock().unwrap();
    if let Some(previous) = *last {
        if now.duration_since(previous)
            < std::time::Duration::from_secs(PEER_TABLE_PRINT_INTERVAL_SECS)
        {
            SUPPRESSED_PEER_TABLE_PRINTS.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    *last = Some(now);
    let suppressed = SUPPRESSED_PEER_TABLE_PRINTS.swap(0, Ordering::Relaxed);
    print!("{}", format_peer_table(names, suppressed));
}

/// Format at most PEER_TABLE_MAX_ROWS entries (newest first) so log output is
/// O(1) in the number of known peers.
fn format_peer_table(names: &HashMap<String, PeerNameEntry>, suppressed: u64) -> String {
    let mut entries: Vec<(&String, &PeerNameEntry)> = names.iter().collect();
    entries.sort_by(|a, b| {
        b.1.last_seen
            .cmp(&a.1.last_seen)
            .then_with(|| a.0.cmp(b.0))
    });
    let shown = entries.len().min(PEER_TABLE_MAX_ROWS);

    let mut out = format!(
        "\x1b[36m--- Known peers ({}; showing {}) ---\x1b[0m\n",
        names.len(),
        shown
    );
    for (key, entry) in entries.iter().take(shown) {
        let short_key = sanitize_remote_display_capped(key, 16);
        out.push_str(&format!(
            "\x1b[36m  \"{}\"  -> {}...\x1b[0m\n",
            entry.name, short_key
        ));
    }
    if entries.len() > shown {
        out.push_str(&format!(
            "\x1b[36m  ... and {} more\x1b[0m\n",
            entries.len() - shown
        ));
    }
    if suppressed > 0 {
        out.push_str(&format!(
            "\x1b[90m  ({} table update(s) suppressed in the last {}s)\x1b[0m\n",
            suppressed, PEER_TABLE_PRINT_INTERVAL_SECS
        ));
    }
    out.push_str("\x1b[36m---\x1b[0m\n");
    out
}

// Compare two semver-style version strings (e.g. "0.1.4" or "0.15.1-alpha.3").
// Returns true if `remote` is strictly newer than `local`. Build metadata is
// ignored; a release outranks any pre-release of the same core version.
fn version_is_newer(remote: &str, local: &str) -> bool {
    compare_versions(remote, local) == std::cmp::Ordering::Greater
}

fn compare_versions(remote: &str, local: &str) -> std::cmp::Ordering {
    let (r_core, r_pre) = parse_version(remote);
    let (l_core, l_pre) = parse_version(local);

    for i in 0..r_core.len().max(l_core.len()) {
        let rv = r_core.get(i).copied().unwrap_or(0);
        let lv = l_core.get(i).copied().unwrap_or(0);
        match rv.cmp(&lv) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }

    match (r_pre, l_pre) {
        (None, None) => std::cmp::Ordering::Equal,
        // A release is newer than any pre-release with the same core version.
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(r), Some(l)) => compare_prerelease(&r, &l),
    }
}

fn parse_version(version: &str) -> (Vec<u64>, Option<Vec<String>>) {
    let version = version.trim().trim_start_matches('v');
    // Build metadata (`+...`) does not affect precedence.
    let version = version.split('+').next().unwrap_or(version);
    let (core, pre) = match version.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (version, None),
    };
    let core: Vec<u64> = core
        .split('.')
        .filter_map(|part| part.parse::<u64>().ok())
        .collect();
    let pre = pre
        .filter(|p| !p.is_empty())
        .map(|p| p.split('.').map(str::to_string).collect());
    (core, pre)
}

fn compare_prerelease(remote: &[String], local: &[String]) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    for i in 0..remote.len().max(local.len()) {
        match (remote.get(i), local.get(i)) {
            (None, None) => return Ordering::Equal,
            // A shorter pre-release list is lower when all preceding
            // identifiers are equal (alpha < alpha.1).
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(r), Some(l)) => {
                let ordering = match (r.parse::<u64>(), l.parse::<u64>()) {
                    // Numeric identifiers compare numerically.
                    (Ok(rn), Ok(ln)) => rn.cmp(&ln),
                    // Numeric identifiers rank below alphanumeric ones.
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => r.cmp(l),
                };
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
        }
    }
    Ordering::Equal
}

#[derive(Debug)]
enum TrustFileError {
    Missing(String, std::io::Error),
    Unreadable(String, std::io::Error),
    InvalidKey { path: String, line: usize, key: String },
}

impl std::fmt::Display for TrustFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrustFileError::Missing(path, e) => {
                write!(f, "trusted key file {path} not found: {e}")
            }
            TrustFileError::Unreadable(path, e) => {
                write!(f, "cannot read trusted key file {path}: {e}")
            }
            TrustFileError::InvalidKey { path, line, key } => write!(
                f,
                "invalid trusted key in {path} at line {line}: \"{key}\" is not 64 hexadecimal characters"
            ),
        }
    }
}

impl std::error::Error for TrustFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TrustFileError::Missing(_, e) | TrustFileError::Unreadable(_, e) => Some(e),
            TrustFileError::InvalidKey { .. } => None,
        }
    }
}

/// Validate and normalise a trusted key: 64 hex characters, stored lowercase.
fn normalize_trusted_key(key: &str) -> Option<String> {
    let key = key.trim();
    if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(key.to_ascii_lowercase())
    } else {
        None
    }
}

fn parse_trusted_keys(path: &str, contents: &str) -> Result<HashSet<String>, TrustFileError> {
    let mut keys = HashSet::new();
    for (idx, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match normalize_trusted_key(line) {
            Some(key) => {
                keys.insert(key);
            }
            None => {
                return Err(TrustFileError::InvalidKey {
                    path: path.to_string(),
                    line: idx + 1,
                    key: line.to_string(),
                });
            }
        }
    }
    Ok(keys)
}

// Load trusted keys from a text file (one 64-char hex pubkey per line, # comments allowed).
fn load_trusted_keys(path: &str) -> Result<HashSet<String>, TrustFileError> {
    let contents = fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            TrustFileError::Missing(path.to_string(), e)
        } else {
            TrustFileError::Unreadable(path.to_string(), e)
        }
    })?;
    parse_trusted_keys(path, &contents)
}

// Load trusted publisher public keys. A missing or unreadable configured file is
// an error: the caller decides whether --allow-untrusted makes that acceptable.
fn load_trusted_publishers(path: &str) -> Result<HashSet<String>, TrustFileError> {
    load_trusted_keys(path)
}

/// Resolve startup trust policy. A missing/unreadable/malformed file fails closed
/// unless the operator explicitly opted into accepting any valid signature.
fn resolve_trusted_publishers(path: &str, allow_untrusted: bool) -> anyhow::Result<HashSet<String>> {
    match load_trusted_publishers(path) {
        Ok(keys) => Ok(keys),
        Err(e) if allow_untrusted => {
            eprintln!(
                "\x1b[33m[WARN] {e}; continuing because --allow-untrusted is set\x1b[0m"
            );
            Ok(HashSet::new())
        }
        Err(e) => Err(anyhow::Error::new(e).context(format!(
            "refusing to start with an unusable trusted-publishers file; fix {path} or pass --allow-untrusted"
        ))),
    }
}

// Save trusted publishers atomically: write a sibling temp file, fsync it, then
// rename it over the live file. A crash can leave the old list intact but never
// a truncated trust list.
fn save_trusted_publishers(path: &str, peers: &HashSet<String>) -> std::io::Result<()> {
    let path = Path::new(path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "trusted-publishers path has no file name",
        )
    })?;
    let tmp_path = parent.join(format!(
        ".{}.tmp-{}",
        file_name.to_string_lossy(),
        std::process::id()
    ));

    let mut keys: Vec<&String> = peers.iter().collect();
    keys.sort_unstable();

    let write_result = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        for key in &keys {
            writeln!(f, "{}", key)?;
        }
        f.sync_all()
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    // Keep the existing file's mode across the replacement when possible.
    if let Ok(metadata) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp_path, metadata.permissions());
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    // Best-effort directory fsync so the rename itself survives a crash.
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

//Load known peers from a text file
//Returns an empty vec if the file doesn't exist or is empty
fn load_known_peers(path: &str) -> Vec<iroh::EndpointId> {
    let contents = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    contents
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

/// Seeds from the compiled-in/env bootstrap list + known-peers file, deduplicated,
/// self excluded. Used at startup and on every reconnect.
/// Classify current gossip neighbors by how we reach them: any active IP path
/// counts as direct; active relay paths only counts as relayed. Neighbors with
/// no known transport info are left uncounted.
async fn classify_neighbor_paths(endpoint: &iroh::Endpoint, neighbor_ids: &[String]) -> (u32, u32) {
    let mut direct = 0u32;
    let mut relayed = 0u32;
    for id_str in neighbor_ids {
        let Ok(id) = id_str.parse::<iroh::EndpointId>() else {
            continue;
        };
        let Some(info) = endpoint.remote_info(id).await else {
            continue;
        };
        let mut has_ip = false;
        let mut has_relay = false;
        for addr in info.addrs() {
            if matches!(addr.usage(), iroh::endpoint::TransportAddrUsage::Active) {
                match addr.addr() {
                    iroh::TransportAddr::Ip(_) => has_ip = true,
                    iroh::TransportAddr::Relay(_) => has_relay = true,
                    _ => {}
                }
            }
        }
        if has_ip {
            direct += 1;
        } else if has_relay {
            relayed += 1;
        }
    }
    (direct, relayed)
}

fn gather_bootstrap_peers(
    bootstrap_ids_str: &str,
    peers_file: &str,
    my_node_id: iroh::EndpointId,
) -> Vec<iroh::EndpointId> {
    let mut peers: Vec<iroh::EndpointId> = bootstrap_ids_str
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    for p in load_known_peers(peers_file) {
        if !peers.contains(&p) {
            peers.push(p);
        }
    }
    peers.retain(|p| *p != my_node_id);
    peers
}

/// join_peers with the 10s cap the dtt wrapper used to provide internally.
async fn join_peers_timeout(
    sender: &iroh_gossip::api::GossipSender,
    peers: Vec<iroh::EndpointId>,
) -> Result<(), String> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(JOIN_PEERS_TIMEOUT_SECS),
        sender.join_peers(peers),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!(
            "join_peers timed out after {}s",
            JOIN_PEERS_TIMEOUT_SECS
        )),
    }
}

// Network-fed state bounds. These maps are reachable by any gossip peer.
const MAX_PEER_NAMES: usize = 512;
const PEER_TABLE_MAX_ROWS: usize = 20;
const PEER_TABLE_PRINT_INTERVAL_SECS: u64 = 30;
const MAX_TRACKED_SEQUENCE_SENDERS: usize = 1024;
const SEQUENCE_TRACKER_TTL_SECS: u64 = 3600;
const MAX_ENDORSED_KEYS_PER_MESSAGE: usize = 32;
const MAX_NETWORK_TRUSTED_PUBLISHERS: usize = 4096;

/// A peer's display name plus when we last heard an announce/endorse naming it.
/// Entries silent for longer than PEER_NAME_TTL_SECS are aged out so ephemeral
/// node identities (e.g. containers without a persistent key) don't accumulate.
#[derive(Clone)]
pub struct PeerNameEntry {
    pub name: String,
    pub last_seen: u64,
}

const PEER_NAME_TTL_SECS: u64 = 3600;

/// Drop peer-name entries not refreshed within PEER_NAME_TTL_SECS. Returns how many were removed.
fn prune_stale_peer_names(names: &mut HashMap<String, PeerNameEntry>, now: u64) -> usize {
    let before = names.len();
    names.retain(|_, e| now.saturating_sub(e.last_seen) <= PEER_NAME_TTL_SECS);
    before - names.len()
}

/// Insert or refresh a peer name, updating last_seen. Returns true when the
/// name is new or changed (i.e. the peer table display should be reprinted).
fn upsert_peer_name(names: &mut HashMap<String, PeerNameEntry>, key: &str, name: &str, now: u64) -> bool {
    let changed = names.get(key).is_none_or(|e| e.name != name);
    names.insert(key.to_string(), PeerNameEntry { name: name.to_string(), last_seen: now });
    changed
}

/// Keep the peer-name map bounded under identity churn. Oldest `last_seen`
/// entries are evicted first. Returns how many entries were removed.
fn enforce_peer_name_cap(names: &mut HashMap<String, PeerNameEntry>, max: usize) -> usize {
    if names.len() <= max {
        return 0;
    }
    let mut by_age: Vec<(String, u64)> = names
        .iter()
        .map(|(key, entry)| (key.clone(), entry.last_seen))
        .collect();
    by_age.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let to_remove = names.len() - max;
    for (key, _) in by_age.into_iter().take(to_remove) {
        names.remove(&key);
    }
    to_remove
}

/// Per-sender gossip sequence state used for gap detection. Bounded and
/// TTL-pruned because senders are network-fed.
#[derive(Debug, Clone, Copy)]
struct SenderSequence {
    seq: u64,
    last_seen: u64,
}

/// Record a sender's sequence number, returning `(previous_seq, missed)` when
/// the new sequence skips ahead. Evicts the oldest senders when the map is at
/// its cap; stale entries are pruned first.
fn record_sender_sequence(
    seqs: &mut HashMap<String, SenderSequence>,
    sender: &str,
    seq: u64,
    now: u64,
) -> Option<(u64, u64)> {
    if !seqs.contains_key(sender) && seqs.len() >= MAX_TRACKED_SEQUENCE_SENDERS {
        seqs.retain(|_, e| now.saturating_sub(e.last_seen) <= SEQUENCE_TRACKER_TTL_SECS);
        while seqs.len() >= MAX_TRACKED_SEQUENCE_SENDERS {
            let oldest = seqs
                .iter()
                .min_by(|a, b| {
                    a.1.last_seen
                        .cmp(&b.1.last_seen)
                        .then_with(|| a.0.cmp(b.0))
                })
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    seqs.remove(&key);
                }
                None => break,
            }
        }
    }

    let gap = seqs.get(sender).and_then(|previous| {
        if seq > previous.seq.saturating_add(1) {
            Some((previous.seq, seq - previous.seq - 1))
        } else {
            None
        }
    });

    seqs.insert(
        sender.to_string(),
        SenderSequence {
            seq,
            last_seen: now,
        },
    );
    gap
}

/// A trusted-publisher key must be a 32-byte ed25519 public key in hex.
#[cfg(test)]
fn is_valid_pubkey_hex(key: &str) -> bool {
    normalize_trusted_key(key).is_some()
}

/// Apply keys from one PeerEndorse. Returns `(added, rejected)`. Keys are
/// validated before insertion, a single message may add at most
/// MAX_ENDORSED_KEYS_PER_MESSAGE, and the network-fed set is capped at
/// MAX_NETWORK_TRUSTED_PUBLISHERS (operator-provided file entries are not
/// discarded).
fn apply_endorsements(tp: &mut HashSet<String>, node_list: &[String]) -> (usize, usize) {
    let mut added = 0usize;
    let mut accepted_from_message = 0usize;
    let mut rejected = 0usize;

    for key in node_list {
        let Some(key) = normalize_trusted_key(key) else {
            rejected += 1;
            continue;
        };
        if tp.contains(&key) {
            continue;
        }
        if accepted_from_message >= MAX_ENDORSED_KEYS_PER_MESSAGE
            || tp.len() >= MAX_NETWORK_TRUSTED_PUBLISHERS
        {
            rejected += 1;
            continue;
        }
        tp.insert(key);
        added += 1;
        accepted_from_message += 1;
    }

    (added, rejected)
}

/// LRU update of the known-peers list: a re-sighted peer moves to the end, a new
/// peer appends (evicting from the front over `max`). Returns Some((list, is_new))
/// when the file needs rewriting, None when nothing changed.
fn update_known_peers_list(mut peers: Vec<String>, node_str: &str, max: usize) -> Option<(Vec<String>, bool)> {
    match peers.iter().position(|p| p == node_str) {
        Some(pos) if pos == peers.len() - 1 => None,
        Some(pos) => {
            let entry = peers.remove(pos);
            peers.push(entry);
            Some((peers, false))
        }
        None => {
            peers.push(node_str.to_string());
            if peers.len() > max {
                let drain_count = peers.len() - max;
                peers.drain(..drain_count);
            }
            Some((peers, true))
        }
    }
}

/// Deterministically derive an ed25519 node key from an operator-secret seed and
/// a per-instance discriminator (domain-separated SHA-512, first 32 bytes).
fn derive_key_from_seed(seed: &str, discriminator: &str) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha512::new();
    hasher.update(b"podping-gossip-node-key-v1");
    hasher.update([0u8]);
    hasher.update(seed.as_bytes());
    hasher.update([0u8]);
    hasher.update(discriminator.as_bytes());
    hasher.finalize()[..32].try_into().unwrap()
}

/// Pick the key discriminator: explicit env override, then $HOSTNAME, then the
/// kernel hostname; empty strings are treated as unset.
fn choose_discriminator(
    explicit: Option<String>,
    hostname_env: Option<String>,
    proc_hostname: Option<String>,
) -> Option<String> {
    [explicit, hostname_env, proc_hostname]
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
}

/// Only trust an announced node ID when it matches the transport-authenticated
/// peer that delivered the gossip message. Relayed announces may still be
/// displayed, but their claimed ID must not be persisted or used as a peer-table
/// key: only `NeighborUp` and matching direct announces are authenticated.
fn validated_announce_node_id(
    announced: &str,
    delivered_from: &iroh::EndpointId,
) -> Option<iroh::EndpointId> {
    let node_id: iroh::EndpointId = announced.parse().ok()?;
    if node_id == *delivered_from {
        Some(node_id)
    } else {
        None
    }
}

//Record a peer sighting in the known-peers file: new peers append, re-sighted
//peers move to the end (LRU) so churn from ephemeral nodes can't evict stable peers.
fn save_peer_if_new(path: &str, node_id: &iroh::EndpointId, my_node_id: &iroh::EndpointId) {
    if node_id == my_node_id {
        return;
    }
    let node_str = node_id.to_string();
    let peers: Vec<String> = fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    let Some((peers, is_new)) = update_known_peers_list(peers, &node_str, MAX_KNOWN_PEERS) else {
        return;
    };

    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    if let Ok(mut f) = fs::File::create(path) {
        for p in &peers {
            let _ = writeln!(f, "{}", p);
        }
        if is_new {
            println!("[info] Saved new peer to {}: {}", path, node_str);
        }
    }
}

/// Best-effort tighten an existing node-key file to owner-only permissions.
/// New keys are written with 0600 directly; this covers keys created by older
/// versions or copied in with a permissive mode.
#[cfg(unix)]
fn harden_node_key_permissions(path: &str) {
    use std::os::unix::fs::PermissionsExt;

    let Ok(metadata) = fs::metadata(path) else {
        return;
    };
    if !metadata.is_file() {
        return;
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 == 0 {
        return;
    }
    match fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        Ok(()) => eprintln!(
            "\x1b[33m[WARN] Tightened node key permissions on {} from {:o} to 0600\x1b[0m",
            path, mode
        ),
        Err(e) => eprintln!(
            "\x1b[33m[WARN] Node key {} has mode {:o} and could not be tightened to 0600: {}\x1b[0m",
            path, mode, e
        ),
    }
}

#[cfg(not(unix))]
fn harden_node_key_permissions(_path: &str) {}

//Load a persistent iroh node key from `path` or generate a new one and save it
//So we can be the same node identity every time
fn load_or_create_node_key(path: &str) -> anyhow::Result<SecretKey> {
    if Path::new(path).exists() {
        if path == DEFAULT_NODE_KEY_FILE {
            eprintln!(
                "\x1b[33m[WARN] Using the committed sample node key '{}' — its private key is \
                 public and test-only. Set IROH_NODE_KEY_FILE (or --iroh-node-key-file) to a \
                 private path for a real deployment.\x1b[0m",
                path
            );
        }
        harden_node_key_permissions(path);
        let raw = fs::read(path)?;
        // Try string-based parse first (backward compat with iroh 0.32 format)
        if let Ok(s) = std::str::from_utf8(&raw) {
            if let Ok(key) = s.trim().parse::<SecretKey>() {
                println!("  Loaded iroh node key from {}", path);
                return Ok(key);
            }
        }
        //Fall back to raw 32-byte format
        let key_bytes: [u8; 32] = raw.try_into()
            .map_err(|_| anyhow::anyhow!("key file {} has invalid length", path))?;
        println!("  Loaded iroh node key from {}", path);
        Ok(SecretKey::from_bytes(&key_bytes))
    } else {
        let key = SecretKey::generate();
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        write_node_key_file(path, &key.to_bytes())?;
        println!("  Generated new iroh node key -> {}", path);
        Ok(key)
    }
}

/// Write a new node key with owner-only permissions. The explicit permission
/// reset also covers a restrictive-but-not-0600 umask.
fn write_node_key_file(path: &str, bytes: &[u8; 32]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Spawn an async task that processes incoming gossip events. Called on startup
/// and again after reconnection.
fn spawn_receive_task(
    mut receiver: GossipReceiver,
    peers_file: String,
    my_node_id: iroh::EndpointId,
    trusted_publishers: Arc<RwLock<HashSet<String>>>,
    trusted_publishers_file: String,
    allow_untrusted: bool,
    last_notification_time: Arc<AtomicU64>,
    db: Option<Arc<Mutex<archive::Archive>>>,
    neighbor_tx: Arc<Mutex<Option<tokio::sync::mpsc::Sender<iroh::EndpointId>>>>,
    peer_names: Arc<RwLock<HashMap<String, PeerNameEntry>>>,
    sse_bus: Option<Arc<sse::SseBus>>,
    notifications_received: Arc<AtomicU64>,
    reconnect_failures: Arc<AtomicU64>,
    reconnect_requested: Arc<AtomicBool>,
    reconnect_notify: Arc<Notify>,
    receive_generation_counter: Arc<AtomicU64>,
    receive_generation: u64,
    shutdown: Arc<AtomicBool>,
    neighbor_count: Arc<AtomicU32>,
    neighbor_ids: Arc<RwLock<HashSet<String>>>,
    unique_sources: Arc<Mutex<HashSet<String>>>,
    last_seq_per_sender: Arc<Mutex<HashMap<String, SenderSequence>>>,
    trusted_monitors: Arc<RwLock<HashSet<String>>>,
    shared_sender: Arc<tokio::sync::RwLock<GossipSender>>,
) {
    tokio::spawn(async move {
        let my_node_id_str = my_node_id.to_string();
        loop {
            // Stop promptly if a newer receive task has been spawned (reconnect happened).
            // Checked at the top of every iteration — including the 30s-timeout path — so a
            // stale task can't linger forever holding the old GossipReceiver and pinning the
            // old gossip actor + endpoint in memory.
            if receive_generation_counter.load(Ordering::Relaxed) != receive_generation {
                println!("\x1b[33m[RECV] Stale receive task (gen {}) stopping, newer generation active.\x1b[0m", receive_generation);
                return;
            }
            // Use a short timeout so we can periodically check last_notification_time.
            // We can't use a long heartbeat on receiver.next() because gossip housekeeping
            // events (NeighborUp/Down, Prune) would reset it even when no real messages flow.
            let event = match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                receiver.next(),
            ).await {
                Ok(Some(event)) => event,
                Ok(None) => break, // stream closed
                Err(_) => {
                    // 30s timeout — check if we've received any Event::Received recently
                    let last = last_notification_time.load(Ordering::Relaxed);
                    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                    if now.saturating_sub(last) > REBOOTSTRAP_TIMEOUT * 2 {
                        eprintln!(
                            "\x1b[1;31m[RECV] No gossip messages received for {}s — triggering reconnect\x1b[0m",
                            now.saturating_sub(last)
                        );
                        break;
                    }
                    continue; // timeout but last_notification_time is recent — keep waiting
                }
            };
            match event {
                Ok(ref ev) => {
                    match ev {
                        iroh_gossip::api::Event::NeighborUp(id) => {
                            neighbor_count.fetch_add(1, Ordering::Relaxed);
                            neighbor_ids.write().unwrap().insert(id.to_string());
                        }
                        iroh_gossip::api::Event::NeighborDown(id) => {
                            neighbor_count.fetch_sub(1, Ordering::Relaxed);
                            neighbor_ids.write().unwrap().remove(&id.to_string());
                        }
                        iroh_gossip::api::Event::Received(msg) => {
                            // Try PeerSuggest before passing to handle_event
                            if let Ok(suggest) = serde_json::from_slice::<PeerSuggest>(&msg.content) {
                                if suggest.msg_type == "peer_suggest" {
                                    if suggest.target_node_id == my_node_id_str {
                                        match suggest.verify_signature() {
                                            Ok(true) => {
                                                let is_trusted = {
                                                    let monitors = trusted_monitors.read().unwrap();
                                                    monitors.contains(&suggest.sender)
                                                };
                                                if is_trusted {
                                                    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                                                    if now.saturating_sub(suggest.timestamp) < 300 {
                                                        let peers: Vec<iroh::EndpointId> = suggest.suggested_peers.iter()
                                                            .filter_map(|s| s.parse().ok())
                                                            .collect();
                                                        if !peers.is_empty() {
                                                            println!(
                                                                "\x1b[1;36m[SUGGEST] Received peer suggestion from trusted monitor {}: joining {} peers (reason: {})\x1b[0m",
                                                                sender_prefix(&suggest.sender), peers.len(), sanitize_remote_display(&suggest.reason)
                                                            );
                                                            let sender = shared_sender.read().await;
                                                            if let Err(e) = join_peers_timeout(&sender, peers).await {
                                                                eprintln!("\x1b[35m[WARN] Failed to join suggested peers: {}\x1b[0m", e);
                                                            }
                                                        }
                                                    } else {
                                                        eprintln!("\x1b[35m[WARN] Ignoring stale peer_suggest ({}s old)\x1b[0m", now.saturating_sub(suggest.timestamp));
                                                    }
                                                }
                                            }
                                            Ok(false) | Err(_) => {
                                                // Invalid signature — ignore silently
                                            }
                                        }
                                    }
                                    continue; // Don't try to parse as PeerAnnounce
                                }
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            match event {
                Ok(event) => handle_event(
                    event,
                    &peers_file,
                    &my_node_id,
                    &trusted_publishers,
                    &trusted_publishers_file,
                    &last_notification_time,
                    &db,
                    &neighbor_tx,
                    &peer_names,
                    &sse_bus,
                    &notifications_received,
                    &last_seq_per_sender,
                    &unique_sources,
                    allow_untrusted,
                ),
                Err(e) => {
                    eprintln!("\x1b[35m[WARN] Gossip receiver error: {}\x1b[0m", e);
                    break;
                }
            }
        }
        println!("\x1b[33m[RECV] Gossip receive task ended.\x1b[0m");
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        if receive_generation_counter.load(Ordering::Relaxed) == receive_generation {
            eprintln!("\x1b[1;31m[RECONNECT] Active receive task exited — reconnecting gossip topic...\x1b[0m");
            reconnect_failures.store(RECONNECT_AFTER_FAILURES, Ordering::Relaxed);
            reconnect_requested.store(true, Ordering::Relaxed);
            reconnect_notify.notify_one();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn topic_id_matches_sha512_derivation() {
        let mut hasher = sha2::Sha512::new();
        hasher.update(TOPIC_STRING.as_bytes());
        let hash: [u8; 32] = hasher.finalize()[..32].try_into().unwrap();
        assert_eq!(TOPIC_ID_BYTES, hash);
    }

    #[test]
    fn announce_publishes_processor_arch() {
        let a = PeerAnnounce::new("node", "0.0.0", None, AnnounceMetrics::default());
        assert_eq!(a.arch.as_deref(), Some(std::env::consts::ARCH));
    }

    #[test]
    fn announce_publishes_watchdog_and_iroh_diagnostics() {
        let a = PeerAnnounce::new("node", "0.0.0", None, AnnounceMetrics::default());
        assert_eq!(a.watchdog_restarts, Some(0));
        let iroh = a.iroh_version.expect("iroh_version should be set at build time");
        assert!(iroh.starts_with(|c: char| c.is_ascii_digit()));
    }

    #[test]
    fn announce_carries_endpoint_resets_and_path_counts_from_metrics() {
        let m = AnnounceMetrics {
            endpoint_resets: Some(3),
            neighbors_direct: Some(4),
            neighbors_relayed: Some(1),
            ..Default::default()
        };
        let a = PeerAnnounce::new("node", "0.0.0", None, m);
        assert_eq!(a.endpoint_resets, Some(3));
        assert_eq!(a.neighbors_direct, Some(4));
        assert_eq!(a.neighbors_relayed, Some(1));
    }

    #[test]
    fn announce_json_without_diagnostic_fields_still_deserializes() {
        // Announces from pre-0.15 nodes must keep parsing on a mixed-version mesh
        let json = r#"{"type":"peer_announce","node_id":"n","version":"0.14.0","timestamp":1}"#;
        let a: PeerAnnounce = serde_json::from_str(json).unwrap();
        assert!(a.iroh_version.is_none());
        assert!(a.watchdog_restarts.is_none());
        assert!(a.endpoint_resets.is_none());
        assert!(a.neighbors_direct.is_none());
        assert!(a.neighbors_relayed.is_none());
    }

    #[test]
    fn announce_json_without_arch_still_deserializes() {
        // Announces from pre-arch nodes must keep parsing on a mixed-version mesh
        let json = r#"{"type":"peer_announce","node_id":"n","version":"0.12.0","timestamp":1}"#;
        let a: PeerAnnounce = serde_json::from_str(json).unwrap();
        assert!(a.arch.is_none());
    }

    #[test]
    fn peer_name_older_than_ttl_is_pruned() {
        let now = 100_000;
        let mut names = HashMap::new();
        names.insert("stale".to_string(), PeerNameEntry { name: "old".to_string(), last_seen: now - PEER_NAME_TTL_SECS - 1 });
        names.insert("fresh".to_string(), PeerNameEntry { name: "new".to_string(), last_seen: now - 10 });
        let removed = prune_stale_peer_names(&mut names, now);
        assert_eq!(removed, 1);
        assert!(!names.contains_key("stale"));
        assert!(names.contains_key("fresh"));
    }

    #[test]
    fn upsert_reports_new_or_changed_name() {
        let mut names = HashMap::new();
        assert!(upsert_peer_name(&mut names, "k", "alice", 100));
        assert!(!upsert_peer_name(&mut names, "k", "alice", 200));
        assert!(upsert_peer_name(&mut names, "k", "bob", 300));
    }

    #[test]
    fn upsert_refreshes_last_seen_for_unchanged_name() {
        let mut names = HashMap::new();
        upsert_peer_name(&mut names, "k", "alice", 100);
        upsert_peer_name(&mut names, "k", "alice", 500);
        assert_eq!(names.get("k").unwrap().last_seen, 500);
    }

    #[test]
    fn peer_name_cap_evicts_oldest_entries() {
        let mut names = HashMap::new();
        for i in 0..(MAX_PEER_NAMES + 10) {
            upsert_peer_name(&mut names, &format!("k{i:04}"), "peer", i as u64);
        }

        let removed = enforce_peer_name_cap(&mut names, MAX_PEER_NAMES);
        assert_eq!(removed, 10);
        assert_eq!(names.len(), MAX_PEER_NAMES);
        for i in 0..10 {
            assert!(!names.contains_key(&format!("k{i:04}")));
        }
        assert!(names.contains_key("k0010"));
    }

    #[test]
    fn peer_table_format_is_bounded_and_summarises() {
        let mut names = HashMap::new();
        for i in 0..100 {
            names.insert(
                format!("k{i:04}"),
                PeerNameEntry {
                    name: format!("peer-{i}"),
                    last_seen: i as u64,
                },
            );
        }

        let out = format_peer_table(&names, 7);
        assert!(out.contains("Known peers (100; showing 20)"));
        assert!(out.contains("... and 80 more"));
        assert!(out.contains("7 table update(s) suppressed"));
        assert_eq!(out.matches("  -> ").count(), PEER_TABLE_MAX_ROWS);
    }

    #[test]
    fn sequence_tracker_detects_gaps_and_evicts_over_cap() {
        let mut seqs = HashMap::new();
        assert_eq!(record_sender_sequence(&mut seqs, "a", 1, 100), None);
        assert_eq!(
            record_sender_sequence(&mut seqs, "a", 3, 101),
            Some((1, 1))
        );

        for i in 0..MAX_TRACKED_SEQUENCE_SENDERS {
            record_sender_sequence(&mut seqs, &format!("s{i}"), 1, 200);
        }
        assert_eq!(seqs.len(), MAX_TRACKED_SEQUENCE_SENDERS);
        assert!(!seqs.contains_key("a"), "oldest sender should be evicted");
    }

    #[test]
    fn sequence_tracker_prunes_stale_senders_under_pressure() {
        let mut seqs = HashMap::new();
        for i in 0..MAX_TRACKED_SEQUENCE_SENDERS {
            record_sender_sequence(&mut seqs, &format!("s{i}"), 1, 100);
        }
        record_sender_sequence(
            &mut seqs,
            "new",
            1,
            100 + SEQUENCE_TRACKER_TTL_SECS + 1,
        );
        assert_eq!(seqs.len(), 1);
        assert!(seqs.contains_key("new"));
    }

    #[test]
    fn pubkey_validation_requires_32_byte_hex() {
        assert!(is_valid_pubkey_hex(&"ab".repeat(32)));
        assert!(is_valid_pubkey_hex(&"AB".repeat(32)));
        assert!(!is_valid_pubkey_hex(&"ab".repeat(31)));
        assert!(!is_valid_pubkey_hex(&"ab".repeat(33)));
        assert!(!is_valid_pubkey_hex(&"zz".repeat(32)));
        assert!(!is_valid_pubkey_hex(""));
    }

    #[test]
    fn endorsements_cap_per_message() {
        let mut tp = HashSet::new();
        let list: Vec<String> = (0..50).map(|i| format!("{:064x}", i + 1)).collect();

        let (added, rejected) = apply_endorsements(&mut tp, &list);
        assert_eq!(added, MAX_ENDORSED_KEYS_PER_MESSAGE);
        assert_eq!(rejected, 50 - MAX_ENDORSED_KEYS_PER_MESSAGE);
        assert_eq!(tp.len(), MAX_ENDORSED_KEYS_PER_MESSAGE);
    }

    #[test]
    fn endorsements_reject_invalid_keys() {
        let mut tp = HashSet::new();
        let list = vec![
            "zz".repeat(32),
            "ab".repeat(31),
            "ab".repeat(33),
            "ab".repeat(32),
        ];

        let (added, rejected) = apply_endorsements(&mut tp, &list);
        assert_eq!(added, 1);
        assert_eq!(rejected, 3);
        assert_eq!(tp.len(), 1);
    }

    #[test]
    fn endorsements_respect_total_trust_cap() {
        let mut tp: HashSet<String> = (0..MAX_NETWORK_TRUSTED_PUBLISHERS)
            .map(|i| format!("{:064x}", i + 1))
            .collect();
        let list = vec![format!("{:064x}", MAX_NETWORK_TRUSTED_PUBLISHERS + 1)];

        let (added, rejected) = apply_endorsements(&mut tp, &list);
        assert_eq!(added, 0);
        assert_eq!(rejected, 1);
        assert_eq!(tp.len(), MAX_NETWORK_TRUSTED_PUBLISHERS);
    }

    #[test]
    fn known_peer_resighting_moves_it_to_end_of_list() {
        let peers = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let (updated, is_new) = update_known_peers_list(peers, "a", 15).unwrap();
        assert_eq!(updated, vec!["b", "c", "a"]);
        assert!(!is_new);
    }

    #[test]
    fn peer_already_at_end_needs_no_rewrite() {
        let peers = vec!["a".to_string(), "b".to_string()];
        assert!(update_known_peers_list(peers, "b", 15).is_none());
    }

    #[test]
    fn new_peer_appends_and_evicts_oldest_over_cap() {
        let peers = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let (updated, is_new) = update_known_peers_list(peers, "d", 3).unwrap();
        assert_eq!(updated, vec!["b", "c", "d"]);
        assert!(is_new);
    }

    #[test]
    fn seed_key_derivation_matches_pinned_vector() {
        // Pinned so all three daemons provably derive identical keys from the
        // same seed+discriminator, and the format never drifts silently.
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        assert_eq!(
            hex(derive_key_from_seed("test-seed", "node-a")),
            "e896ec2ff9ea153eced64c4d9234feee16086baf4facfb7a24877093ba6ea633"
        );
        assert_eq!(
            hex(derive_key_from_seed("test-seed", "node-b")),
            "ad94bac53fa79991ae8afa61177df611700736dfedcfc69576e21bda49c8ccb9"
        );
    }

    #[test]
    fn discriminator_prefers_explicit_then_hostname_and_ignores_empty() {
        let s = |v: &str| Some(v.to_string());
        assert_eq!(choose_discriminator(s("x"), s("h"), s("p")), s("x"));
        assert_eq!(choose_discriminator(None, s("h"), s("p")), s("h"));
        assert_eq!(choose_discriminator(None, None, s("p")), s("p"));
        assert_eq!(choose_discriminator(s(""), s(""), s("p")), s("p"));
        assert_eq!(choose_discriminator(None, None, None), None);
    }

    #[test]
    fn clap_handles_help_and_version_without_an_argv_pre_scan() {
        for flag in ["--help", "-h"] {
            let err = CliArgs::try_parse_from(["podping-gossipwatcher", flag]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp, "flag {flag}");
        }
        for flag in ["--version", "-V", "-v"] {
            let err = CliArgs::try_parse_from(["podping-gossipwatcher", flag]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion, "flag {flag}");
        }
    }

    #[test]
    fn cli_rejects_zero_and_oversized_sse_buffers() {
        for value in ["0", "999999999"] {
            let err = CliArgs::try_parse_from([
                "podping-gossipwatcher",
                "--sse-buffer-size",
                value,
            ])
            .unwrap_err();
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "SSE_BUFFER_SIZE={value} should be rejected"
            );
        }
        assert!(CliArgs::try_parse_from([
            "podping-gossipwatcher",
            "--sse-buffer-size",
            "1000"
        ])
        .is_ok());
    }

    #[test]
    fn cli_rejects_invalid_sse_bind_addr() {
        let err = CliArgs::try_parse_from([
            "podping-gossipwatcher",
            "--sse-bind-addr",
            "not-an-address",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn cli_accepts_isolation_settings() {
        let args = CliArgs::try_parse_from([
            "podping-gossipwatcher",
            "--isolation-check-interval",
            "60",
            "--isolation-min-unique-peers",
            "1",
        ])
        .unwrap();
        assert_eq!(args.isolation_check_interval, 60);
        assert_eq!(args.isolation_min_unique_peers, 1);
    }

    #[test]
    fn release_version_outranks_its_prerelease() {
        assert!(version_is_newer("0.15.1", "0.15.1-alpha.3"));
        assert!(!version_is_newer("0.15.1-alpha.3", "0.15.1"));
        assert!(version_is_newer("0.15.1", "0.15.1-rc.1"));
        assert!(version_is_newer("0.16.0-alpha.1", "0.15.1"));
        assert!(!version_is_newer("0.15.0", "0.15.1"));
    }

    #[test]
    fn prerelease_identifiers_follow_semver_ordering() {
        assert!(version_is_newer("0.15.1-alpha.10", "0.15.1-alpha.3"));
        assert!(!version_is_newer("0.15.1-alpha.3", "0.15.1-alpha.10"));
        assert!(version_is_newer("0.15.1-beta", "0.15.1-alpha.9"));
        assert!(!version_is_newer("0.15.1-alpha", "0.15.1-alpha.1"));
        assert!(version_is_newer("0.15.1-alpha.1", "0.15.1-alpha"));
        // Numeric identifiers rank below alphanumeric identifiers.
        assert!(version_is_newer("0.15.1-alpha.x", "0.15.1-alpha.9"));
    }

    #[test]
    fn build_metadata_and_leading_v_do_not_affect_precedence() {
        assert!(!version_is_newer("0.15.1+build.5", "0.15.1"));
        assert!(!version_is_newer("0.15.1", "0.15.1+build.5"));
        assert!(version_is_newer("v0.16.0", "0.15.1"));
    }

    #[test]
    fn newly_created_node_key_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "podping-node-key-{}-{nanos}",
            std::process::id()
        ));
        let path = path.to_str().unwrap();

        let key = load_or_create_node_key(path).unwrap();
        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // The existing file is loaded rather than replaced.
        let reloaded = load_or_create_node_key(path).unwrap();
        assert_eq!(key.to_bytes(), reloaded.to_bytes());

        fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn existing_node_key_permissions_are_tightened() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_test_dir("existing-key-mode");
        let path = dir.join("node.key");
        fs::write(&path, [0u8; 32]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        harden_node_key_permissions(&path_str(&path));

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // --- security regression helpers -------------------------------------------------------------

    fn temp_test_dir(label: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "podping-gossipwatcher-test-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn path_str(path: &std::path::Path) -> String {
        path.to_string_lossy().into_owned()
    }

    fn signed_notification(key: &SigningKey, seq: Option<u64>) -> GossipNotification {
        let mut notif = GossipNotification {
            version: "1.0".to_string(),
            sender: hex::encode(key.verifying_key().to_bytes()),
            timestamp: 1_700_000_000,
            medium: "podcast".to_string(),
            reason: "feed_update".to_string(),
            iris: vec!["ipfs://example".to_string()],
            seq,
            signature: None,
        };
        let sig = key.sign(&notif.canonical_bytes());
        notif.signature = Some(hex::encode(sig.to_bytes()));
        notif
    }

    fn received_event(payload: Vec<u8>, delivered_from: iroh::EndpointId) -> Event {
        Event::Received(iroh_gossip::api::Message {
            content: bytes::Bytes::from(payload),
            scope: iroh_gossip::proto::DeliveryScope::Neighbors,
            delivered_from,
        })
    }

    struct HealthSnapshot {
        last_notification: u64,
        notifications: u64,
        sources: HashSet<String>,
        peer_names: HashMap<String, PeerNameEntry>,
    }

    fn feed_event(
        event: Event,
        trusted: HashSet<String>,
        allow_untrusted: bool,
        peers_file: &str,
        trusted_file: &str,
    ) -> HealthSnapshot {
        let my_node_id = iroh::SecretKey::from_bytes(&[42u8; 32]).public();
        let trusted_publishers = Arc::new(RwLock::new(trusted));
        let last = Arc::new(AtomicU64::new(0));
        let count = Arc::new(AtomicU64::new(0));
        let sources = Arc::new(Mutex::new(HashSet::new()));
        let names = Arc::new(RwLock::new(HashMap::new()));
        let neighbor_tx = Arc::new(Mutex::new(None));
        let seqs = Arc::new(Mutex::new(HashMap::new()));
        let sse: Option<Arc<sse::SseBus>> = None;
        let db: Option<Arc<Mutex<archive::Archive>>> = None;

        handle_event(
            event,
            peers_file,
            &my_node_id,
            &trusted_publishers,
            trusted_file,
            &last,
            &db,
            &neighbor_tx,
            &names,
            &sse,
            &count,
            &seqs,
            &sources,
            allow_untrusted,
        );

        let sources_snapshot = sources.lock().unwrap().clone();
        let names_snapshot = names.read().unwrap().clone();
        HealthSnapshot {
            last_notification: last.load(Ordering::Relaxed),
            notifications: count.load(Ordering::Relaxed),
            sources: sources_snapshot,
            peer_names: names_snapshot,
        }
    }

    fn has_valid_sig(notif: &GossipNotification) -> bool {
        notif.verify_signature() == Ok(true)
    }

    // --- #10: ed25519 signatures are mandatory --------------------------------------------------

    #[test]
    fn trusted_sender_with_valid_signature_is_authorized() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let notif = signed_notification(&key, None);
        let trusted = HashSet::from([notif.sender.clone()]);
        assert!(notification_is_authorized(&notif, &trusted, false).is_ok());
        assert!(has_valid_sig(&notif));
    }

    #[test]
    fn trusted_sender_with_missing_signature_is_rejected() {
        let key = SigningKey::from_bytes(&[8u8; 32]);
        let mut notif = signed_notification(&key, None);
        notif.signature = None;
        let trusted = HashSet::from([notif.sender.clone()]);
        assert!(notification_is_authorized(&notif, &trusted, false).is_err());
        assert!(notification_is_authorized(&notif, &trusted, true).is_err());
    }

    #[test]
    fn trusted_sender_with_wrong_signature_is_rejected() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let attacker = SigningKey::from_bytes(&[10u8; 32]);
        let mut notif = signed_notification(&key, None);
        let forged_sig = attacker.sign(&notif.canonical_bytes());
        notif.signature = Some(hex::encode(forged_sig.to_bytes()));
        let trusted = HashSet::from([notif.sender.clone()]);
        assert!(notification_is_authorized(&notif, &trusted, false).is_err());
        assert!(notification_is_authorized(&notif, &trusted, true).is_err());
    }

    #[test]
    fn untrusted_sender_with_valid_signature_is_only_accepted_with_allow_untrusted() {
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let notif = signed_notification(&key, None);
        let trusted = HashSet::from([hex::encode([12u8; 32])]);
        assert!(notification_is_authorized(&notif, &trusted, false).is_err());
        assert!(notification_is_authorized(&notif, &trusted, true).is_ok());
    }

    #[test]
    fn trust_matching_normalizes_sender_hex_case() {
        let key = SigningKey::from_bytes(&[28u8; 32]);
        let lower = signed_notification(&key, None);
        let mut upper = lower.clone();
        upper.sender = lower.sender.to_ascii_uppercase();
        let sig = key.sign(&upper.canonical_bytes());
        upper.signature = Some(hex::encode(sig.to_bytes()));

        let trusted = HashSet::from([lower.sender.clone()]);
        assert!(notification_is_authorized(&upper, &trusted, false).is_ok());
    }

    #[test]
    fn catchup_payload_requires_signature_and_trust() {
        let key = SigningKey::from_bytes(&[13u8; 32]);
        let notif = signed_notification(&key, Some(7));
        let payload = serde_json::to_vec(&notif).unwrap();
        let trusted = HashSet::from([notif.sender.clone()]);

        assert!(parse_authorized_notification(&payload, &trusted, false).is_some());

        let mut unsigned = notif.clone();
        unsigned.signature = None;
        let unsigned_payload = serde_json::to_vec(&unsigned).unwrap();
        assert!(parse_authorized_notification(&unsigned_payload, &trusted, false).is_none());
        assert!(parse_authorized_notification(&unsigned_payload, &trusted, true).is_none());

        let empty = HashSet::new();
        assert!(parse_authorized_notification(&payload, &empty, false).is_none());
        assert!(parse_authorized_notification(&payload, &empty, true).is_some());
    }

    // --- #11: fail-closed trust configuration ---------------------------------------------------

    #[test]
    fn missing_trust_file_fails_closed_unless_allow_untrusted() {
        let dir = temp_test_dir("missing-trust");
        let path = path_str(&dir.join("trusted.txt"));

        assert!(load_trusted_publishers(&path).is_err());
        assert!(resolve_trusted_publishers(&path, false).is_err());
        assert!(resolve_trusted_publishers(&path, true).unwrap().is_empty());
    }

    #[test]
    fn unreadable_trust_path_fails_closed_unless_allow_untrusted() {
        let dir = temp_test_dir("unreadable-trust");
        let path = path_str(&dir); // a directory cannot be read as a file

        assert!(load_trusted_publishers(&path).is_err());
        assert!(resolve_trusted_publishers(&path, false).is_err());
        assert!(resolve_trusted_publishers(&path, true).unwrap().is_empty());
    }

    #[test]
    fn empty_and_comment_only_trust_files_deny_everything_by_default() {
        let dir = temp_test_dir("empty-trust");
        let key = SigningKey::from_bytes(&[14u8; 32]);
        let notif = signed_notification(&key, None);

        for (name, contents) in [("empty.txt", ""), ("comments.txt", "# comment\n\n  # another\n")] {
            let path = dir.join(name);
            fs::write(&path, contents).unwrap();
            let keys = load_trusted_publishers(&path_str(&path)).unwrap();
            assert!(keys.is_empty());
            assert!(notification_is_authorized(&notif, &keys, false).is_err());
            assert!(notification_is_authorized(&notif, &keys, true).is_ok());
        }
    }

    #[test]
    fn trust_file_normalises_uppercase_and_ignores_comments_and_blanks() {
        let dir = temp_test_dir("valid-trust");
        let path = dir.join("trusted.txt");
        let upper = hex::encode([0xABu8; 32]).to_ascii_uppercase();
        let lower = hex::encode([0xCDu8; 32]);
        fs::write(&path, format!("# trusted\n\n{upper}\n  {lower}  \n")).unwrap();

        let keys = load_trusted_publishers(&path_str(&path)).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&upper.to_ascii_lowercase()));
        assert!(keys.contains(&lower));
    }

    #[test]
    fn truncated_or_non_hex_trust_keys_are_rejected() {
        let dir = temp_test_dir("bad-trust");
        for (name, contents) in [
            ("short.txt", "abcd\n".to_string()),
            ("nonhex.txt", format!("{}x\n", "a".repeat(63))),
        ] {
            let path = dir.join(name);
            fs::write(&path, contents).unwrap();
            assert!(load_trusted_publishers(&path_str(&path)).is_err(), "{name} should fail");
        }
    }

    #[test]
    fn atomic_trust_rewrite_sorts_and_leaves_no_temp_file() {
        let dir = temp_test_dir("atomic-trust");
        let path = dir.join("trusted.txt");
        fs::write(&path, "# old contents are replaced\n").unwrap();
        let peers = HashSet::from([
            "bb".repeat(32),
            "aa".repeat(32),
            "cc".repeat(32),
        ]);

        save_trusted_publishers(&path_str(&path), &peers).unwrap();

        let contents = fs::read_to_string(&path).unwrap();
        assert_eq!(
            contents,
            format!("{}\n{}\n{}\n", "aa".repeat(32), "bb".repeat(32), "cc".repeat(32))
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
    }

    #[test]
    fn atomic_trust_rewrite_failure_preserves_existing_target() {
        let dir = temp_test_dir("atomic-failure");
        let target = dir.join("trusted-dir");
        fs::create_dir_all(&target).unwrap();

        let result = save_trusted_publishers(&path_str(&target), &HashSet::from(["aa".repeat(32)]));
        assert!(result.is_err());
        assert!(target.is_dir());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
    }

    // --- #13: remote display strings are sanitised ----------------------------------------------

    #[test]
    fn sanitizer_escapes_ansi_and_newlines() {
        let out = sanitize_remote_display("evil\x1b[31m\nPODPING: forged\r");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\n'));
        assert!(!out.contains('\r'));
        assert!(out.contains("\\u{1b}"));
        assert!(out.contains("\\n"));
    }

    #[test]
    fn sanitizer_caps_long_remote_strings() {
        let out = sanitize_remote_display(&"A".repeat(REMOTE_DISPLAY_MAX_CHARS * 4));
        assert_eq!(out.chars().count(), REMOTE_DISPLAY_MAX_CHARS);
    }

    #[test]
    fn sender_prefix_is_char_safe_for_non_ascii_input() {
        let out = sender_prefix("éééééééééé");
        assert_eq!(out.chars().count(), 8);
        assert!(!out.contains("\\u"));
    }

    #[test]
    fn friendly_name_with_control_characters_is_escaped() {
        let out = sanitize_friendly_name("node\x1b[2J\nname");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\n'));
        assert!(out.contains("\\u{1b}"));
        assert!(out.contains("\\n"));
    }

    // --- #14: unauthenticated announce node IDs ------------------------------------------------

    #[test]
    fn announce_node_id_must_match_the_delivering_peer() {
        let delivered = iroh::SecretKey::from_bytes(&[15u8; 32]).public();
        let spoofed = iroh::SecretKey::from_bytes(&[16u8; 32]).public();

        assert_eq!(
            validated_announce_node_id(&delivered.to_string(), &delivered),
            Some(delivered)
        );
        assert_eq!(validated_announce_node_id(&spoofed.to_string(), &delivered), None);
        assert_eq!(validated_announce_node_id("not-a-node-id", &delivered), None);
    }

    #[test]
    fn spoofed_peer_announce_is_not_persisted_or_added_to_peer_names() {
        let dir = temp_test_dir("spoofed-announce");
        let peers_file = path_str(&dir.join("known_peers.txt"));
        let trusted_file = path_str(&dir.join("trusted.txt"));
        let delivered = iroh::SecretKey::from_bytes(&[17u8; 32]).public();
        let spoofed = iroh::SecretKey::from_bytes(&[18u8; 32]).public();
        let payload = serde_json::json!({
            "type": "peer_announce",
            "node_id": spoofed.to_string(),
            "version": "0.15.1",
            "timestamp": 1,
            "friendly_name": "evil\x1b[31m\nname"
        });

        let snapshot = feed_event(
            received_event(serde_json::to_vec(&payload).unwrap(), delivered),
            HashSet::new(),
            true,
            &peers_file,
            &trusted_file,
        );

        assert!(!Path::new(&peers_file).exists(), "announce must not write known peers");
        assert!(snapshot.peer_names.is_empty(), "spoofed node ID entered peer_names");
        assert_eq!(snapshot.notifications, 0);
        assert_eq!(snapshot.last_notification, 0);
    }

    #[test]
    fn direct_peer_announce_name_is_sanitized_and_kept_under_validated_id() {
        let dir = temp_test_dir("direct-announce");
        let peers_file = path_str(&dir.join("known_peers.txt"));
        let trusted_file = path_str(&dir.join("trusted.txt"));
        let delivered = iroh::SecretKey::from_bytes(&[19u8; 32]).public();
        let payload = serde_json::json!({
            "type": "peer_announce",
            "node_id": delivered.to_string(),
            "version": "0.15.1",
            "timestamp": 1,
            "friendly_name": "good\x1b[31m\nname"
        });

        let snapshot = feed_event(
            received_event(serde_json::to_vec(&payload).unwrap(), delivered),
            HashSet::new(),
            true,
            &peers_file,
            &trusted_file,
        );

        let entry = snapshot.peer_names.get(&delivered.to_string()).expect("direct announce should be named");
        assert!(!entry.name.contains('\x1b'));
        assert!(!entry.name.contains('\n'));
    }

    // --- #16: health counters only move for accepted notifications ------------------------------

    #[test]
    fn accepted_notification_updates_health_counters_and_source() {
        let dir = temp_test_dir("accepted-health");
        let peers_file = path_str(&dir.join("known_peers.txt"));
        let trusted_file = path_str(&dir.join("trusted.txt"));
        let signing = SigningKey::from_bytes(&[20u8; 32]);
        let notif = signed_notification(&signing, Some(1));
        let deliverer = iroh::SecretKey::from_bytes(&[21u8; 32]).public();
        let trusted = HashSet::from([notif.sender.clone()]);

        let snapshot = feed_event(
            received_event(serde_json::to_vec(&notif).unwrap(), deliverer),
            trusted,
            false,
            &peers_file,
            &trusted_file,
        );

        assert_eq!(snapshot.notifications, 1);
        assert!(snapshot.last_notification > 0);
        assert_eq!(snapshot.sources, HashSet::from([deliverer.to_string()]));
    }

    #[test]
    fn forged_notification_does_not_move_health_counters() {
        let dir = temp_test_dir("forged-health");
        let peers_file = path_str(&dir.join("known_peers.txt"));
        let trusted_file = path_str(&dir.join("trusted.txt"));
        let trusted_key = SigningKey::from_bytes(&[22u8; 32]);
        let attacker = SigningKey::from_bytes(&[23u8; 32]);
        let mut forged = signed_notification(&trusted_key, Some(1));
        let forged_sig = attacker.sign(&forged.canonical_bytes());
        forged.signature = Some(hex::encode(forged_sig.to_bytes()));
        let deliverer = iroh::SecretKey::from_bytes(&[24u8; 32]).public();
        let trusted = HashSet::from([forged.sender.clone()]);

        let snapshot = feed_event(
            received_event(serde_json::to_vec(&forged).unwrap(), deliverer),
            trusted,
            false,
            &peers_file,
            &trusted_file,
        );

        assert_eq!(snapshot.notifications, 0);
        assert_eq!(snapshot.last_notification, 0);
        assert!(snapshot.sources.is_empty());
    }

    #[test]
    fn unsigned_trusted_notification_does_not_move_health_counters() {
        let dir = temp_test_dir("unsigned-health");
        let peers_file = path_str(&dir.join("known_peers.txt"));
        let trusted_file = path_str(&dir.join("trusted.txt"));
        let signing = SigningKey::from_bytes(&[25u8; 32]);
        let mut unsigned = signed_notification(&signing, Some(1));
        unsigned.signature = None;
        let deliverer = iroh::SecretKey::from_bytes(&[26u8; 32]).public();
        let trusted = HashSet::from([unsigned.sender.clone()]);

        let snapshot = feed_event(
            received_event(serde_json::to_vec(&unsigned).unwrap(), deliverer),
            trusted,
            false,
            &peers_file,
            &trusted_file,
        );

        assert_eq!(snapshot.notifications, 0);
        assert_eq!(snapshot.last_notification, 0);
        assert!(snapshot.sources.is_empty());
    }

    #[test]
    fn peer_announce_does_not_update_notification_counters_or_sources() {
        let dir = temp_test_dir("announce-health");
        let peers_file = path_str(&dir.join("known_peers.txt"));
        let trusted_file = path_str(&dir.join("trusted.txt"));
        let delivered = iroh::SecretKey::from_bytes(&[27u8; 32]).public();
        let payload = serde_json::json!({
            "type": "peer_announce",
            "node_id": delivered.to_string(),
            "version": "0.15.1",
            "timestamp": 1
        });

        let snapshot = feed_event(
            received_event(serde_json::to_vec(&payload).unwrap(), delivered),
            HashSet::new(),
            true,
            &peers_file,
            &trusted_file,
        );

        assert_eq!(snapshot.notifications, 0);
        assert_eq!(snapshot.last_notification, 0);
        assert!(snapshot.sources.is_empty());
    }

    #[test]
    fn archive_payload_length_accepts_only_live_gossip_sizes() {
        assert!(!archive_sync_payload_len_ok(0));
        assert!(archive_sync_payload_len_ok(1));
        assert!(archive_sync_payload_len_ok(MAX_GOSSIP_MESSAGE_BYTES));
        assert!(!archive_sync_payload_len_ok(MAX_GOSSIP_MESSAGE_BYTES + 1));
        assert!(!archive_sync_payload_len_ok(10_000_000));
    }

    #[test]
    fn catchup_cursor_rewinds_overlap_for_clock_skew() {
        assert_eq!(
            catchup_since_from_latest(Some(10_000), 20_000),
            10_000 - CATCHUP_CURSOR_OVERLAP_SECS
        );
        assert_eq!(
            catchup_since_from_latest(Some(100), 20_000),
            0,
            "a cursor inside the overlap must not underflow"
        );
        assert_eq!(
            catchup_since_from_latest(None, 100_000),
            100_000 - 86_400
        );
    }


}
