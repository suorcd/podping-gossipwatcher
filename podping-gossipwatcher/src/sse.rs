use axum::{
    extract::Query,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
    routing::get,
    Router,
};
use serde::Deserialize;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

/// Replay history is bounded by both this hard maximum and the operator's
/// `SSE_BUFFER_SIZE`. 10k retained notifications is a few megabytes at the
/// usual payload size and keeps a typo from reserving unbounded memory.
pub const MAX_SSE_BUFFER_SIZE: usize = 10_000;

#[derive(Debug, Deserialize, Default, Clone)]
pub struct EventFilter {
    pub medium: Option<String>,
    pub reason: Option<String>,
    pub sender: Option<String>,
}

/// Validate an `SSE_BUFFER_SIZE` value. Zero would make `broadcast::channel`
/// panic; a very large value could exhaust memory with replayed payloads.
pub fn validate_buffer_size(size: usize) -> Result<usize, String> {
    if size == 0 {
        return Err("SSE_BUFFER_SIZE must be at least 1".to_string());
    }
    if size > MAX_SSE_BUFFER_SIZE {
        return Err(format!(
            "SSE_BUFFER_SIZE must be at most {} (got {})",
            MAX_SSE_BUFFER_SIZE, size
        ));
    }
    Ok(size)
}

/// Parse an `SSE_BIND_ADDR` value, rejecting anything that is not a socket
/// address. Startup uses the same helper so a bad address is fatal rather
/// than silently replaced with the default.
pub fn parse_bind_addr(value: &str) -> Result<SocketAddr, String> {
    value
        .parse()
        .map_err(|e| format!("invalid SSE_BIND_ADDR '{value}': {e}"))
}

/// Fan-out point for SSE notifications.
///
/// A bounded ring buffer holds the most recent payloads. `subscribe` snapshots
/// that ring while holding the same lock used by `publish` and registers the
/// live broadcast receiver in the same critical section, so a payload is
/// either in the snapshot or delivered live — never both, never neither.
pub struct SseBus {
    tx: broadcast::Sender<String>,
    backlog: Mutex<VecDeque<String>>,
    capacity: usize,
}

impl SseBus {
    pub fn new(buffer_size: usize) -> Result<Self, String> {
        let capacity = validate_buffer_size(buffer_size)?;
        let (tx, _rx) = broadcast::channel(capacity);
        Ok(Self {
            tx,
            backlog: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        })
    }

    /// Record a notification in the replay ring and send it to live subscribers.
    pub fn publish(&self, json: String) {
        let mut backlog = self.backlog.lock().unwrap();
        if backlog.len() == self.capacity {
            backlog.pop_front();
        }
        backlog.push_back(json.clone());
        // Deliberately sent while the backlog lock is held: `subscribe` takes
        // the same lock, which makes snapshot + live registration atomic.
        let _ = self.tx.send(json);
    }

    /// Snapshot the replay ring and register for live events atomically.
    pub fn subscribe(&self) -> SseSubscription {
        let backlog = self.backlog.lock().unwrap();
        let rx = self.tx.subscribe();
        let replay = backlog.iter().cloned().collect();
        drop(backlog);
        SseSubscription { replay, rx }
    }
}

pub struct SseSubscription {
    replay: Vec<String>,
    rx: broadcast::Receiver<String>,
}

/// One item from a subscription, before HTTP filtering. Keeping this separate
/// from axum's `Event` lets the delivery semantics be unit-tested.
#[derive(Debug, PartialEq, Eq)]
pub enum BusEvent {
    Notification(String),
    /// The subscriber fell behind and the broadcast channel dropped `n`
    /// notifications. Surfaced to the client as an `event: lagged` frame.
    Lagged(u64),
}

/// Replay the snapshot first, then follow the live broadcast. Broadcast lag is
/// reported explicitly instead of being silently discarded.
fn subscription_stream(sub: SseSubscription) -> impl tokio_stream::Stream<Item = BusEvent> {
    let replay = tokio_stream::iter(sub.replay).map(BusEvent::Notification);
    let live = BroadcastStream::new(sub.rx).filter_map(|result| match result {
        Ok(json) => Some(BusEvent::Notification(json)),
        Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(n)) => {
            Some(BusEvent::Lagged(n))
        }
    });
    replay.chain(live)
}

/// Bind `addr`, start the axum server, and return the publishing bus.
///
/// Binding happens before the server task is spawned so a port conflict (or an
/// unbindable address) fails startup instead of leaving the watcher running
/// without the configured SSE endpoint.
pub async fn start_sse_server(
    addr: SocketAddr,
    buffer_size: usize,
) -> anyhow::Result<Arc<SseBus>> {
    let bus = Arc::new(SseBus::new(buffer_size).map_err(anyhow::Error::msg)?);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow::anyhow!("cannot bind SSE server on {addr}: {e}"))?;

    let router_bus = bus.clone();
    let app = Router::new()
        .route("/", get(health_handler))
        .route(
            "/events",
            get(move |query| sse_handler(query, router_bus.clone())),
        );

    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            // Binding succeeded, so this is a runtime failure of the
            // configured endpoint. Exiting is better than continuing headless
            // while consumers believe the stream is available.
            eprintln!("\x1b[1;31m[FATAL] SSE server error: {}\x1b[0m", e);
            std::process::exit(1);
        }
    });

    println!("  SSE server listening on {}", addr);
    Ok(bus)
}

async fn health_handler() -> impl IntoResponse {
    format!("gossip-listener SSE v{}", env!("CARGO_PKG_VERSION"))
}

async fn sse_handler(
    Query(filter): Query<EventFilter>,
    bus: Arc<SseBus>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let stream = subscription_stream(bus.subscribe()).filter_map(move |event| match event {
        BusEvent::Notification(json_str) => matches_filter(&json_str, &filter)
            .then(|| Ok(Event::default().event("podping").data(json_str))),
        BusEvent::Lagged(dropped) => {
            let payload = serde_json::json!({
                "error": "lagged",
                "dropped": dropped,
            })
            .to_string();
            Some(Ok(Event::default().event("lagged").data(payload)))
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

fn matches_filter(json_str: &str, filter: &EventFilter) -> bool {
    // No filters = pass everything
    if filter.medium.is_none() && filter.reason.is_none() && filter.sender.is_none() {
        return true;
    }
    // Minimal deserialization to check filter fields
    let parsed: serde_json::Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(_) => return true, // can't parse, let it through
    };
    if let Some(ref medium) = filter.medium {
        if parsed.get("medium").and_then(|v| v.as_str()) != Some(medium.as_str()) {
            return false;
        }
    }
    if let Some(ref reason) = filter.reason {
        if parsed.get("reason").and_then(|v| v.as_str()) != Some(reason.as_str()) {
            return false;
        }
    }
    if let Some(ref sender_prefix) = filter.sender {
        match parsed.get("sender").and_then(|v| v.as_str()) {
            Some(sender) if sender.starts_with(sender_prefix.as_str()) => {}
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notif(medium: &str, sender: &str) -> String {
        serde_json::json!({
            "medium": medium,
            "reason": "update",
            "sender": sender,
        })
        .to_string()
    }

    #[test]
    fn zero_buffer_is_rejected() {
        assert!(validate_buffer_size(0).is_err());
        assert!(SseBus::new(0).is_err());
    }

    #[test]
    fn oversized_buffer_is_rejected() {
        assert!(validate_buffer_size(MAX_SSE_BUFFER_SIZE + 1).is_err());
        assert!(SseBus::new(MAX_SSE_BUFFER_SIZE + 1).is_err());
        assert!(SseBus::new(MAX_SSE_BUFFER_SIZE).is_ok());
    }

    #[test]
    fn buffer_size_one_is_accepted() {
        assert_eq!(validate_buffer_size(1), Ok(1));
        assert!(SseBus::new(1).is_ok());
    }

    #[test]
    fn bind_addr_parser_rejects_garbage() {
        assert!(parse_bind_addr("not-an-address").is_err());
        assert!(parse_bind_addr("127.0.0.1:8089").is_ok());
        assert!(parse_bind_addr("[::1]:8089").is_ok());
    }

    #[test]
    fn filters_match_medium_reason_and_sender_prefix() {
        let json = notif("music", "abcdef0123");
        let medium = EventFilter {
            medium: Some("music".to_string()),
            ..Default::default()
        };
        let other_medium = EventFilter {
            medium: Some("podcast".to_string()),
            ..Default::default()
        };
        assert!(matches_filter(&json, &medium));
        assert!(!matches_filter(&json, &other_medium));

        let reason = EventFilter {
            reason: Some("update".to_string()),
            ..Default::default()
        };
        assert!(matches_filter(&json, &reason));

        let sender = EventFilter {
            sender: Some("abcd".to_string()),
            ..Default::default()
        };
        let other_sender = EventFilter {
            sender: Some("ffff".to_string()),
            ..Default::default()
        };
        assert!(matches_filter(&json, &sender));
        assert!(!matches_filter(&json, &other_sender));
    }

    #[test]
    fn no_filter_passes_everything_including_unparseable_payloads() {
        let filter = EventFilter::default();
        assert!(matches_filter("not json", &filter));
        assert!(matches_filter(&notif("music", "abc"), &filter));
    }

    #[tokio::test]
    async fn new_subscriber_replays_bounded_backlog_in_order() {
        let bus = SseBus::new(3).unwrap();
        for n in 0..5 {
            bus.publish(format!("event-{n}"));
        }

        let mut stream = Box::pin(subscription_stream(bus.subscribe()));
        for expected in ["event-2", "event-3", "event-4"] {
            match stream.next().await {
                Some(BusEvent::Notification(json)) => assert_eq!(json, expected),
                other => panic!("expected replay {expected}, got {other:?}"),
            }
        }

        bus.publish("event-5".to_string());
        match stream.next().await {
            Some(BusEvent::Notification(json)) => assert_eq!(json, "event-5"),
            other => panic!("expected live event-5, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn publishing_before_subscribe_landed_in_replay_not_live() {
        let bus = SseBus::new(8).unwrap();
        bus.publish("before".to_string());

        let mut stream = Box::pin(subscription_stream(bus.subscribe()));
        assert_eq!(
            stream.next().await,
            Some(BusEvent::Notification("before".to_string()))
        );
        bus.publish("after".to_string());
        assert_eq!(
            stream.next().await,
            Some(BusEvent::Notification("after".to_string()))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_publish_and_subscribe_neither_gaps_nor_duplicates() {
        use std::collections::HashSet;
        use std::sync::Barrier;
        use std::time::Duration;

        let bus = Arc::new(SseBus::new(2_000).unwrap());
        let barrier = Arc::new(Barrier::new(2));

        let publisher = {
            let bus = bus.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                for n in 0..1_000 {
                    bus.publish(format!("event-{n}"));
                }
            })
        };

        barrier.wait();
        let subscription = bus.subscribe();
        publisher.join().unwrap();

        let mut stream = Box::pin(subscription_stream(subscription));
        let mut seen = HashSet::new();
        while let Ok(Some(event)) = tokio::time::timeout(Duration::from_secs(1), stream.next()).await
        {
            match event {
                BusEvent::Notification(json) => {
                    assert!(seen.insert(json.clone()), "duplicate delivery: {json}");
                }
                BusEvent::Lagged(_) => panic!("capacity was large enough to avoid lag"),
            }
            if seen.len() == 1_000 {
                break;
            }
        }
        assert_eq!(seen.len(), 1_000, "missing notifications across replay + live");
    }

    #[tokio::test]
    async fn slow_subscriber_is_told_how_many_events_were_dropped() {
        let bus = SseBus::new(2).unwrap();
        let sub = bus.subscribe();
        for n in 0..5 {
            bus.publish(format!("event-{n}"));
        }

        let mut stream = Box::pin(subscription_stream(sub));
        match stream.next().await {
            Some(BusEvent::Lagged(dropped)) => assert!(dropped >= 1),
            other => panic!("expected a lagged event, got {other:?}"),
        }
        // The stream continues with events that are still in the channel.
        assert!(matches!(
            stream.next().await,
            Some(BusEvent::Notification(_))
        ));
    }

    #[tokio::test]
    async fn bind_conflict_returns_an_error_instead_of_running_headless() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let err = match start_sse_server(addr, 4).await {
            Ok(_) => panic!("binding an in-use address unexpectedly succeeded"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("cannot bind SSE server"),
            "unexpected error: {err}"
        );
    }
}
