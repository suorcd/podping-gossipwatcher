use rusqlite::{params, Connection};
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum number of rows a single catch-up page may contain. This bounds the
/// memory the archive-sync server materialises for one request. At the 64 KiB
/// per-message cap, 1,000 rows is at most ~64 MiB even in the worst case, which
/// keeps a single page from exhausting a small node. Clients that need more
/// history repeat the request with an offset (see main.rs).
pub const MAX_ARCHIVE_PAGE_SIZE: usize = 1_000;

/// Live gossip messages are capped at 64 KiB. Archive rows larger than this are
/// legacy junk (from the old 10 MB catch-up limit) and are never served.
pub const MAX_ARCHIVE_PAYLOAD_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub struct Archive {
    conn: Connection,
}

impl Archive {
    // Open (or create) the SQLite archive at the given path.
    pub fn open(path: &str) -> Result<Self, Box<dyn Error>> {
        let conn = Connection::open(path)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS messages (
                 hash       TEXT PRIMARY KEY,
                 payload    BLOB,
                 created_at INTEGER,
                 notified_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS manifest (
                 hour_key   TEXT,
                 hash       TEXT,
                 sender     TEXT,
                 medium     TEXT,
                 reason     TEXT,
                 timestamp  INTEGER,
                 iri_count  INTEGER,
                 UNIQUE(hour_key, hash)
             );",
        )?;

        Self::migrate(&conn)?;

        // Catch-up pages filter and order by the notification timestamp.
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_messages_notified_at
                 ON messages (notified_at);",
        )?;

        Ok(Archive { conn })
    }

    /// Add `notified_at` to archives created by older versions and backfill it
    /// with the local insertion time, which is the best approximation available
    /// for rows that predate the column.
    fn migrate(conn: &Connection) -> Result<(), Box<dyn Error>> {
        let has_notified_at = {
            let mut stmt = conn.prepare("PRAGMA table_info(messages)")?;
            let mut cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            let mut found = false;
            for col in cols.by_ref() {
                if col? == "notified_at" {
                    found = true;
                    break;
                }
            }
            found
        };

        if !has_notified_at {
            conn.execute("ALTER TABLE messages ADD COLUMN notified_at INTEGER", [])?;
        }

        // Backfill both freshly-added columns and any directly-inserted NULLs.
        let backfilled = conn.execute(
            "UPDATE messages SET notified_at = created_at WHERE notified_at IS NULL",
            [],
        )?;
        if backfilled > 0 {
            println!(
                "[ARCHIVE] Backfilled notified_at for {} existing row(s)",
                backfilled
            );
        }

        Ok(())
    }

    // Store a notification payload, deduplicating by its blake3 content hash.
    // Returns `true` if the row was newly inserted, `false` if it already existed.
    pub fn store(
        &self,
        payload: &[u8],
        sender: &str,
        medium: &str,
        reason: &str,
        timestamp: u64,
        iri_count: usize,
    ) -> Result<bool, Box<dyn Error>> {
        let hash = blake3::hash(payload);
        let hash_hex = hash.to_hex().to_string();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_secs();

        // `created_at` remains the local insertion time (used for retention and
        // as a migration fallback). Catch-up uses the notification's own
        // timestamp so peers agree regardless of when each row was inserted.
        // INSERT OR IGNORE deduplicates by content hash
        let notified_at = timestamp.min(i64::MAX as u64) as i64;
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO messages (hash, payload, created_at, notified_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![hash_hex, payload, now as i64, notified_at],
        )?;

        // hour_key for manifest partitioning: "YYYY-MM-DD-HH"
        let hour_key = {
            // Simple hour key from unix timestamp
            let hours_since_epoch = timestamp / 3600;
            let day = hours_since_epoch / 24;
            let hour = hours_since_epoch % 24;
            let days_since_epoch = day;
            // Approximate date from days since epoch
            format!("{}-{:02}", days_since_epoch, hour)
        };

        self.conn.execute(
            "INSERT OR IGNORE INTO manifest (hour_key, hash, sender, medium, reason, timestamp, iri_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                hour_key,
                hash_hex,
                sender,
                medium,
                reason,
                timestamp as i64,
                iri_count as i64,
            ],
        )?;

        Ok(inserted > 0)
    }

    /// Return at most `limit` (clamped to [`MAX_ARCHIVE_PAGE_SIZE`]) message
    /// payloads whose `notified_at >= since`, ordered by notification time.
    pub fn messages_since(
        &self,
        since: u64,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
        self.messages_page(since, 0, limit)
    }

    /// One catch-up page. `offset` skips rows already delivered for this
    /// `since` value; ordering is total (`notified_at`, then content hash) so
    /// pages are stable. Oversized legacy rows are filtered in SQL so a page
    /// never exceeds the live gossip payload limit.
    pub fn messages_page(
        &self,
        since: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
        let limit = limit.min(MAX_ARCHIVE_PAGE_SIZE);
        if limit == 0 {
            return Ok(Vec::new());
        }

        let mut stmt = self.conn.prepare(
            "SELECT payload FROM messages
             WHERE notified_at >= ?1
               AND length(payload) <= ?2
             ORDER BY notified_at ASC, hash ASC
             LIMIT ?3 OFFSET ?4",
        )?;

        let rows = stmt
            .query_map(
                params![
                    since.min(i64::MAX as u64) as i64,
                    MAX_ARCHIVE_PAYLOAD_BYTES as i64,
                    limit as i64,
                    offset.min(i64::MAX as usize) as i64,
                ],
                |row| row.get::<_, Vec<u8>>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(rows)
    }

    /// Return the latest notification timestamp in the archive, or `None` if
    /// empty. This is the catch-up cursor used on the next restart.
    pub fn latest_timestamp(&self) -> Result<Option<u64>, Box<dyn Error>> {
        let result: Option<i64> = self
            .conn
            .query_row("SELECT MAX(notified_at) FROM messages", [], |row| {
                row.get(0)
            })?;

        Ok(result.map(|ts| ts as u64))
    }

    /// Delete messages inserted before `cutoff` (unix seconds) and prune the
    /// manifest by notification timestamp. Retention is based on local
    /// insertion time so a publisher-controlled timestamp cannot trigger an
    /// immediate delete. Returns the number of messages removed.
    pub fn cleanup_older_than(&self, cutoff: u64) -> Result<usize, Box<dyn Error>> {
        let cutoff = cutoff.min(i64::MAX as u64) as i64;
        let removed = self
            .conn
            .execute("DELETE FROM messages WHERE created_at < ?1", params![cutoff])?;
        self.conn.execute(
            "DELETE FROM manifest WHERE timestamp < ?1",
            params![cutoff],
        )?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;

    fn temp_db_path(tag: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!(
                "podping-archive-test-{tag}-{}-{nanos}.db",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned()
    }

    fn store_ts(archive: &Archive, ts: u64, iri_count: usize) {
        archive
            .store(
                format!("payload-{ts}").as_bytes(),
                "sender",
                "music",
                "feed_update",
                ts,
                iri_count,
            )
            .unwrap();
    }

    #[test]
    fn migration_adds_and_backfills_notified_at() {
        let path = temp_db_path("migrate");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE messages (
                     hash TEXT PRIMARY KEY,
                     payload BLOB,
                     created_at INTEGER
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO messages (hash, payload, created_at) VALUES ('h', X'00', 1234)",
                [],
            )
            .unwrap();
        }

        let archive = Archive::open(&path).unwrap();
        let notified: Option<i64> = archive
            .conn
            .query_row("SELECT notified_at FROM messages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(notified, Some(1234));
        assert_eq!(archive.latest_timestamp().unwrap(), Some(1234));

        let index_count: i64 = archive
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name = 'idx_messages_notified_at'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index_count, 1);

        drop(archive);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn messages_are_ordered_by_notification_timestamp() {
        let archive = Archive::open(":memory:").unwrap();
        // Insert out of timestamp order; created_at is effectively identical.
        store_ts(&archive, 300, 1);
        store_ts(&archive, 100, 1);
        store_ts(&archive, 200, 1);

        let payloads = archive.messages_since(0, 10).unwrap();
        let timestamps: Vec<String> = payloads
            .iter()
            .map(|p| String::from_utf8(p.clone()).unwrap())
            .collect();
        assert_eq!(
            timestamps,
            vec!["payload-100", "payload-200", "payload-300"]
        );
    }

    #[test]
    fn messages_since_applies_limit() {
        let archive = Archive::open(":memory:").unwrap();
        for ts in 1..=10 {
            store_ts(&archive, ts, 1);
        }
        let page = archive.messages_since(0, 3).unwrap();
        assert_eq!(page.len(), 3);
        assert_eq!(page[0], b"payload-1");
        assert_eq!(page[2], b"payload-3");
    }

    #[test]
    fn messages_since_hard_caps_page_size() {
        // > MAX_ARCHIVE_PAGE_SIZE rows with since = 0 must still materialise
        // only one bounded page (the old implementation loaded everything).
        let archive = Archive::open(":memory:").unwrap();
        archive.conn.execute_batch("BEGIN").unwrap();
        {
            let mut stmt = archive
                .conn
                .prepare(
                    "INSERT INTO messages (hash, payload, created_at, notified_at)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .unwrap();
            for i in 0..(MAX_ARCHIVE_PAGE_SIZE + 25) {
                stmt.execute(params![
                    format!("hash-{i}"),
                    b"tiny".to_vec(),
                    i as i64,
                    i as i64
                ])
                .unwrap();
            }
        }
        archive.conn.execute_batch("COMMIT").unwrap();

        let page = archive.messages_since(0, usize::MAX).unwrap();
        assert_eq!(page.len(), MAX_ARCHIVE_PAGE_SIZE);
    }

    #[test]
    fn pages_do_not_overlap_or_skip_with_duplicate_timestamps() {
        let archive = Archive::open(":memory:").unwrap();
        // Three messages share each timestamp to force ties across page edges.
        let mut expected = HashSet::new();
        for i in 0..25u64 {
            let ts = 100 + i / 3;
            let payload = format!("payload-{i}-at-{ts}");
            expected.insert(payload.clone());
            archive
                .store(&payload.into_bytes(), "sender", "music", "feed_update", ts, 1)
                .unwrap();
        }

        let mut seen = HashSet::new();
        let mut offset = 0usize;
        loop {
            let page = archive.messages_page(0, offset, 7).unwrap();
            let len = page.len();
            for payload in page {
                let text = String::from_utf8(payload).unwrap();
                assert!(seen.insert(text.clone()), "duplicate page row: {text}");
            }
            if len < 7 {
                break;
            }
            offset += len;
        }
        assert_eq!(seen, expected);
    }

    #[test]
    fn inclusive_since_boundary_replays_same_timestamp_for_retry() {
        let archive = Archive::open(":memory:").unwrap();
        for (payload, ts) in [("a", 200u64), ("b", 200), ("c", 300)] {
            archive
                .store(
                    payload.as_bytes(),
                    "sender",
                    "music",
                    "feed_update",
                    ts,
                    1,
                )
                .unwrap();
        }

        let page = archive.messages_since(200, 10).unwrap();
        assert_eq!(page.len(), 3, "since is inclusive so retries cannot skip");
    }

    #[test]
    fn oversized_legacy_payloads_are_not_served() {
        let archive = Archive::open(":memory:").unwrap();
        archive
            .store(
                &vec![b'x'; MAX_ARCHIVE_PAYLOAD_BYTES + 1],
                "sender",
                "music",
                "feed_update",
                100,
                1,
            )
            .unwrap();
        store_ts(&archive, 101, 1);

        let page = archive.messages_since(0, 10).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0], b"payload-101");
    }

    #[test]
    fn cleanup_removes_old_messages_by_insertion_time() {
        let archive = Archive::open(":memory:").unwrap();
        store_ts(&archive, 100, 1);
        store_ts(&archive, 200, 1);
        // Pretend the first row was inserted long ago; the second is recent.
        archive
            .conn
            .execute(
                "UPDATE messages SET created_at = 10 WHERE notified_at = 100",
                [],
            )
            .unwrap();
        archive
            .conn
            .execute(
                "UPDATE messages SET created_at = 1000 WHERE notified_at = 200",
                [],
            )
            .unwrap();

        assert_eq!(archive.cleanup_older_than(500).unwrap(), 1);
        let remaining = archive.messages_since(0, 10).unwrap();
        assert_eq!(remaining, vec![b"payload-200".to_vec()]);
    }
}
