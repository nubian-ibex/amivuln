// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SQLite-backed HTTP cache (ADR-0005).
//!
//! Entries carry the validators (`ETag`, `Last-Modified`) so callers can
//! revalidate, and the cache classifies each lookup against two ages: the TTL
//! (fresh) and `stale_max_age` (still usable when the network fails). Time is
//! always passed in as Unix seconds so tests control the clock.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

/// Largest body the cache accepts for one entry.
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Schema version stored in `PRAGMA user_version`.
///
/// Version 2 stores bodies zstd-compressed (ADR-0034). Version 1 files are read
/// as they are and upgraded when opened for writing.
const SCHEMA_VERSION: i64 = 2;

/// Bodies shorter than this are stored as they are.
const COMPRESS_MIN_BYTES: usize = 1024;

/// First bytes of a zstd frame. A stored body that starts with them is a
/// compressed body: [`compress`] compresses any body that would start with
/// them, so a raw body is never mistaken for one.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Entries held by a batch before they are committed together (ADR-0041).
const BATCH_ENTRIES: usize = 64;

/// An entry of a batch, not committed yet. The body is as stored.
#[derive(Debug)]
struct Pending {
    key: String,
    stored: Vec<u8>,
    etag: Option<String>,
    last_modified: Option<String>,
    now: i64,
}

fn compress(body: &[u8]) -> Vec<u8> {
    if body.len() < COMPRESS_MIN_BYTES && !body.starts_with(&ZSTD_MAGIC) {
        return body.to_vec();
    }
    let mut out = Vec::with_capacity(body.len() / 4);
    // `Fastest` is the only level the encoder implements.
    ruzstd::encoding::compress(body, &mut out, ruzstd::encoding::CompressionLevel::Fastest);
    out
}

fn decompress(stored: Vec<u8>) -> Result<Vec<u8>, CacheError> {
    use std::io::Read;
    if !stored.starts_with(&ZSTD_MAGIC) {
        return Ok(stored);
    }
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(stored.as_slice())
        .map_err(|e| CacheError::Io(std::io::Error::other(e.to_string())))?;
    let mut out = Vec::new();
    // The limit keeps a corrupt or hostile entry from filling the memory.
    (&mut decoder)
        .take(u64::try_from(MAX_BODY_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut out)?;
    if out.len() > MAX_BODY_BYTES {
        return Err(CacheError::BodyTooLarge(out.len()));
    }
    Ok(out)
}

/// Cache failures.
#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    /// SQLite reported an error.
    #[error("cache database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The database was written by a newer amivuln.
    #[error(
        "cache schema version {0} is newer than this amivuln supports ({SCHEMA_VERSION}); run `amivuln cache clear`"
    )]
    NewerSchema(i64),
    /// The body exceeds [`MAX_BODY_BYTES`].
    #[error("refusing to cache a {0} byte body (limit {MAX_BODY_BYTES})")]
    BodyTooLarge(usize),
    /// Creating the cache directory or setting permissions failed.
    #[error("cache directory error: {0}")]
    Io(#[from] std::io::Error),
}

/// A cached response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Response body.
    pub body: Vec<u8>,
    /// `ETag` validator, when the server sent one.
    pub etag: Option<String>,
    /// `Last-Modified` validator, when the server sent one.
    pub last_modified: Option<String>,
    /// Unix seconds when the body was last confirmed current.
    pub fetched_at: i64,
}

/// Freshness limits, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Entries younger than this are fresh.
    pub ttl: i64,
    /// Entries up to this age may still be served when the source is down.
    pub stale_max_age: i64,
}

/// Result of a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// Nothing cached.
    Miss,
    /// Within the TTL: use without asking the network.
    Fresh(Entry),
    /// Past the TTL but within `stale_max_age`: revalidate, fall back to this.
    Stale(Entry),
    /// Older than `stale_max_age`: only the validators are useful.
    Expired(Entry),
}

/// How old `entry` is for `policy`.
fn classify(entry: Entry, now: i64, policy: Policy) -> Lookup {
    // A clock that went backwards counts as age zero, not negative.
    let age = now.saturating_sub(entry.fetched_at).max(0);
    if age < policy.ttl {
        Lookup::Fresh(entry)
    } else if age <= policy.stale_max_age {
        Lookup::Stale(entry)
    } else {
        Lookup::Expired(entry)
    }
}

/// Counts for `amivuln cache info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    /// Number of entries.
    pub entries: u64,
    /// Total stored bytes (bodies are kept compressed).
    pub bytes: u64,
}

/// The cache handle.
#[derive(Debug)]
pub struct Cache {
    conn: Connection,
    /// The entries of the open batch; `None` outside one.
    pending: RefCell<Option<Vec<Pending>>>,
}

impl Cache {
    /// Opens (creating if needed) the database at `path`.
    ///
    /// On Unix the parent directory is created with mode 0700 and the file is
    /// restricted to 0600.
    ///
    /// # Errors
    ///
    /// Fails on I/O errors, SQLite errors or a newer schema.
    pub fn open(path: &Path) -> Result<Self, CacheError> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            create_private_dir(dir)?;
        }
        let conn = Connection::open(path)?;
        restrict_file(path)?;
        Self::init(conn, true)
    }

    /// Opens an existing database read-only (the installed offline database).
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors or a newer schema.
    pub fn open_read_only(path: &Path) -> Result<Self, CacheError> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Self::init(conn, false)
    }

    /// Opens an in-memory cache (tests).
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors.
    pub fn in_memory() -> Result<Self, CacheError> {
        Self::init(Connection::open_in_memory()?, true)
    }

    fn init(conn: Connection, writable: bool) -> Result<Self, CacheError> {
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(CacheError::NewerSchema(version));
        }
        if version < 1 {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS http_cache (
                     key           TEXT PRIMARY KEY NOT NULL,
                     body          BLOB NOT NULL,
                     etag          TEXT,
                     last_modified TEXT,
                     fetched_at    INTEGER NOT NULL
                 ) WITHOUT ROWID;
                 PRAGMA user_version = 2;",
            )?;
        } else if version < SCHEMA_VERSION && writable {
            conn.execute_batch("PRAGMA user_version = 2;")?;
        }
        Ok(Self {
            conn,
            pending: RefCell::new(None),
        })
    }

    /// Classifies the cached entry for `key` at time `now`.
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors.
    pub fn get(&self, key: &str, now: i64, policy: Policy) -> Result<Lookup, CacheError> {
        let pending = self.pending.borrow().as_ref().and_then(|batch| {
            let p = batch.iter().rev().find(|p| p.key == key)?;
            Some((
                p.stored.clone(),
                p.etag.clone(),
                p.last_modified.clone(),
                p.now,
            ))
        });
        if let Some((stored, etag, last_modified, fetched_at)) = pending {
            let entry = Entry {
                body: decompress(stored)?,
                etag,
                last_modified,
                fetched_at,
            };
            return Ok(classify(entry, now, policy));
        }
        let entry = self
            .conn
            .query_row(
                "SELECT body, etag, last_modified, fetched_at FROM http_cache WHERE key = ?1",
                [key],
                |r| {
                    Ok(Entry {
                        body: r.get(0)?,
                        etag: r.get(1)?,
                        last_modified: r.get(2)?,
                        fetched_at: r.get(3)?,
                    })
                },
            )
            .optional()?;
        let Some(mut entry) = entry else {
            return Ok(Lookup::Miss);
        };
        entry.body = decompress(std::mem::take(&mut entry.body))?;
        Ok(classify(entry, now, policy))
    }

    /// Stores a response, replacing any previous entry for `key`.
    ///
    /// # Errors
    ///
    /// Fails when the body is above [`MAX_BODY_BYTES`] or on SQLite errors.
    pub fn put(
        &self,
        key: &str,
        body: &[u8],
        etag: Option<&str>,
        last_modified: Option<&str>,
        now: i64,
    ) -> Result<(), CacheError> {
        if body.len() > MAX_BODY_BYTES {
            return Err(CacheError::BodyTooLarge(body.len()));
        }
        let entry = Pending {
            key: key.to_owned(),
            stored: compress(body),
            etag: etag.map(str::to_owned),
            last_modified: last_modified.map(str::to_owned),
            now,
        };
        let full = match self.pending.borrow_mut().as_mut() {
            Some(batch) => {
                batch.push(entry);
                batch.len() >= BATCH_ENTRIES
            }
            None => return Ok(self.write(&entry)?),
        };
        if full {
            self.flush()?;
        }
        Ok(())
    }

    fn write(&self, entry: &Pending) -> rusqlite::Result<()> {
        self.conn
            .prepare_cached(
                "INSERT INTO http_cache (key, body, etag, last_modified, fetched_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(key) DO UPDATE SET body = excluded.body, etag = excluded.etag,
                     last_modified = excluded.last_modified, fetched_at = excluded.fetched_at",
            )?
            .execute(params![
                entry.key,
                entry.stored,
                entry.etag,
                entry.last_modified,
                entry.now
            ])?;
        Ok(())
    }

    /// Commits what the open batch holds, in one transaction.
    fn flush(&self) -> Result<(), CacheError> {
        let batch = match self.pending.borrow_mut().as_mut() {
            Some(batch) if !batch.is_empty() => std::mem::take(batch),
            _ => return Ok(()),
        };
        let transaction = self.conn.unchecked_transaction()?;
        for entry in &batch {
            self.write(entry)?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Holds the following [`Cache::put`] calls and commits them in groups,
    /// until [`Cache::end_batch`]: one disk synchronisation per group instead
    /// of one per entry. [`Cache::get`] sees them at once. The database is
    /// only locked while a group is committed. A process that dies loses the
    /// group it held, which is fetched again.
    pub fn start_batch(&self) {
        self.pending.borrow_mut().get_or_insert_default();
    }

    /// Commits what is left of the batch and writes one entry at a time again.
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors; the entries of the group are then not kept.
    pub fn end_batch(&self) -> Result<(), CacheError> {
        let flushed = self.flush();
        *self.pending.borrow_mut() = None;
        flushed
    }

    /// Marks an entry as confirmed current (after a `304 Not Modified`).
    /// Returns false when the key does not exist.
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors.
    pub fn touch(&self, key: &str, now: i64) -> Result<bool, CacheError> {
        self.flush()?;
        let n = self.conn.execute(
            "UPDATE http_cache SET fetched_at = ?2 WHERE key = ?1",
            params![key, now],
        )?;
        Ok(n > 0)
    }

    /// Removes the entries older than `max_age` seconds, which no lookup can
    /// serve any more (past `stale_max_age` only the validators are useful).
    /// Returns how many were removed. Without this the cache keeps one entry
    /// per package version ever asked about.
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors.
    pub fn prune(&self, now: i64, max_age: i64) -> Result<usize, CacheError> {
        self.flush()?;
        Ok(self.conn.execute(
            "DELETE FROM http_cache WHERE fetched_at < ?1",
            [now.saturating_sub(max_age)],
        )?)
    }

    /// Removes the entries whose key `unwanted` picks, and rebuilds the file so
    /// that nothing removed, now or earlier, can be read from it.
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors.
    pub fn forget(&self, unwanted: impl Fn(&str) -> bool) -> Result<usize, CacheError> {
        self.flush()?;
        let keys = self
            .conn
            .prepare("SELECT key FROM http_cache")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut removed = 0;
        for key in keys.iter().filter(|k| unwanted(k)) {
            removed += self
                .conn
                .execute("DELETE FROM http_cache WHERE key = ?1", [key])?;
        }
        self.conn.execute_batch("VACUUM")?;
        Ok(removed)
    }

    /// Removes every entry and rebuilds the file, so that none of them can be
    /// read from it.
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors.
    pub fn clear(&self) -> Result<(), CacheError> {
        self.flush()?;
        self.conn.execute_batch("DELETE FROM http_cache; VACUUM")?;
        Ok(())
    }

    /// Entry count and total body size.
    ///
    /// # Errors
    ///
    /// Fails on SQLite errors.
    pub fn info(&self) -> Result<Info, CacheError> {
        self.flush()?;
        let (entries, bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(body)), 0) FROM http_cache",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(Info {
            entries: u64::try_from(entries).unwrap_or(0),
            bytes: u64::try_from(bytes).unwrap_or(0),
        })
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_file(_: &Path) -> std::io::Result<()> {
    Ok(())
}

pub mod offline;

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        ttl: 100,
        stale_max_age: 1000,
    };

    fn cache() -> Cache {
        Cache::in_memory().unwrap()
    }

    #[test]
    fn prune_removes_only_what_no_lookup_can_serve() {
        let c = cache();
        c.put("old", b"1", None, None, 100).unwrap();
        c.put("edge", b"2", None, None, 1000).unwrap();
        c.put("new", b"3", None, None, 2000).unwrap();
        // At now = 2000 with a 1000 s limit, an entry exactly 1000 s old stays.
        assert_eq!(c.prune(2000, 1000).unwrap(), 1);
        assert_eq!(c.get("old", 2000, POLICY).unwrap(), Lookup::Miss);
        assert!(matches!(
            c.get("edge", 2000, POLICY).unwrap(),
            Lookup::Stale(_)
        ));
        assert!(matches!(
            c.get("new", 2000, POLICY).unwrap(),
            Lookup::Fresh(_)
        ));
        assert_eq!(c.prune(2000, 1000).unwrap(), 0, "idempotent");
    }

    #[test]
    fn miss_then_fresh_stale_expired() {
        let c = cache();
        assert_eq!(c.get("k", 0, POLICY).unwrap(), Lookup::Miss);
        c.put("k", b"body", Some("\"e1\""), Some("Mon"), 1000)
            .unwrap();
        assert!(matches!(
            c.get("k", 1000, POLICY).unwrap(),
            Lookup::Fresh(_)
        ));
        assert!(matches!(
            c.get("k", 1099, POLICY).unwrap(),
            Lookup::Fresh(_)
        ));
        assert!(matches!(
            c.get("k", 1100, POLICY).unwrap(),
            Lookup::Stale(_)
        ));
        assert!(matches!(
            c.get("k", 2000, POLICY).unwrap(),
            Lookup::Stale(_)
        ));
        let expired = c.get("k", 2001, POLICY).unwrap();
        assert!(matches!(&expired, Lookup::Expired(e) if e.etag.as_deref() == Some("\"e1\"")));
    }

    #[test]
    fn batched_writes_are_read_back_and_committed_together() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.sqlite");
        let writer = Cache::open(&path).unwrap();
        let other = Cache::open(&path).unwrap();
        writer.start_batch();
        writer.put("k", b"one", None, None, 0).unwrap();
        writer.put("k", b"two", None, None, 0).unwrap();
        assert!(matches!(
            writer.get("k", 0, POLICY).unwrap(),
            Lookup::Fresh(e) if e.body == b"two"
        ));
        assert_eq!(other.get("k", 0, POLICY).unwrap(), Lookup::Miss);
        writer.end_batch().unwrap();
        assert!(matches!(
            other.get("k", 0, POLICY).unwrap(),
            Lookup::Fresh(e) if e.body == b"two"
        ));
        writer.put("after", b"b", None, None, 0).unwrap();
        assert!(matches!(
            other.get("after", 0, POLICY).unwrap(),
            Lookup::Fresh(_)
        ));
    }

    #[test]
    fn a_full_batch_is_committed_without_waiting_for_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.sqlite");
        let writer = Cache::open(&path).unwrap();
        writer.start_batch();
        for i in 0..BATCH_ENTRIES {
            writer.put(&i.to_string(), b"b", None, None, 0).unwrap();
        }
        let other = Cache::open(&path).unwrap();
        assert_eq!(other.info().unwrap().entries, BATCH_ENTRIES as u64);
    }

    #[test]
    fn clearing_during_a_batch_leaves_nothing_behind() {
        let c = cache();
        c.start_batch();
        c.put("k", b"b", None, None, 0).unwrap();
        c.clear().unwrap();
        c.end_batch().unwrap();
        assert_eq!(c.info().unwrap().entries, 0);
    }

    #[test]
    fn put_replaces_and_keeps_validators() {
        let c = cache();
        c.put("k", b"one", Some("a"), None, 10).unwrap();
        c.put("k", b"two", None, Some("lm"), 20).unwrap();
        let want = Entry {
            body: b"two".to_vec(),
            etag: None,
            last_modified: Some("lm".into()),
            fetched_at: 20,
        };
        assert_eq!(c.get("k", 20, POLICY).unwrap(), Lookup::Fresh(want));
    }

    #[test]
    fn touch_refreshes_age() {
        let c = cache();
        c.put("k", b"b", None, None, 0).unwrap();
        assert!(matches!(c.get("k", 500, POLICY).unwrap(), Lookup::Stale(_)));
        assert!(c.touch("k", 500).unwrap());
        assert!(matches!(c.get("k", 500, POLICY).unwrap(), Lookup::Fresh(_)));
        assert!(!c.touch("missing", 1).unwrap());
    }

    #[test]
    fn clock_going_backwards_is_fresh_not_a_panic() {
        let c = cache();
        c.put("k", b"b", None, None, 5000).unwrap();
        assert!(matches!(c.get("k", 10, POLICY).unwrap(), Lookup::Fresh(_)));
    }

    /// Whether the bytes of the file hold `needle`.
    fn on_disk(path: &Path, needle: &str) -> bool {
        std::fs::read(path)
            .unwrap()
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    }

    /// A cache on disk with a key that holds `FAKESECRET`, already deleted once
    /// so that a copy of it sits in the free pages, and written again.
    fn with_a_secret(dir: &Path) -> (std::path::PathBuf, Cache) {
        let path = dir.join("cache.sqlite");
        let c = Cache::open(&path).unwrap();
        for i in 0..200 {
            let key = format!("https://FAKESECRET{i}@mirror.example/{i}");
            c.put(&key, &[b'x'; 100], None, None, 0).unwrap();
        }
        c.prune(10_000, 1).unwrap();
        c.put("https://FAKESECRET@m/x", b"b", None, None, 10_000)
            .unwrap();
        c.put("plain", b"kept", None, None, 10_000).unwrap();
        assert!(on_disk(&path, "FAKESECRET"));
        (path, c)
    }

    #[test]
    fn forgotten_keys_leave_no_trace_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (path, c) = with_a_secret(dir.path());
        assert_eq!(c.forget(|k| k.contains("FAKESECRET")).unwrap(), 1);
        assert!(matches!(
            c.get("plain", 10_000, POLICY).unwrap(),
            Lookup::Fresh(_)
        ));
        assert!(!on_disk(&path, "FAKESECRET"));
    }

    #[test]
    fn a_cleared_cache_leaves_no_trace_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (path, c) = with_a_secret(dir.path());
        c.clear().unwrap();
        assert!(!on_disk(&path, "FAKESECRET"));
    }

    #[test]
    fn info_and_clear() {
        let c = cache();
        assert_eq!(
            c.info().unwrap(),
            Info {
                entries: 0,
                bytes: 0
            }
        );
        c.put("a", b"123", None, None, 0).unwrap();
        c.put("b", b"45", None, None, 0).unwrap();
        assert_eq!(
            c.info().unwrap(),
            Info {
                entries: 2,
                bytes: 5
            }
        );
        c.clear().unwrap();
        assert_eq!(c.info().unwrap().entries, 0);
    }

    #[test]
    fn large_bodies_are_stored_compressed_and_read_back_whole() {
        let c = cache();
        let body = br#"{"affected":[{"package":"linux","versions":["6.8.0-31.31"]}]}"#.repeat(2000);
        c.put("big", &body, None, None, 0).unwrap();
        assert!(matches!(c.get("big", 0, POLICY).unwrap(), Lookup::Fresh(e) if e.body == body));
        let stored = c.info().unwrap().bytes;
        assert!(stored * 5 < body.len() as u64, "{stored} of {}", body.len());
    }

    #[test]
    fn a_body_that_looks_like_a_zstd_frame_survives() {
        let c = cache();
        let mut body = ZSTD_MAGIC.to_vec();
        body.extend_from_slice(b"not a frame");
        c.put("odd", &body, None, None, 0).unwrap();
        assert!(matches!(c.get("odd", 0, POLICY).unwrap(), Lookup::Fresh(e) if e.body == body));
    }

    #[test]
    fn a_version_1_file_is_read_and_upgraded_when_opened_for_writing() {
        let dir = std::env::temp_dir().join(format!("amivuln-v1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.sqlite");
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE http_cache (key TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL,
                 etag TEXT, last_modified TEXT, fetched_at INTEGER NOT NULL) WITHOUT ROWID;
                 INSERT INTO http_cache VALUES ('k', x'6f6c64', NULL, NULL, 0);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        let ro = Cache::open_read_only(&path).unwrap();
        assert!(matches!(ro.get("k", 0, POLICY).unwrap(), Lookup::Fresh(e) if e.body == b"old"));
        drop(ro);
        let rw = Cache::open(&path).unwrap();
        let v: i64 = rw
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn oversized_body_is_rejected() {
        let c = cache();
        let big = vec![0_u8; MAX_BODY_BYTES + 1];
        assert!(matches!(
            c.put("k", &big, None, None, 0),
            Err(CacheError::BodyTooLarge(_))
        ));
        assert_eq!(c.info().unwrap().entries, 0);
    }

    #[test]
    fn keys_with_sql_metacharacters_are_data() {
        let c = cache();
        let key = "x'; DROP TABLE http_cache;--";
        c.put(key, b"b", None, None, 0).unwrap();
        assert!(matches!(c.get(key, 0, POLICY).unwrap(), Lookup::Fresh(_)));
        assert_eq!(c.info().unwrap().entries, 1);
    }

    #[test]
    fn file_cache_persists_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/cache.sqlite");
        {
            let c = Cache::open(&path).unwrap();
            c.put("k", b"persisted", None, None, 0).unwrap();
        }
        let c = Cache::open(&path).unwrap();
        assert!(matches!(c.get("k", 0, POLICY).unwrap(), Lookup::Fresh(_)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
    }

    #[test]
    fn newer_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }
        assert!(matches!(
            Cache::open(&path),
            Err(CacheError::NewerSchema(99))
        ));
    }
}

/// Makes `cargo test` run the code examples in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
