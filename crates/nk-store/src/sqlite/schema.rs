//! Schema constants — byte-identical to `storage/sqlite.ts` (asserted by a
//! test that extracts the template literals from the TS source).

/// Bump on any schema change: a database whose `user_version` does not match
/// is dropped and recreated, not migrated (the store caches relay data).
pub(crate) const SCHEMA_VERSION: i64 = 4;

pub(crate) const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  pubkey TEXT NOT NULL,
  kind INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  content TEXT NOT NULL,
  tags TEXT NOT NULL,
  sig TEXT NOT NULL,
  address TEXT,
  first_seen INTEGER NOT NULL,
  expiration INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS events_address
  ON events(address) WHERE address IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_expiration
  ON events(expiration) WHERE expiration IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_kind_created ON events(kind, created_at DESC, id);
CREATE INDEX IF NOT EXISTS events_pubkey_kind_created
  ON events(pubkey, kind, created_at DESC, id);
CREATE INDEX IF NOT EXISTS events_pubkey_created ON events(pubkey, created_at DESC, id);
CREATE INDEX IF NOT EXISTS events_created ON events(created_at DESC, id);
CREATE TABLE IF NOT EXISTS tags (
  event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tags_name_value_created
  ON tags(name, value, created_at DESC);
CREATE INDEX IF NOT EXISTS tags_event_id ON tags(event_id);
CREATE TABLE IF NOT EXISTS tombstones (
  kind TEXT NOT NULL CHECK(kind IN ('id', 'coord')),
  key TEXT NOT NULL,
  until INTEGER,
  PRIMARY KEY(kind, key)
);
CREATE TABLE IF NOT EXISTS pending_deletions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL,
  pubkey TEXT NOT NULL,
  UNIQUE(id, pubkey)
);
CREATE INDEX IF NOT EXISTS pending_deletions_pubkey_seq
  ON pending_deletions(pubkey, seq);
CREATE TABLE IF NOT EXISTS pending_deleters (
  pubkey TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  oldest_seq INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_deleters_rank
  ON pending_deleters(count, oldest_seq);
CREATE TABLE IF NOT EXISTS pending_total (
  total INTEGER NOT NULL
);
INSERT INTO pending_total (total)
  SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM pending_total);
CREATE TRIGGER IF NOT EXISTS pending_deletions_insert
  AFTER INSERT ON pending_deletions
BEGIN
  INSERT INTO pending_deleters (pubkey, count, oldest_seq)
    VALUES (NEW.pubkey, 1, NEW.seq)
    ON CONFLICT(pubkey) DO UPDATE SET count = count + 1;
  UPDATE pending_total SET total = total + 1;
END;
CREATE TRIGGER IF NOT EXISTS pending_deletions_delete
  AFTER DELETE ON pending_deletions
BEGIN
  UPDATE pending_deleters
    SET count = count - 1,
        oldest_seq = COALESCE(
          (SELECT MIN(seq) FROM pending_deletions WHERE pubkey = OLD.pubkey),
          oldest_seq)
    WHERE pubkey = OLD.pubkey;
  DELETE FROM pending_deleters WHERE pubkey = OLD.pubkey AND count = 0;
  UPDATE pending_total SET total = total - 1;
END;
CREATE TABLE IF NOT EXISTS outbox_bounds (
  pubkey TEXT NOT NULL,
  kind INTEGER NOT NULL,
  oldest INTEGER NOT NULL,
  newest INTEGER NOT NULL,
  PRIMARY KEY(pubkey, kind)
);
";

/// Dropping a table also drops its indexes. Child tables go before `events`
/// so the drop is safe under `PRAGMA foreign_keys`.
pub(crate) const DROP_SQL: &str = "
DROP TABLE IF EXISTS tags;
DROP TABLE IF EXISTS tombstones;
DROP TABLE IF EXISTS pending_deletions;
DROP TABLE IF EXISTS pending_deleters;
DROP TABLE IF EXISTS pending_total;
DROP TABLE IF EXISTS outbox_bounds;
DROP TABLE IF EXISTS events;
";

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    reason = "a missing template constant must fail the test loudly"
)]
mod tests {
    use super::*;

    /// The DDL, DROP and version constants must stay byte-identical with the
    /// reference backend so a database file is interchangeable between
    /// languages.
    #[test]
    fn schema_matches_ts() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packages/nostr/src/storage/sqlite.ts"
        ));
        let template = |name: &str| -> String {
            let marker = format!("const {name} = `");
            let start = source.find(&marker).map_or_else(
                || panic!("{name} not found in sqlite.ts"),
                |i| i + marker.len(),
            );
            let end = source[start..]
                .find('`')
                .map_or_else(|| panic!("unterminated {name} in sqlite.ts"), |i| start + i);
            source[start..end].to_owned()
        };
        assert_eq!(SCHEMA_SQL, template("SCHEMA_SQL"));
        assert_eq!(DROP_SQL, template("DROP_SQL"));
        let version_marker = "const SCHEMA_VERSION = ";
        let start = source.find(version_marker).map_or_else(
            || panic!("SCHEMA_VERSION not found in sqlite.ts"),
            |i| i + version_marker.len(),
        );
        let end = source[start..].find(';').map_or_else(
            || panic!("unterminated SCHEMA_VERSION in sqlite.ts"),
            |i| start + i,
        );
        assert_eq!(SCHEMA_VERSION.to_string(), source[start..end].trim());
    }
}
