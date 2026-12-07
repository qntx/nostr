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
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK(kind IN ('id', 'coord')),
  key TEXT NOT NULL,
  deleter TEXT NOT NULL,
  until INTEGER,
  UNIQUE(kind, key)
);
CREATE INDEX IF NOT EXISTS tombstones_deleter_seq
  ON tombstones(deleter, seq);
CREATE TABLE IF NOT EXISTS tombstone_deleters (
  deleter TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  oldest_seq INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tombstone_deleters_rank
  ON tombstone_deleters(count, oldest_seq);
CREATE TABLE IF NOT EXISTS tombstone_total (
  total INTEGER NOT NULL
);
INSERT INTO tombstone_total (total)
  SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM tombstone_total);
CREATE TRIGGER IF NOT EXISTS tombstones_insert
  AFTER INSERT ON tombstones
BEGIN
  INSERT INTO tombstone_deleters (deleter, count, oldest_seq)
    VALUES (NEW.deleter, 1, NEW.seq)
    ON CONFLICT(deleter) DO UPDATE SET count = count + 1;
  UPDATE tombstone_total SET total = total + 1;
END;
CREATE TRIGGER IF NOT EXISTS tombstones_delete
  AFTER DELETE ON tombstones
BEGIN
  UPDATE tombstone_deleters
    SET count = count - 1,
        oldest_seq = COALESCE(
          (SELECT MIN(seq) FROM tombstones WHERE deleter = OLD.deleter),
          oldest_seq)
    WHERE deleter = OLD.deleter;
  DELETE FROM tombstone_deleters WHERE deleter = OLD.deleter AND count = 0;
  UPDATE tombstone_total SET total = total - 1;
END;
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
DROP TABLE IF EXISTS tombstone_deleters;
DROP TABLE IF EXISTS tombstone_total;
DROP TABLE IF EXISTS pending_deletions;
DROP TABLE IF EXISTS pending_deleters;
DROP TABLE IF EXISTS pending_total;
DROP TABLE IF EXISTS outbox_bounds;
DROP TABLE IF EXISTS events;
";
