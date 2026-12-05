//! SQLite persistence. Every statement is parameterised.
//!
//! Besides invoices the database keeps small bookkeeping tables: `meta` (the
//! address high-water mark, first start, flags, settings overrides), the ids
//! of used request events (replay protection that survives restarts), extra
//! operator keys added from the dashboard, and an audit log of operator actions.

use std::path::Path;
use std::sync::Mutex;

use rmcp::schemars::{self, JsonSchema};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Invoice lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Waiting for payment.
    Pending,
    /// Full amount seen, not yet sufficiently confirmed.
    Detected,
    /// Full amount confirmed. Terminal.
    Confirmed,
    /// Lifetime ended without full payment.
    Expired,
}

impl Status {
    /// Database / wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::Detected => "detected",
            Status::Confirmed => "confirmed",
            Status::Expired => "expired",
        }
    }

    fn parse(s: &str) -> Result<Status> {
        match s {
            "pending" => Ok(Status::Pending),
            "detected" => Ok(Status::Detected),
            "confirmed" => Ok(Status::Confirmed),
            "expired" => Ok(Status::Expired),
            other => Err(Error::Chain(format!("corrupt status '{other}' in database"))),
        }
    }
}

/// A stored invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceRow {
    pub id: String,
    pub index: u32,
    pub address: String,
    pub amount_sat: u64,
    pub memo: String,
    pub status: Status,
    pub received_sat: u64,
    pub confirmed_sat: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub settled_at: Option<u64>,
    pub creator: String,
    /// The invoice key it came in on (or was booked to by an operator).
    pub key: String,
    /// Insertion order: the cursor `list_invoices` pages by (indices repeat
    /// once addresses are pooled).
    pub seq: u32,
    /// Transactions the address had already seen when this invoice took it
    /// (a pooled address): they paid earlier invoices and never count here.
    pub prior_txids: Vec<String>,
    /// Payments confirmed at or below this height were on the address before
    /// the invoice was made (another wallet on the same account), and never
    /// count. `None`: the tip was not known yet, or the invoice is older than
    /// this rule; every payment counts.
    pub before_height: Option<u32>,
    /// Made through the public path while the spam shield was up: if it is
    /// never paid, its address may go to a later invoice (see [`crate::recycle`]).
    pub under_shield: bool,
    /// The invoice that had this address before, when the address was recycled.
    pub recycled_from: Option<String>,
}

/// Fields supplied when creating an invoice.
pub struct NewInvoice<'a> {
    pub id: &'a str,
    pub amount_sat: u64,
    pub memo: &'a str,
    pub created_at: u64,
    pub expires_at: u64,
    pub creator: &'a str,
    pub key: &'a str,
    /// See [`InvoiceRow::before_height`].
    pub before_height: Option<u32>,
    /// See [`InvoiceRow::under_shield`].
    pub under_shield: bool,
}

/// Aggregate figures of one key's invoices.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, JsonSchema)]
pub struct KeyTotals {
    pub key: String,
    pub pending: u64,
    pub detected: u64,
    pub confirmed: u64,
    pub expired: u64,
    pub confirmed_sat: u64,
    pub detected_sat: u64,
    /// When its latest confirmed invoice settled.
    pub last_paid_at: Option<u64>,
}

/// Aggregate figures for the dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Totals {
    pub pending: u64,
    pub detected: u64,
    pub confirmed: u64,
    pub expired: u64,
    pub confirmed_sat: u64,
    pub detected_sat: u64,
    pub next_index: u32,
}

/// The indices with a confirmed payment, in short (see [`Db::paid_spread`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PaidSpread {
    /// How many indices (an index the pool reused counts once).
    pub count: u32,
    /// The highest; `None` when there is none.
    pub last: Option<u32>,
    /// The widest step from one to the next, counting from −1 (0 when there is none).
    pub widest: u32,
}

/// The address pool as it is (see [`Db::pool_stats`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, JsonSchema)]
pub struct PoolStats {
    /// Addresses in the pool.
    pub members: u64,
    /// Of those, the ones an invoice holds now.
    pub busy: u64,
    /// Addresses taken out of the pool for good (too long a history).
    pub retired: u64,
    /// Addresses that carry more than one invoice.
    pub reused: u64,
}

/// The two recycling rules (see [`crate::recycle`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Invoices made under the shield, after the late grace.
    Spam,
    /// Any invoice, after the late grace and the quarantine.
    Unpaid,
}

impl Rule {
    pub fn as_str(self) -> &'static str {
        match self {
            Rule::Spam => "spam",
            Rule::Unpaid => "unpaid",
        }
    }
}

/// Which recycled addresses a new invoice may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recycled {
    /// Addresses the spam rule queued.
    pub spam: bool,
    /// Addresses the every-unpaid rule queued.
    pub unpaid: bool,
    /// Only addresses found without history at or after this time.
    pub checked_since: u64,
}

/// How recycling went (see [`Db::recycle_counts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, JsonSchema)]
pub struct RecycleCounts {
    /// Invoices that got a recycled address.
    pub handed_out: u64,
    /// Addresses waiting to be handed out again.
    pub queued: u64,
    /// Of those, the ones found without history in the latest check.
    pub armed: u64,
    /// Addresses that got a payment while waiting: never handed out again.
    pub dropped: u64,
}

/// An address's place in the recycling queue: rule, last check, dropped.
pub type QueuedRow = (String, Option<u64>, bool);

/// The lowest queued address checked recently enough, for a rule that is on.
const TAKE_RECYCLED: &str = "SELECT idx, address, from_id FROM recycle
     WHERE dropped = 0 AND checked_at >= ?1 AND ((rule = 'spam' AND ?2) OR (rule = 'unpaid' AND ?3))
     ORDER BY idx LIMIT 1";
/// Queue the addresses all of whose invoices expired unpaid at or before ?2
/// (and after ?4, where this rule last looked), never pooled, never queued;
/// for the spam rule, every one of their invoices was made under the shield.
/// The invoice named is the latest on the address.
const ENQUEUE: &str = "INSERT INTO recycle (idx, address, from_id, rule, queued_at)
     SELECT idx, address, id, ?1, ?3 FROM (
       SELECT i.idx, i.address, i.id, MAX(i.rowid) FROM invoices i
       WHERE i.status = 'expired' AND i.received_sat = 0 AND i.expires_at <= ?2 AND i.expires_at > ?4
         AND i.idx NOT IN (SELECT idx FROM pool) AND i.idx NOT IN (SELECT idx FROM recycle)
         AND NOT EXISTS (SELECT 1 FROM invoices j WHERE j.idx = i.idx
           AND (j.status <> 'expired' OR j.received_sat > 0 OR j.confirmed_sat > 0 OR j.expires_at > ?2
                OR (?1 = 'spam' AND j.under_shield = 0)))
       GROUP BY i.idx)";
/// The earliest expiry in (?1, ?2] of an invoice that is not settled yet.
const STILL_OPEN: &str =
    "SELECT MIN(expires_at) FROM invoices WHERE status IN ('pending', 'detected') AND expires_at > ?1 AND expires_at <= ?2";
/// Invoices that got a recycled address.
const HANDED_OUT: &str = "SELECT COUNT(*) FROM invoices WHERE recycled_from IS NOT NULL";
/// Waiting, checked at or after ?1, dropped.
const RECYCLE_COUNTS: &str = "SELECT COALESCE(SUM(dropped = 0), 0), COALESCE(SUM(dropped = 0 AND checked_at >= ?1), 0),
     COALESCE(SUM(dropped = 1), 0) FROM recycle";
/// A free pool address goes to a new invoice.
const TAKE_POOLED: &str = "UPDATE pool SET busy = 1, last_used = ?2 WHERE idx = ?1";
/// A fresh address joins the pool.
const JOIN_POOL: &str = "INSERT INTO pool (idx, address, last_used, busy) VALUES (?1, ?2, ?3, 1)";
/// An address's place in the recycling queue.
const STORY_QUEUED: &str = "SELECT rule, checked_at, dropped FROM recycle WHERE idx = ?1";

const COLUMNS: &str =
    "id, idx, address, amount_sat, memo, status, received_sat, confirmed_sat, created_at, expires_at, \
     settled_at, creator, key, rowid, prior_txids, before_height, under_shield, recycled_from";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS invoices (
    id            TEXT PRIMARY KEY,
    idx           INTEGER NOT NULL,
    address       TEXT NOT NULL,
    amount_sat    INTEGER NOT NULL,
    memo          TEXT NOT NULL,
    status        TEXT NOT NULL,
    received_sat  INTEGER NOT NULL DEFAULT 0,
    confirmed_sat INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    settled_at    INTEGER,
    creator       TEXT NOT NULL,
    key           TEXT NOT NULL DEFAULT 'invoices',
    prior_txids   TEXT NOT NULL DEFAULT '[]',
    before_height INTEGER,
    under_shield  INTEGER NOT NULL DEFAULT 0,
    recycled_from TEXT
);
CREATE TABLE IF NOT EXISTS recycle (
    idx        INTEGER PRIMARY KEY,
    address    TEXT NOT NULL,
    from_id    TEXT NOT NULL,
    rule       TEXT NOT NULL,
    queued_at  INTEGER NOT NULL,
    checked_at INTEGER,
    dropped    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS recycle_ready ON recycle(dropped, checked_at, idx);
CREATE TABLE IF NOT EXISTS pool (
    idx        INTEGER PRIMARY KEY,
    address    TEXT NOT NULL UNIQUE,
    last_used  INTEGER NOT NULL,
    busy       INTEGER NOT NULL,
    retired    INTEGER NOT NULL DEFAULT 0,
    seen_txids TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS used_requests (
    id        TEXT PRIMARY KEY,
    forget_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS operators (
    pubkey   TEXT PRIMARY KEY,
    label    TEXT NOT NULL,
    added_at INTEGER NOT NULL,
    added_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     INTEGER NOT NULL,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS relay_events (
    at    INTEGER NOT NULL,
    relay TEXT NOT NULL,
    kind  TEXT NOT NULL,
    ok    INTEGER NOT NULL,
    ms    INTEGER
);
CREATE INDEX IF NOT EXISTS relay_events_at ON relay_events(at);
CREATE TABLE IF NOT EXISTS service_keys (
    id               TEXT PRIMARY KEY,
    label            TEXT NOT NULL,
    description      TEXT NOT NULL,
    color            INTEGER NOT NULL,
    name             TEXT NOT NULL,
    public_invoicing INTEGER NOT NULL,
    announce         INTEGER NOT NULL,
    created_at       INTEGER NOT NULL,
    created_by       TEXT NOT NULL,
    archived_at      INTEGER
);
";

/// Appended to the database's file name for the copy kept before the rebuild.
pub const BEFORE_POOL_SUFFIX: &str = ".before-0.2";

/// Pool members, busy ones and retired ones.
const POOL_COUNTS: &str = "SELECT COALESCE(SUM(retired = 0), 0), COALESCE(SUM(busy = 1 AND retired = 0), 0),
     COALESCE(SUM(retired = 1), 0) FROM pool";
/// Addresses that carry more than one invoice.
const POOL_REUSED: &str = "SELECT COUNT(*) FROM (SELECT idx FROM invoices GROUP BY idx HAVING COUNT(*) > 1)";

/// Indexes of the invoices table, created after any rebuild.
const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS invoices_status ON invoices(status);
CREATE INDEX IF NOT EXISTS invoices_settled ON invoices(settled_at);
CREATE INDEX IF NOT EXISTS invoices_idx ON invoices(idx);
CREATE INDEX IF NOT EXISTS invoices_address ON invoices(address);
";

/// The paid indices in short: count, highest, widest step (from −1).
const PAID_SPREAD: &str = "SELECT COUNT(*), MAX(idx), COALESCE(MAX(idx - prev), 0) FROM (
     SELECT idx, LAG(idx, 1, -1) OVER (ORDER BY idx) AS prev
     FROM (SELECT DISTINCT idx FROM invoices WHERE confirmed_sat > 0))";

/// Databases from before the address pool made `idx` and `address` unique.
/// SQLite cannot drop a constraint, so the table is rebuilt once, keeping
/// every row and its rowid (the order invoices were made in).
const HAS_UNIQUE: &str = "SELECT COUNT(*) FROM pragma_index_list('invoices') WHERE origin = 'u'";
const REBUILD: &str = "
CREATE TABLE invoices_rebuilt (
    id            TEXT PRIMARY KEY,
    idx           INTEGER NOT NULL,
    address       TEXT NOT NULL,
    amount_sat    INTEGER NOT NULL,
    memo          TEXT NOT NULL,
    status        TEXT NOT NULL,
    received_sat  INTEGER NOT NULL DEFAULT 0,
    confirmed_sat INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    settled_at    INTEGER,
    creator       TEXT NOT NULL,
    key           TEXT NOT NULL DEFAULT 'invoices',
    prior_txids   TEXT NOT NULL DEFAULT '[]',
    before_height INTEGER,
    under_shield  INTEGER NOT NULL DEFAULT 0,
    recycled_from TEXT
);
INSERT INTO invoices_rebuilt (rowid, id, idx, address, amount_sat, memo, status, received_sat, confirmed_sat,
                              created_at, expires_at, settled_at, creator, key)
    SELECT rowid, id, idx, address, amount_sat, memo, status, received_sat, confirmed_sat,
           created_at, expires_at, settled_at, creator, key FROM invoices;
DROP TABLE invoices;
ALTER TABLE invoices_rebuilt RENAME TO invoices;
";

/// Databases from before invoice keys: every invoice came in on the original key.
const ADD_KEY_COLUMN: &str = "ALTER TABLE invoices ADD COLUMN key TEXT NOT NULL DEFAULT 'invoices'";
const HAS_KEY_COLUMN: &str = "SELECT COUNT(*) FROM pragma_table_info('invoices') WHERE name = 'key'";
/// Columns later versions added to `invoices`, each with the statement that
/// adds it to an older database: 0.2.2 (`before_height`: their invoices count
/// every payment) and 0.3.0 (address recycling: none of their invoices were
/// made under the shield, none has a recycled address).
const ADDED_COLUMNS: [(&str, &str); 3] = [
    ("before_height", "ALTER TABLE invoices ADD COLUMN before_height INTEGER"),
    (
        "under_shield",
        "ALTER TABLE invoices ADD COLUMN under_shield INTEGER NOT NULL DEFAULT 0",
    ),
    ("recycled_from", "ALTER TABLE invoices ADD COLUMN recycled_from TEXT"),
];
const HAS_COLUMN: &str = "SELECT COUNT(*) FROM pragma_table_info('invoices') WHERE name = ?1";
const KEY_INDEX: &str = "CREATE INDEX IF NOT EXISTS invoices_key ON invoices(key)";
const KEY_ROW_COLUMNS: &str =
    "id, label, description, color, name, public_invoicing, announce, created_at, created_by, archived_at";

/// How long relay results are kept: a little over the longest window shown.
pub const RELAY_EVENTS_KEPT_SECS: u64 = 8 * 86_400;

// A relay result lives with the network runtime; kept at its old path.
pub use crate::netruntime::RelayEventRow;

/// `meta` key of the next unused derivation index. Never decreases, so a
/// wiped database can never hand out an address that was already used.
const NEXT_INDEX: &str = "next_index";
/// Identifier of the account key this database belongs to.
const ACCOUNT: &str = "account_id";
const UPSERT_META: &str =
    "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value";
const REMEMBER_REQUEST: &str = "INSERT OR IGNORE INTO used_requests (id, forget_at) VALUES (?1, ?2)";
const BACKFILL_NEXT_INDEX: &str = "INSERT OR IGNORE INTO meta (key, value)
     SELECT ?1, CAST(COALESCE(MAX(idx) + 1, 0) AS TEXT) FROM invoices";

fn relay_event_row(r: &Row<'_>) -> rusqlite::Result<RelayEventRow> {
    Ok(RelayEventRow {
        at: r.get(0)?,
        relay: r.get(1)?,
        kind: r.get(2)?,
        ok: r.get(3)?,
        ms: r.get(4)?,
    })
}

/// A stored audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    pub at: u64,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

/// An operator key added from the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorRow {
    pub pubkey: String,
    pub label: String,
    pub added_at: u64,
    pub added_by: String,
}

/// Result of an integrity check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbCheck {
    pub ok: bool,
    pub size_bytes: u64,
    pub invoices: u64,
}

/// A row as read: the invoice, its status and its prior txids, both still to check.
type RawInvoice = (InvoiceRow, String, String);

fn row_to_invoice(r: &Row<'_>) -> rusqlite::Result<RawInvoice> {
    let status: String = r.get(5)?;
    Ok((
        InvoiceRow {
            id: r.get(0)?,
            index: r.get(1)?,
            address: r.get(2)?,
            amount_sat: r.get(3)?,
            memo: r.get(4)?,
            status: Status::Pending,
            received_sat: r.get(6)?,
            confirmed_sat: r.get(7)?,
            created_at: r.get(8)?,
            expires_at: r.get(9)?,
            settled_at: r.get(10)?,
            creator: r.get(11)?,
            key: r.get(12)?,
            seq: r.get(13)?,
            prior_txids: Vec::new(),
            before_height: r.get(15)?,
            under_shield: r.get(16)?,
            recycled_from: r.get(17)?,
        },
        status,
        r.get(14)?,
    ))
}

/// One `GROUP BY status` row: status, count, confirmed sum, received sum.
fn totals_row(r: &Row<'_>) -> rusqlite::Result<(String, u64, u64, u64)> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn key_row(r: &Row<'_>) -> rusqlite::Result<crate::keys::KeyRow> {
    Ok(crate::keys::KeyRow {
        id: r.get(0)?,
        label: r.get(1)?,
        description: r.get(2)?,
        color: r.get(3)?,
        name: r.get(4)?,
        public_invoicing: r.get(5)?,
        announce: r.get(6)?,
        created_at: r.get(7)?,
        created_by: r.get(8)?,
        archived_at: r.get(9)?,
    })
}

/// One `GROUP BY key, status` row: key, status, count, confirmed sum, received sum, last settlement.
fn key_totals_row(r: &Row<'_>) -> rusqlite::Result<(String, String, u64, u64, u64, Option<u64>)> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
}

fn audit_row(r: &Row<'_>) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow {
        at: r.get(0)?,
        actor: r.get(1)?,
        action: r.get(2)?,
        detail: r.get(3)?,
    })
}

fn operator_row(r: &Row<'_>) -> rusqlite::Result<OperatorRow> {
    Ok(OperatorRow {
        pubkey: r.get(0)?,
        label: r.get(1)?,
        added_at: r.get(2)?,
        added_by: r.get(3)?,
    })
}

fn bucket_row(r: &Row<'_>) -> rusqlite::Result<(u64, u64, u64)> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
}

/// Inside an insert: a free pool address (least recently used), else a
/// fresh index, which joins the pool while it is smaller than `pool`.
fn pooled_or_fresh(
    tx: &Connection,
    created_at: u64,
    derive: &dyn Fn(u32) -> Result<String>,
    pool: u32,
) -> Result<(u32, String, Vec<String>)> {
    let free: Option<(u32, String, String)> = if pool == 0 {
        None
    } else {
        tx.query_row(
            "SELECT idx, address, seen_txids FROM pool
             WHERE busy = 0 AND idx IN (SELECT idx FROM pool WHERE retired = 0 ORDER BY idx LIMIT ?1)
             ORDER BY last_used, idx LIMIT 1",
            [pool],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
    };
    if let Some((index, address, seen)) = free {
        let taken = tx.execute(TAKE_POOLED, params![index, created_at]);
        taken?;
        return Ok((index, address, txids(&seen)?));
    }
    let index: u32 = tx.query_row(
        "SELECT MAX(COALESCE((SELECT MAX(idx) + 1 FROM invoices), 0),
                    COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?1), 0))",
        [NEXT_INDEX],
        |r| r.get(0),
    )?;
    let address = derive(index)?;
    let next = (u64::from(index) + 1).to_string();
    tx.execute(UPSERT_META, params![NEXT_INDEX, next])?;
    let members: u32 = tx.query_row("SELECT COUNT(*) FROM pool WHERE retired = 0", [], |r| r.get(0))?;
    if members < pool {
        let joined = tx.execute(JOIN_POOL, params![index, address, created_at]);
        joined?;
    }
    Ok((index, address, Vec::new()))
}

fn finish(raw: RawInvoice) -> Result<InvoiceRow> {
    let (mut row, status, prior) = raw;
    row.status = Status::parse(&status)?;
    row.prior_txids = txids(&prior)?;
    Ok(row)
}

/// Write a consistent copy of the database behind `conn` to `path`.
fn vacuum_into(conn: &Connection, path: &Path) -> Result<()> {
    let target = path
        .to_str()
        .ok_or_else(|| Error::Config("backup path is not valid UTF-8".into()))?;
    conn.execute("VACUUM INTO ?1", [target])?;
    Ok(())
}

/// A stored JSON list of txids.
fn txids(json: &str) -> Result<Vec<String>> {
    serde_json::from_str(json).map_err(|_| Error::Chain("corrupt txid list in database".into()))
}

fn txids_json(txids: &[String]) -> String {
    serde_json::to_string(txids).expect("strings always serialize")
}

/// Handle to the invoice database.
pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    /// Open (and create if needed) the database file, private to the owner.
    /// SQLite gives its journal files the same permissions as the database.
    pub fn open(path: &Path) -> Result<Db> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        drop(file);
        let mut backup = path.as_os_str().to_owned();
        backup.push(BEFORE_POOL_SUFFIX);
        Self::init(Connection::open(path)?, Some(Path::new(&backup)))
    }

    /// Private in-memory database (tests, dry runs).
    pub fn open_in_memory() -> Result<Db> {
        Self::init(Connection::open_in_memory()?, None)
    }

    fn init(mut conn: Connection, backup: Option<&Path>) -> Result<Db> {
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
        conn.execute_batch(SCHEMA)?;
        let has_key: bool = conn.query_row(HAS_KEY_COLUMN, [], |r| r.get(0))?;
        if !has_key {
            conn.execute_batch(ADD_KEY_COLUMN)?;
        }
        let unique: u32 = conn.query_row(HAS_UNIQUE, [], |r| r.get(0))?;
        if unique > 0 {
            // A copy of the database as it was, once, before the one rebuild.
            if let Some(path) = backup.filter(|p| !p.exists()) {
                vacuum_into(&conn, path)?;
            }
            let tx = conn.transaction()?;
            tx.execute_batch(REBUILD)?;
            tx.commit()?;
        }
        for (name, add) in ADDED_COLUMNS {
            let has: bool = conn.query_row(HAS_COLUMN, [name], |r| r.get(0))?;
            if !has {
                conn.execute_batch(add)?;
            }
        }
        conn.execute_batch(INDEXES)?;
        conn.execute_batch(KEY_INDEX)?;
        // Databases from before the high-water mark existed: start it above
        // every index already used.
        conn.execute(BACKFILL_NEXT_INDEX, [NEXT_INDEX])?;
        Ok(Db { conn: Mutex::new(conn) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock only means another thread panicked mid-statement;
        // SQLite's own transaction rollback keeps the data consistent.
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Allocate the next derivation index and store a new invoice atomically.
    /// `derive` turns the index into the receiving address.
    pub fn insert(&self, new: &NewInvoice<'_>, derive: &dyn Fn(u32) -> Result<String>) -> Result<InvoiceRow> {
        self.insert_pooled(new, derive, 0)
    }

    /// [`Db::insert`], reusing an address from a pool of up to `pool` (0: no
    /// pool). A free pool address is taken first, least recently used; while
    /// the pool is smaller than `pool`, a fresh address joins it; when every
    /// one is busy, the invoice gets a fresh address outside the pool.
    pub fn insert_pooled(
        &self,
        new: &NewInvoice<'_>,
        derive: &dyn Fn(u32) -> Result<String>,
        pool: u32,
    ) -> Result<InvoiceRow> {
        self.insert_reusing(new, derive, pool, None)
    }

    /// [`Db::insert_pooled`], taking a recycled address first when `recycled`
    /// allows one (see [`crate::recycle`]): the lowest one checked recently
    /// enough, which leaves the queue in the same transaction.
    pub fn insert_reusing(
        &self,
        new: &NewInvoice<'_>,
        derive: &dyn Fn(u32) -> Result<String>,
        pool: u32,
        recycled: Option<Recycled>,
    ) -> Result<InvoiceRow> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let taken: Option<(u32, String, String)> = match recycled {
            Some(r) => tx
                .query_row(TAKE_RECYCLED, params![r.checked_since, r.spam, r.unpaid], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()?,
            None => None,
        };
        let (index, address, prior, recycled_from) = match taken {
            Some((index, address, from)) => {
                tx.execute("DELETE FROM recycle WHERE idx = ?1", [index])?;
                (index, address, Vec::new(), Some(from))
            }
            None => {
                let (index, address, prior) = pooled_or_fresh(&tx, new.created_at, derive, pool)?;
                (index, address, prior, None)
            }
        };
        tx.execute(
            "INSERT INTO invoices (id, idx, address, amount_sat, memo, status, created_at, expires_at, creator, key,
                                   prior_txids, before_height, under_shield, recycled_from)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                new.id,
                index,
                address,
                new.amount_sat,
                new.memo,
                new.created_at,
                new.expires_at,
                new.creator,
                new.key,
                txids_json(&prior),
                new.before_height,
                new.under_shield,
                recycled_from
            ],
        )?;
        let seq: u32 = tx.query_row("SELECT last_insert_rowid()", [], |r| r.get(0))?;
        tx.commit()?;
        Ok(InvoiceRow {
            id: new.id.to_string(),
            index,
            address,
            amount_sat: new.amount_sat,
            memo: new.memo.to_string(),
            status: Status::Pending,
            received_sat: 0,
            confirmed_sat: 0,
            created_at: new.created_at,
            expires_at: new.expires_at,
            settled_at: None,
            creator: new.creator.to_string(),
            key: new.key.to_string(),
            seq,
            prior_txids: prior,
            before_height: new.before_height,
            under_shield: new.under_shield,
            recycled_from,
        })
    }

    /// Queue for recycling the addresses whose invoices all expired at or
    /// before `cutoff`, unpaid, since the last time this rule looked
    /// (`spam`: only addresses every invoice of which was made under the
    /// shield). Pool addresses and ones queued before are left alone.
    /// Returns how many were queued.
    pub fn recycle_enqueue(&self, rule: Rule, cutoff: u64, now: u64) -> Result<usize> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mark = format!("recycle_mark_{}", rule.as_str());
        let since: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key = ?1", [&mark], |r| r.get(0))
            .optional()?;
        let since: i64 = since.and_then(|v| v.parse().ok()).unwrap_or(-1);
        let queued = tx.execute(ENQUEUE, params![rule.as_str(), cutoff, now, since])?;
        // The mark never passes an invoice the poller has not settled yet: one
        // still pending or detected at its expiry may still turn out unpaid.
        let open: Option<i64> = tx.query_row(STILL_OPEN, params![since, cutoff], |r| r.get(0))?;
        let to = open.map_or(cutoff as i64, |e| e - 1).max(since).max(0);
        tx.execute(UPSERT_META, params![mark, to.to_string()])?;
        tx.commit()?;
        Ok(queued)
    }

    /// The lowest queued addresses of the rules that are on, at most `limit`.
    pub fn recycle_candidates(&self, spam: bool, unpaid: bool, limit: u32) -> Result<Vec<(u32, String)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT idx, address FROM recycle
             WHERE dropped = 0 AND ((rule = 'spam' AND ?1) OR (rule = 'unpaid' AND ?2))
             ORDER BY idx LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![spam, unpaid, limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// A queued address had no history when looked at, at `at`.
    pub fn recycle_checked(&self, idx: u32, at: u64) -> Result<()> {
        self.lock()
            .execute("UPDATE recycle SET checked_at = ?2 WHERE idx = ?1", params![idx, at])?;
        Ok(())
    }

    /// A queued address has history: it is never handed out again. Returns
    /// the invoice that gave it back.
    pub fn recycle_drop(&self, idx: u32) -> Result<String> {
        let conn = self.lock();
        conn.execute("UPDATE recycle SET dropped = 1 WHERE idx = ?1", [idx])?;
        Ok(conn.query_row("SELECT from_id FROM recycle WHERE idx = ?1", [idx], |r| r.get(0))?)
    }

    /// How recycling went: addresses handed out again, waiting, checked at
    /// or after `checked_since` (none: nothing counts as checked), dropped.
    pub fn recycle_counts(&self, checked_since: Option<u64>) -> Result<RecycleCounts> {
        let conn = self.lock();
        let handed_out = conn.query_row(HANDED_OUT, [], |r| r.get(0))?;
        let since = checked_since.map_or(i64::MAX, |t| t as i64);
        let (queued, armed, dropped) =
            conn.query_row(RECYCLE_COUNTS, [since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(RecycleCounts {
            handed_out,
            queued,
            armed,
            dropped,
        })
    }

    /// Every invoice on index `idx`, oldest first, and its place in the
    /// recycling queue: rule, last check, dropped.
    pub fn address_story(&self, idx: u32) -> Result<(Vec<InvoiceRow>, Option<QueuedRow>)> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM invoices WHERE idx = ?1 ORDER BY rowid"))?;
        let mut invoices = Vec::new();
        for r in stmt.query_map([idx], row_to_invoice)? {
            invoices.push(finish(r?)?);
        }
        let queued = conn
            .query_row(STORY_QUEUED, [idx], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        Ok((invoices, queued))
    }

    /// Pool addresses whose invoices are all over and past the late-payment
    /// grace (`cutoff`: an invoice that ended before it is over): they may be
    /// released once their history is recorded.
    pub fn pool_releasable(&self, cutoff: u64) -> Result<Vec<(u32, String)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT p.idx, p.address FROM pool p
             WHERE p.busy = 1 AND p.retired = 0 AND NOT EXISTS (
                 SELECT 1 FROM invoices i WHERE i.idx = p.idx AND (
                     i.status IN ('pending', 'detected')
                     OR (i.status = 'expired' AND i.expires_at >= ?1)
                     OR (i.status = 'confirmed' AND i.settled_at >= ?1)))
             ORDER BY p.idx",
        )?;
        let rows = stmt.query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Pool addresses free to hand out: their recorded history is refreshed
    /// each poll, so a payment that arrives while one sits free is not
    /// counted for the next invoice on it.
    pub fn pool_free(&self) -> Result<Vec<(u32, String)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT idx, address FROM pool WHERE busy = 0 AND retired = 0 ORDER BY idx")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Free a pool address, recording every transaction it has seen so far:
    /// the next invoice on it does not count them.
    pub fn pool_release(&self, idx: u32, seen: &[String]) -> Result<()> {
        self.lock().execute(
            "UPDATE pool SET busy = 0, seen_txids = ?2 WHERE idx = ?1",
            params![idx, txids_json(seen)],
        )?;
        Ok(())
    }

    /// Take a pool address out of use for good (its history is too long to
    /// watch); a fresh address takes its place.
    pub fn pool_retire(&self, idx: u32) -> Result<()> {
        self.lock()
            .execute("UPDATE pool SET busy = 0, retired = 1 WHERE idx = ?1", [idx])?;
        Ok(())
    }

    /// The pool as it is: members, busy ones, retired ones, and how many
    /// addresses (pooled or not) carry more than one invoice.
    pub fn pool_stats(&self) -> Result<PoolStats> {
        let conn = self.lock();
        let (members, busy, retired) = conn.query_row(POOL_COUNTS, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let reused = conn.query_row(POOL_REUSED, [], |r| r.get(0))?;
        Ok(PoolStats {
            members,
            busy,
            retired,
            reused,
        })
    }

    /// The indices with a confirmed payment: how many, the highest, and the
    /// widest step between them (see [`crate::gap`]). One pass, in SQL.
    pub fn paid_spread(&self) -> Result<PaidSpread> {
        let row = self
            .lock()
            .query_row(PAID_SPREAD, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)));
        let (count, last, widest) = row?;
        Ok(PaidSpread { count, last, widest })
    }

    /// Invoices created in `[from, to)`: how many, and how many received nothing.
    pub fn unpaid_between(&self, from: u64, to: u64) -> Result<(u64, u64)> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*), COALESCE(SUM(received_sat = 0), 0) FROM invoices WHERE created_at >= ?1 AND created_at < ?2",
            [from, to],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    }

    /// Run arbitrary SQL (tests use this to simulate storage damage).
    #[cfg(test)]
    pub(crate) fn execute_raw(&self, sql: &str) {
        self.lock().execute_batch(sql).unwrap();
    }

    /// Look up one invoice.
    pub fn get(&self, id: &str) -> Result<Option<InvoiceRow>> {
        let conn = self.lock();
        let found = conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM invoices WHERE id = ?1"),
                [id],
                row_to_invoice,
            )
            .optional()?;
        found.map(finish).transpose()
    }

    /// Newest-first page of invoices, optionally filtered by status, strictly
    /// before the cursor `before` (an invoice's `seq`).
    pub fn list(&self, status: Option<Status>, before: Option<u32>, limit: u32) -> Result<Vec<InvoiceRow>> {
        self.list_keyed(status, before, limit, None)
    }

    /// [`Db::list`], optionally only the invoices of one key.
    pub fn list_keyed(
        &self,
        status: Option<Status>,
        before: Option<u32>,
        limit: u32,
        key: Option<&str>,
    ) -> Result<Vec<InvoiceRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM invoices
             WHERE (?1 IS NULL OR status = ?1) AND (?2 IS NULL OR rowid < ?2) AND (?4 IS NULL OR key = ?4)
             ORDER BY rowid DESC LIMIT ?3"
        ))?;
        let status = status.map(Status::as_str);
        let rows = stmt.query_map(params![status, before, limit, key], row_to_invoice)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(finish(r?)?);
        }
        Ok(out)
    }

    /// Invoices the chain monitor must keep watching: open ones, plus expired
    /// ones that expired at or after `expired_since` (late-payment grace).
    pub fn active(&self, expired_since: u64) -> Result<Vec<InvoiceRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM invoices
             WHERE status IN ('pending', 'detected') OR (status = 'expired' AND expires_at >= ?1)
             ORDER BY idx"
        ))?;
        let rows = stmt.query_map([expired_since], row_to_invoice)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(finish(r?)?);
        }
        Ok(out)
    }

    /// Record the latest chain view of an invoice.
    pub fn update(
        &self,
        id: &str,
        status: Status,
        received_sat: u64,
        confirmed_sat: u64,
        settled_at: Option<u64>,
    ) -> Result<()> {
        self.lock().execute(
            "UPDATE invoices SET status = ?2, received_sat = ?3, confirmed_sat = ?4, settled_at = ?5 WHERE id = ?1",
            params![id, status.as_str(), received_sat, confirmed_sat, settled_at],
        )?;
        Ok(())
    }

    /// Number of invoices still awaiting settlement.
    pub fn count_open(&self) -> Result<u64> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*) FROM invoices WHERE status IN ('pending', 'detected')",
            [],
            |r| r.get(0),
        )?)
    }

    /// Number of invoices created at or after `since`.
    pub fn count_created_since(&self, since: u64) -> Result<u64> {
        Ok(self
            .lock()
            .query_row("SELECT COUNT(*) FROM invoices WHERE created_at >= ?1", [since], |r| {
                r.get(0)
            })?)
    }

    /// The next unused derivation index.
    pub fn next_index(&self) -> Result<u32> {
        Ok(self.totals()?.next_index)
    }

    /// Aggregate counts and sums.
    pub fn totals(&self) -> Result<Totals> {
        let conn = self.lock();
        let mut t = Totals {
            next_index: conn.query_row(
                "SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?1",
                [NEXT_INDEX],
                |r| r.get(0),
            )?,
            ..Totals::default()
        };
        let mut stmt = conn.prepare(
            "SELECT status, COUNT(*), COALESCE(SUM(confirmed_sat), 0), COALESCE(SUM(received_sat), 0)
             FROM invoices GROUP BY status",
        )?;
        let rows = stmt.query_map([], totals_row)?;
        for r in rows {
            let (status, count, confirmed_sat, received_sat) = r?;
            match Status::parse(&status)? {
                Status::Pending => t.pending = count,
                Status::Detected => {
                    t.detected = count;
                    t.detected_sat = received_sat;
                }
                Status::Confirmed => {
                    t.confirmed = count;
                    t.confirmed_sat = confirmed_sat;
                }
                Status::Expired => t.expired = count,
            }
        }
        Ok(t)
    }

    /// What is stored about the keys, oldest first.
    pub fn key_rows(&self) -> Result<Vec<crate::keys::KeyRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {KEY_ROW_COLUMNS} FROM service_keys ORDER BY created_at, id"
        ))?;
        let rows = stmt.query_map([], key_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Store what is known about a key, replacing what was stored.
    pub fn put_key_row(&self, k: &crate::keys::KeyRow) -> Result<()> {
        self.lock().execute(
            &format!(
                "INSERT OR REPLACE INTO service_keys ({KEY_ROW_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
            ),
            params![
                k.id,
                k.label,
                k.description,
                k.color,
                k.name,
                k.public_invoicing,
                k.announce,
                k.created_at,
                k.created_by,
                k.archived_at
            ],
        )?;
        Ok(())
    }

    /// Counts and sums per key and status of the invoices created at or after
    /// `since`, with each key's latest settlement.
    pub fn key_totals(&self, since: u64) -> Result<Vec<KeyTotals>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT key, status, COUNT(*), COALESCE(SUM(confirmed_sat), 0), COALESCE(SUM(received_sat), 0), MAX(settled_at)
             FROM invoices WHERE created_at >= ?1 GROUP BY key, status ORDER BY key",
        )?;
        let rows = stmt.query_map([since], key_totals_row)?;
        let mut out: Vec<KeyTotals> = Vec::new();
        for r in rows {
            let (key, status, count, confirmed_sat, received_sat, settled) = r?;
            if out.last().is_none_or(|t| t.key != key) {
                out.push(KeyTotals {
                    key: key.clone(),
                    ..KeyTotals::default()
                });
            }
            let t = out.last_mut().expect("pushed above");
            match Status::parse(&status)? {
                Status::Pending => t.pending = count,
                Status::Detected => {
                    t.detected = count;
                    t.detected_sat = received_sat;
                }
                Status::Confirmed => {
                    t.confirmed = count;
                    t.confirmed_sat = confirmed_sat;
                    t.last_paid_at = settled;
                }
                Status::Expired => t.expired = count,
            }
        }
        Ok(out)
    }

    /// Read a bookkeeping value.
    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .lock()
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Write (or with `None`, delete) a bookkeeping value.
    pub fn meta_set(&self, key: &str, value: Option<&str>) -> Result<()> {
        let conn = self.lock();
        match value {
            Some(v) => conn.execute(UPSERT_META, params![key, v])?,
            None => conn.execute("DELETE FROM meta WHERE key = ?1", [key])?,
        };
        Ok(())
    }

    /// Set several `meta` keys at once: all or none.
    pub fn meta_set_all(&self, entries: &[(&str, &str)]) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for (key, value) in entries {
            tx.execute(UPSERT_META, params![key, value])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Tie the database to one wallet account key. Invoice addresses are
    /// numbered per database, so a database reused with another key would hand
    /// out that key's addresses far beyond what a wallet scans by default.
    pub fn bind_account(&self, id: &str) -> Result<()> {
        match self.meta_get(ACCOUNT)? {
            None => self.meta_set(ACCOUNT, Some(id)),
            Some(bound) if bound == id => Ok(()),
            Some(_) => Err(Error::Config(
                "this database was used with a different wallet key (DEADHOP_XPUB). Switch back to that key, \
                 or start the new key with a fresh data directory"
                    .into(),
            )),
        }
    }

    /// Time of the earliest invoice, if any.
    pub fn first_created_at(&self) -> Result<Option<u64>> {
        Ok(self
            .lock()
            .query_row("SELECT MIN(created_at) FROM invoices", [], |r| r.get(0))?)
    }

    /// Remember a request event id until `forget_at`. Returns `false` if it
    /// was already used. Expired entries are pruned on the way.
    pub fn remember_request(&self, id: &str, forget_at: u64, now: u64) -> Result<bool> {
        let conn = self.lock();
        conn.execute("DELETE FROM used_requests WHERE forget_at < ?1", [now])?;
        let added = conn.execute(REMEMBER_REQUEST, params![id, forget_at])?;
        Ok(added == 1)
    }

    /// Append to the audit log.
    pub fn audit(&self, at: u64, actor: &str, action: &str, detail: &str) -> Result<()> {
        self.lock().execute(
            "INSERT INTO audit (at, actor, action, detail) VALUES (?1, ?2, ?3, ?4)",
            params![at, actor, action, detail],
        )?;
        Ok(())
    }

    /// Remember a relay result, and forget those older than the longest window.
    pub fn record_relay_event(&self, row: &RelayEventRow) -> Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO relay_events (at, relay, kind, ok, ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![row.at, row.relay, row.kind, row.ok, row.ms],
        )?;
        // Pruning is best effort: old rows are harmless, a refused insert is not.
        let _ = conn.execute(
            "DELETE FROM relay_events WHERE at < ?1",
            [row.at.saturating_sub(RELAY_EVENTS_KEPT_SECS)],
        );
        Ok(())
    }

    /// Relay results from `since` on, oldest first.
    pub fn relay_events_since(&self, since: u64) -> Result<Vec<RelayEventRow>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT at, relay, kind, ok, ms FROM relay_events WHERE at >= ?1 ORDER BY at, rowid")?;
        let rows = stmt.query_map([since], relay_event_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Newest audit entries first.
    pub fn audit_recent(&self, limit: u32) -> Result<Vec<AuditRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT at, actor, action, detail FROM audit ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], audit_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Operator keys added from the dashboard, oldest first.
    pub fn operators(&self) -> Result<Vec<OperatorRow>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT pubkey, label, added_at, added_by FROM operators ORDER BY added_at, pubkey")?;
        let rows = stmt.query_map([], operator_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Add (or relabel) an operator key.
    pub fn add_operator(&self, row: &OperatorRow) -> Result<()> {
        self.lock().execute(
            "INSERT INTO operators (pubkey, label, added_at, added_by) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(pubkey) DO UPDATE SET label = excluded.label",
            params![row.pubkey, row.label, row.added_at, row.added_by],
        )?;
        Ok(())
    }

    /// Remove an operator key. Returns whether it existed.
    pub fn remove_operator(&self, pubkey: &str) -> Result<bool> {
        Ok(self
            .lock()
            .execute("DELETE FROM operators WHERE pubkey = ?1", [pubkey])?
            == 1)
    }

    /// Number and sum of confirmed payments settled at or after `since`.
    pub fn payments_since(&self, since: u64) -> Result<(u64, u64)> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*), COALESCE(SUM(confirmed_sat), 0) FROM invoices
             WHERE status = 'confirmed' AND settled_at >= ?1",
            [since],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    }

    /// Confirmed payments in `n` consecutive buckets of `width` seconds from
    /// `start`, as (count, sum) per bucket; empty buckets are zero.
    pub fn payment_buckets(&self, start: u64, width: u64, n: usize) -> Result<Vec<(u64, u64)>> {
        self.payment_buckets_keyed(start, width, n, None)
    }

    /// [`Db::payment_buckets`], optionally only the payments of one key.
    pub fn payment_buckets_keyed(
        &self,
        start: u64,
        width: u64,
        n: usize,
        key: Option<&str>,
    ) -> Result<Vec<(u64, u64)>> {
        let end = start + width * n as u64;
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT (settled_at - ?1) / ?2, COUNT(*), COALESCE(SUM(confirmed_sat), 0) FROM invoices
             WHERE status = 'confirmed' AND settled_at >= ?1 AND settled_at < ?3 AND (?4 IS NULL OR key = ?4)
             GROUP BY 1",
        )?;
        let rows = stmt.query_map(params![start, width, end, key], bucket_row)?;
        let mut out = vec![(0, 0); n];
        for r in rows {
            let (bucket, count, sum) = r?;
            out[bucket as usize] = (count, sum);
        }
        Ok(out)
    }

    /// Invoices a customer might still pay: open ones and expired ones still
    /// inside the late-payment grace period.
    pub fn count_watched(&self, expired_since: u64) -> Result<u64> {
        Ok(self.lock().query_row(
            "SELECT COUNT(*) FROM invoices
             WHERE status IN ('pending', 'detected') OR (status = 'expired' AND expires_at >= ?1)",
            [expired_since],
            |r| r.get(0),
        )?)
    }

    /// SQLite's quick integrity check plus size figures.
    pub fn check(&self) -> Result<DbCheck> {
        let conn = self.lock();
        let verdict: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        let pages: u64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let page_size: u64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let invoices: u64 = conn.query_row("SELECT COUNT(*) FROM invoices", [], |r| r.get(0))?;
        Ok(DbCheck {
            ok: verdict == "ok",
            size_bytes: pages * page_size,
            invoices,
        })
    }

    /// Write a consistent copy of the whole database to `path`, which must
    /// not exist yet.
    pub fn backup_to(&self, path: &Path) -> Result<()> {
        vacuum_into(&self.lock(), path)
    }

    /// Delete every invoice (and with `settings`, the stored setting
    /// overrides). The address high-water mark, first-start time, operators,
    /// used request ids (replay protection) and the audit log are kept. Returns how many invoices were removed.
    pub fn wipe(&self, settings_key: Option<&str>) -> Result<u64> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let removed = tx.execute("DELETE FROM invoices", [])? as u64;
        if let Some(key) = settings_key {
            tx.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        }
        tx.commit()?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(id: &str, created_at: u64, expires_at: u64) -> NewInvoice<'_> {
        NewInvoice {
            id,
            amount_sat: 10_000,
            memo: "m",
            created_at,
            expires_at,
            creator: "c",
            key: "invoices",
            before_height: None,
            under_shield: false,
        }
    }

    fn addr(i: u32) -> Result<String> {
        Ok(format!("addr{i}"))
    }

    #[test]
    fn insert_get_and_sequential_indices() {
        let db = Db::open_in_memory().unwrap();
        let a = db.insert(&new("a", 1, 100), &addr).unwrap();
        let b = db.insert(&new("b", 2, 100), &addr).unwrap();
        assert_eq!((a.index, b.index), (0, 1));
        assert_eq!(a.address, "addr0");
        assert_eq!(a.status, Status::Pending);
        assert_eq!(db.get("a").unwrap().unwrap(), a);
        assert_eq!(db.get("zzz").unwrap(), None);
        // Duplicate id is refused and does not burn an index.
        assert!(matches!(db.insert(&new("a", 3, 100), &addr), Err(Error::Db(_))));
        // A failing derivation rolls everything back.
        let e = db.insert(&new("c", 3, 100), &|_| Err(Error::Capacity)).unwrap_err();
        assert_eq!(e.code(), "capacity");
        assert_eq!(db.insert(&new("d", 3, 100), &addr).unwrap().index, 2);
    }

    #[test]
    fn update_list_active_and_totals() {
        let db = Db::open_in_memory().unwrap();
        for (i, id) in ["a", "b", "c", "d", "e"].iter().enumerate() {
            db.insert(&new(id, i as u64, 100 + i as u64), &addr).unwrap();
        }
        db.update("b", Status::Detected, 10_000, 0, None).unwrap();
        db.update("c", Status::Confirmed, 12_000, 12_000, Some(55)).unwrap();
        db.update("d", Status::Expired, 0, 0, None).unwrap();
        db.update("e", Status::Expired, 0, 0, None).unwrap();

        let c = db.get("c").unwrap().unwrap();
        assert_eq!(
            (c.status, c.received_sat, c.confirmed_sat, c.settled_at),
            (Status::Confirmed, 12_000, 12_000, Some(55))
        );

        let ids = |rows: Vec<InvoiceRow>| rows.into_iter().map(|r| r.id).collect::<Vec<_>>();
        assert_eq!(ids(db.list(None, None, 10).unwrap()), ["e", "d", "c", "b", "a"]);
        assert_eq!(ids(db.list(None, None, 2).unwrap()), ["e", "d"]);
        // The cursor is the insertion order (seq 1 to 5 here).
        assert_eq!(ids(db.list(None, Some(4), 2).unwrap()), ["c", "b"]);
        assert_eq!(ids(db.list(Some(Status::Expired), None, 10).unwrap()), ["e", "d"]);
        assert_eq!(
            ids(db.list(Some(Status::Pending), Some(0), 10).unwrap()),
            Vec::<String>::new()
        );

        // d expired at 103, e at 104.
        assert_eq!(ids(db.active(104).unwrap()), ["a", "b", "e"]);
        assert_eq!(ids(db.active(0).unwrap()), ["a", "b", "d", "e"]);
        assert_eq!(ids(db.active(999).unwrap()), ["a", "b"]);
        assert_eq!(db.count_open().unwrap(), 2);
        assert_eq!(db.count_created_since(0).unwrap(), 5);
        assert_eq!(db.count_created_since(3).unwrap(), 2);
        assert_eq!(db.count_created_since(99).unwrap(), 0);

        assert_eq!(
            db.totals().unwrap(),
            Totals {
                pending: 1,
                detected: 1,
                confirmed: 1,
                expired: 2,
                confirmed_sat: 12_000,
                detected_sat: 10_000,
                next_index: 5
            }
        );
        assert_eq!(Db::open_in_memory().unwrap().totals().unwrap(), Totals::default());
    }

    #[test]
    fn persists_on_disk_and_reports_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadhop.sqlite");
        {
            let db = Db::open(&path).unwrap();
            db.insert(&new("a", 1, 100), &addr).unwrap();
        }
        // A database that was left readable by others is tightened on open.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let db = Db::open(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(db.get("a").unwrap().unwrap().index, 0);

        db.execute_raw("UPDATE invoices SET status = 'weird'");
        assert!(db.get("a").unwrap_err().to_string().contains("corrupt status"));
        assert!(db.list(None, None, 5).is_err());
        assert!(db.totals().is_err());
        db.execute_raw("UPDATE invoices SET status = 'expired'");
        assert_eq!(db.active(0).unwrap().len(), 1);
        db.execute_raw("UPDATE invoices SET status = 'weird'");
        assert!(
            db.active(0).unwrap().is_empty(),
            "rows in an unknown state are not watched"
        );

        assert!(Db::open(dir.path()).is_err(), "a directory is not a database");
    }

    #[test]
    fn every_query_reports_a_damaged_database() {
        let db = Db::open_in_memory().unwrap();
        db.execute_raw("DROP TABLE invoices");
        assert!(db.insert(&new("a", 1, 100), &addr).is_err());
        assert!(db.get("a").is_err());
        assert!(db.list(None, None, 5).is_err());
        assert!(db.active(0).is_err());
        assert!(db.update("a", Status::Expired, 0, 0, None).is_err());
        assert!(db.count_open().is_err());
        assert!(db.count_created_since(0).is_err());
        assert!(db.totals().is_err());

        assert!(db.first_created_at().is_err());
        assert!(db.payments_since(0).is_err());
        assert!(db.payment_buckets(0, 10, 3).is_err());
        assert!(db.count_watched(0).is_err());
        assert!(db.check().is_err());
        assert!(db.wipe(None).is_err());

        // Damage that only the aggregate query notices.
        let db = Db::open_in_memory().unwrap();
        db.execute_raw("ALTER TABLE invoices RENAME COLUMN received_sat TO lost");
        assert!(db.totals().is_err());

        // The bookkeeping tables.
        let db = Db::open_in_memory().unwrap();
        db.execute_raw("DROP TABLE meta; DROP TABLE used_requests; DROP TABLE operators; DROP TABLE audit");
        assert!(db.insert(&new("a", 1, 100), &addr).is_err());
        assert!(db.totals().is_err());
        assert!(db.meta_get("k").is_err());
        assert!(db.meta_set("k", Some("v")).is_err());
        assert!(db.meta_set("k", None).is_err());
        assert!(db.remember_request("e", 1, 0).is_err());
        assert!(db.audit(1, "a", "b", "c").is_err());
        assert!(db.audit_recent(5).is_err());
        assert!(db.operators().is_err());
        assert!(db.remove_operator("x").is_err());
        assert!(db
            .add_operator(&OperatorRow {
                pubkey: "x".into(),
                label: String::new(),
                added_at: 1,
                added_by: "y".into()
            })
            .is_err());
        assert!(db.wipe(Some("settings")).is_err());

        // A column type that does not fit the row structs.
        let db = Db::open_in_memory().unwrap();
        db.execute_raw("INSERT INTO audit (at, actor, action, detail) VALUES (-1, 'a', 'b', 'c')");
        db.execute_raw("INSERT INTO operators VALUES ('k', 'l', -1, 'm')");
        assert!(db.audit_recent(5).is_err());
        assert!(db.operators().is_err());
        db.execute_raw("UPDATE invoices SET settled_at = -1");
        db.insert(&new("a", 1, 100), &addr).unwrap();
        db.execute_raw("UPDATE invoices SET status = 'confirmed', settled_at = 5, confirmed_sat = -3");
        assert!(db.payment_buckets(0, 10, 3).is_err());
    }

    #[test]
    fn indices_never_go_backwards_and_bookkeeping_works() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadhop.sqlite");
        let db = Db::open(&path).unwrap();
        assert_eq!(db.totals().unwrap().next_index, 0);
        assert_eq!(db.first_created_at().unwrap(), None);
        for (i, id) in ["a", "b", "c"].iter().enumerate() {
            db.insert(&new(id, 10 + i as u64, 100), &addr).unwrap();
        }
        assert_eq!(db.first_created_at().unwrap(), Some(10));
        db.update("a", Status::Confirmed, 500, 500, Some(1_000)).unwrap();
        db.update("b", Status::Confirmed, 700, 700, Some(1_030)).unwrap();
        db.update("c", Status::Expired, 0, 0, None).unwrap();
        assert_eq!(db.payments_since(1_000).unwrap(), (2, 1_200));
        assert_eq!(db.payments_since(1_001).unwrap(), (1, 700));
        assert_eq!(
            db.payment_buckets(990, 20, 3).unwrap(),
            vec![(1, 500), (0, 0), (1, 700)]
        );
        assert_eq!(db.payment_buckets(2_000, 20, 2).unwrap(), vec![(0, 0), (0, 0)]);
        assert_eq!(db.count_watched(0).unwrap(), 1, "expired within grace is still watched");
        assert_eq!(db.count_watched(1_000).unwrap(), 0);

        let check = db.check().unwrap();
        assert!(check.ok && check.size_bytes > 0);
        assert_eq!(check.invoices, 3);

        // Backups are complete, standalone copies.
        let copy = dir.path().join("copy.sqlite");
        db.backup_to(&copy).unwrap();
        assert_eq!(Db::open(&copy).unwrap().totals().unwrap().confirmed, 2);
        assert!(db.backup_to(&copy).is_err(), "never overwrites");
        use std::os::unix::ffi::OsStrExt;
        let bad = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff.sqlite"));
        assert!(db.backup_to(bad).unwrap_err().to_string().contains("UTF-8"));

        // Wiping keeps the high-water mark: the next invoice gets a new index.
        db.meta_set("settings", Some("{}")).unwrap();
        assert_eq!(db.wipe(Some("settings")).unwrap(), 3);
        assert_eq!(db.meta_get("settings").unwrap(), None);
        assert_eq!(db.totals().unwrap().next_index, 3);
        assert_eq!(db.insert(&new("d", 20, 100), &addr).unwrap().index, 3);
        drop(db);
        let db = Db::open(&path).unwrap();
        assert_eq!(db.insert(&new("e", 21, 100), &addr).unwrap().index, 4);
        db.meta_set("k", Some("v")).unwrap();
        assert_eq!(db.wipe(None).unwrap(), 2);
        assert_eq!(db.meta_get("k").unwrap().as_deref(), Some("v"));
        db.meta_set("k", None).unwrap();
        assert_eq!(db.meta_get("k").unwrap(), None);

        // Used request ids are remembered until they could no longer be accepted.
        assert!(db.remember_request("e1", 100, 0).unwrap());
        assert!(!db.remember_request("e1", 100, 50).unwrap());
        assert!(db.remember_request("e1", 300, 101).unwrap(), "pruned after forget_at");

        // Operators and the audit log.
        let op = |k: &str, at: u64| OperatorRow {
            pubkey: k.into(),
            label: "till".into(),
            added_at: at,
            added_by: "boss".into(),
        };
        db.add_operator(&op("k2", 2)).unwrap();
        db.add_operator(&op("k1", 1)).unwrap();
        db.add_operator(&OperatorRow {
            label: "renamed".into(),
            ..op("k1", 9)
        })
        .unwrap();
        let ops = db.operators().unwrap();
        assert_eq!(ops.iter().map(|o| o.pubkey.as_str()).collect::<Vec<_>>(), ["k1", "k2"]);
        assert_eq!(
            (ops[0].label.as_str(), ops[0].added_at, ops[0].added_by.as_str()),
            ("renamed", 1, "boss")
        );
        assert!(db.remove_operator("k1").unwrap());
        assert!(!db.remove_operator("k1").unwrap());
        db.audit(5, "boss", "stop", "").unwrap();
        db.audit(6, "boss", "start", "x").unwrap();
        let log = db.audit_recent(1).unwrap();
        assert_eq!(
            log,
            vec![AuditRow {
                at: 6,
                actor: "boss".into(),
                action: "start".into(),
                detail: "x".into()
            }]
        );
    }

    #[test]
    fn a_database_belongs_to_one_wallet() {
        let db = Db::open_in_memory().unwrap();
        db.bind_account("a").unwrap();
        db.bind_account("a").unwrap();
        assert!(db
            .bind_account("b")
            .unwrap_err()
            .to_string()
            .contains("different wallet key"));
    }

    #[test]
    fn relay_results_are_kept_for_eight_days() {
        let db = Db::open_in_memory().unwrap();
        let row = |at, ok, ms| RelayEventRow {
            at,
            relay: "wss://a".into(),
            kind: "check".into(),
            ok,
            ms,
        };
        db.record_relay_event(&row(1_000, true, Some(80))).unwrap();
        db.record_relay_event(&row(2_000, false, None)).unwrap();
        assert_eq!(
            db.relay_events_since(0).unwrap(),
            [row(1_000, true, Some(80)), row(2_000, false, None)]
        );
        assert_eq!(db.relay_events_since(1_500).unwrap(), [row(2_000, false, None)]);
        // Anything older than the longest window goes when the next one is recorded.
        let later = 1_000 + RELAY_EVENTS_KEPT_SECS + 1;
        db.record_relay_event(&row(later, true, Some(5))).unwrap();
        assert_eq!(
            db.relay_events_since(0).unwrap(),
            [row(2_000, false, None), row(later, true, Some(5))]
        );
    }

    #[test]
    fn an_old_database_gets_a_high_water_mark() {
        let db = Db::open_in_memory().unwrap();
        db.insert(&new("a", 1, 100), &addr).unwrap();
        db.execute_raw("DELETE FROM meta");
        // As if opened for the first time by this version.
        let conn = std::mem::replace(&mut *db.lock(), Connection::open_in_memory().unwrap());
        let db = Db::init(conn, None).unwrap();
        assert_eq!(db.totals().unwrap().next_index, 1);
    }

    #[test]
    fn survives_a_poisoned_lock() {
        let db = std::sync::Arc::new(Db::open_in_memory().unwrap());
        let d2 = db.clone();
        let _ = std::thread::spawn(move || {
            let _guard = d2.conn.lock().unwrap();
            panic!("poison");
        })
        .join();
        assert_eq!(db.count_open().unwrap(), 0);
    }

    #[test]
    fn invoices_are_kept_per_key() {
        let db = Db::open_in_memory().unwrap();
        let mut shop = new("s", 5, 100);
        shop.key = "shop";
        db.insert(&new("a", 1, 100), &addr).unwrap();
        let s = db.insert(&shop, &addr).unwrap();
        assert_eq!(s.key, "shop");
        assert_eq!(db.get("s").unwrap().unwrap().key, "shop");
        db.update("s", Status::Confirmed, 10_000, 10_000, Some(50)).unwrap();
        let only = |k| {
            db.list_keyed(None, None, 10, Some(k))
                .unwrap()
                .iter()
                .map(|r| r.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(only("shop"), ["s"]);
        assert_eq!(only("invoices"), ["a"]);
        assert_eq!(
            db.payment_buckets_keyed(0, 100, 1, Some("shop")).unwrap(),
            vec![(1, 10_000)]
        );
        assert_eq!(
            db.payment_buckets_keyed(0, 100, 1, Some("invoices")).unwrap(),
            vec![(0, 0)]
        );
        let t = db.key_totals(0).unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!((t[0].key.as_str(), t[0].pending), ("invoices", 1));
        assert_eq!(
            (t[1].key.as_str(), t[1].confirmed, t[1].confirmed_sat, t[1].last_paid_at),
            ("shop", 1, 10_000, Some(50))
        );
        // Only invoices created since then.
        assert_eq!(db.key_totals(3).unwrap().len(), 1);
        let mut d = new("d", 6, 100);
        d.key = "shop";
        db.insert(&d, &addr).unwrap();
        db.update("d", Status::Detected, 10_000, 0, None).unwrap();
        let mut e = new("e", 7, 100);
        e.key = "shop";
        db.insert(&e, &addr).unwrap();
        db.update("e", Status::Expired, 0, 0, None).unwrap();
        let t = db.key_totals(3).unwrap();
        assert_eq!((t[0].detected, t[0].detected_sat, t[0].expired), (1, 10_000, 1));
        db.execute_raw("UPDATE invoices SET status = 'odd' WHERE id = 'e'");
        assert!(db.key_totals(0).is_err());
    }

    #[test]
    fn what_is_known_about_keys_is_stored() {
        let db = Db::open_in_memory().unwrap();
        assert!(db.key_rows().unwrap().is_empty());
        let mut shop = crate::keys::tests::row("shop", false);
        db.put_key_row(&shop).unwrap();
        db.put_key_row(&crate::keys::tests::row("cafe", true)).unwrap();
        shop.label = "Shop".into();
        db.put_key_row(&shop).unwrap();
        let rows = db.key_rows().unwrap();
        let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["cafe", "shop"]);
        assert_eq!(rows[1], shop);
        assert_eq!(rows[0].archived_at, Some(2));
    }

    #[test]
    fn an_old_database_books_its_invoices_to_the_original_key() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE invoices (id TEXT PRIMARY KEY, idx INTEGER NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE,
             amount_sat INTEGER NOT NULL, memo TEXT NOT NULL, status TEXT NOT NULL, received_sat INTEGER NOT NULL DEFAULT 0,
             confirmed_sat INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
             settled_at INTEGER, creator TEXT NOT NULL);
             INSERT INTO invoices (id, idx, address, amount_sat, memo, status, created_at, expires_at, creator)
             VALUES ('old', 0, 'a0', 1, '', 'pending', 1, 2, 'c');",
        )
        .unwrap();
        let db = Db::init(conn, None).unwrap();
        assert_eq!(db.get("old").unwrap().unwrap().key, "invoices");
        assert_eq!(db.list_keyed(None, None, 5, Some("invoices")).unwrap().len(), 1);
    }

    #[test]
    fn status_strings_round_trip() {
        for s in [Status::Pending, Status::Detected, Status::Confirmed, Status::Expired] {
            assert_eq!(Status::parse(s.as_str()).unwrap(), s);
            assert_eq!(serde_json::to_string(&s).unwrap(), format!("\"{}\"", s.as_str()));
        }
    }

    #[test]
    fn a_pool_reuses_free_addresses_and_grows_to_its_size() {
        let db = Db::open_in_memory().unwrap();
        let a = db.insert_pooled(&new("a", 100, 200), &addr, 2).unwrap();
        let b = db.insert_pooled(&new("b", 101, 200), &addr, 2).unwrap();
        // Both busy and the pool full: a fresh address outside it.
        let c = db.insert_pooled(&new("c", 102, 200), &addr, 2).unwrap();
        assert_eq!((a.index, b.index, c.index), (0, 1, 2));
        assert_eq!(
            db.pool_stats().unwrap(),
            PoolStats {
                members: 2,
                busy: 2,
                retired: 0,
                reused: 0
            }
        );
        // Nothing is over yet.
        assert_eq!(db.pool_releasable(150).unwrap(), Vec::<(u32, String)>::new());
        // a expired at 200, b settled at 210: over once the cutoff passes them.
        db.update("a", Status::Expired, 0, 0, None).unwrap();
        db.update("b", Status::Confirmed, 5, 5, Some(210)).unwrap();
        assert_eq!(db.pool_releasable(200).unwrap(), Vec::<(u32, String)>::new());
        assert_eq!(db.pool_releasable(201).unwrap(), vec![(0, "addr0".to_string())]);
        assert_eq!(db.pool_releasable(211).unwrap().len(), 2);
        db.pool_release(0, &["t1".to_string()]).unwrap();
        db.pool_release(1, &[]).unwrap();
        // The least recently used free address is taken, with what it had seen.
        let d = db.insert_pooled(&new("d", 300, 400), &addr, 2).unwrap();
        assert_eq!(
            (d.index, d.address.as_str(), d.prior_txids.clone()),
            (0, "addr0", vec!["t1".to_string()])
        );
        assert_eq!(db.get("d").unwrap().unwrap().prior_txids, vec!["t1".to_string()]);
        assert_eq!(db.pool_stats().unwrap().reused, 1);
        // A smaller pool only uses its first members.
        db.update("d", Status::Expired, 0, 0, None).unwrap();
        db.pool_release(0, &[]).unwrap();
        db.execute_raw("UPDATE pool SET last_used = 0 WHERE idx = 1");
        assert_eq!(db.insert_pooled(&new("e", 500, 600), &addr, 1).unwrap().index, 0);
        // A retired address leaves room for a fresh one.
        db.pool_retire(1).unwrap();
        let f = db.insert_pooled(&new("f", 501, 600), &addr, 2).unwrap();
        assert_eq!(f.index, 3);
        assert_eq!(
            db.pool_stats().unwrap(),
            PoolStats {
                members: 2,
                busy: 2,
                retired: 1,
                reused: 1
            }
        );
        // Without a pool, nothing is reused.
        assert_eq!(db.insert(&new("g", 502, 600), &addr).unwrap().index, 4);
    }

    #[test]
    fn unpaid_share_and_corrupt_txid_lists() {
        let db = Db::open_in_memory().unwrap();
        db.insert(&new("a", 100, 200), &addr).unwrap();
        db.insert(&new("b", 110, 200), &addr).unwrap();
        db.update("b", Status::Detected, 5, 0, None).unwrap();
        assert_eq!(db.unpaid_between(100, 111).unwrap(), (2, 1));
        assert_eq!(db.unpaid_between(0, 100).unwrap(), (0, 0));
        db.execute_raw("UPDATE invoices SET prior_txids = 'x' WHERE id = 'a'");
        assert!(db.get("a").unwrap_err().to_string().contains("txid list"));
        db.execute_raw("INSERT INTO pool (idx, address, last_used, busy, seen_txids) VALUES (9, 'z', 0, 0, 'x')");
        assert!(db.insert_pooled(&new("c", 120, 200), &addr, 5).is_err());
    }

    #[test]
    fn a_database_from_before_the_pool_is_rebuilt_once_and_backed_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadhop.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE invoices (id TEXT PRIMARY KEY, idx INTEGER NOT NULL UNIQUE, address TEXT NOT NULL UNIQUE,
                 amount_sat INTEGER NOT NULL, memo TEXT NOT NULL, status TEXT NOT NULL,
                 received_sat INTEGER NOT NULL DEFAULT 0, confirmed_sat INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, settled_at INTEGER, creator TEXT NOT NULL);
                 INSERT INTO invoices (id, idx, address, amount_sat, memo, status, created_at, expires_at, creator)
                 VALUES ('a', 0, 'addr0', 5, '', 'pending', 1, 2, 'k'), ('b', 1, 'addr1', 6, '', 'expired', 3, 4, 'k');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        let mut backup = path.as_os_str().to_owned();
        backup.push(BEFORE_POOL_SUFFIX);
        assert!(Path::new(&backup).exists(), "a copy is kept before the rebuild");
        let rows = db.list(None, None, 10).unwrap();
        assert_eq!(
            rows.iter()
                .map(|r| (r.id.as_str(), r.seq, r.key.as_str()))
                .collect::<Vec<_>>(),
            [("b", 2, "invoices"), ("a", 1, "invoices")]
        );
        // idx and address may repeat now.
        db.execute_raw(
            "INSERT INTO invoices (id, idx, address, amount_sat, memo, status, created_at, expires_at, creator)
             VALUES ('c', 0, 'addr0', 5, '', 'pending', 5, 6, 'k')",
        );
        drop(db);
        // Opened again: nothing left to rebuild, and the first copy stays as it was.
        let modified = std::fs::metadata(&backup).unwrap().modified().unwrap();
        let db = Db::open(&path).unwrap();
        assert_eq!(db.list(None, None, 10).unwrap().len(), 3);
        assert_eq!(std::fs::metadata(&backup).unwrap().modified().unwrap(), modified);
    }

    #[test]
    fn a_database_from_0_2_gains_before_height_and_its_invoices_count_every_payment() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadhop.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE invoices (id TEXT PRIMARY KEY, idx INTEGER NOT NULL, address TEXT NOT NULL,
                 amount_sat INTEGER NOT NULL, memo TEXT NOT NULL, status TEXT NOT NULL,
                 received_sat INTEGER NOT NULL DEFAULT 0, confirmed_sat INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, settled_at INTEGER, creator TEXT NOT NULL,
                 key TEXT NOT NULL DEFAULT 'invoices', prior_txids TEXT NOT NULL DEFAULT '[]');
                 INSERT INTO invoices (id, idx, address, amount_sat, memo, status, created_at, expires_at, creator)
                 VALUES ('a', 0, 'addr0', 5, '', 'pending', 1, 2, 'k');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        assert_eq!(db.get("a").unwrap().unwrap().before_height, None);
        let new = NewInvoice {
            before_height: Some(94),
            ..new("b", 3, 4)
        };
        db.insert(&new, &|i| Ok(format!("addr{i}"))).unwrap();
        drop(db);
        let db = Db::open(&path).unwrap();
        assert_eq!(db.get("b").unwrap().unwrap().before_height, Some(94));
    }
}
