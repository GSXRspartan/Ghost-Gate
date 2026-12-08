//! Durable, transactional SQLite-backed [`OutputClaimStore`].
//!
//! This is the persistent backend for GGBP-1 output claims. It records exactly what the in-memory
//! store records — a commitment, the subject authentication *public* key that proved it, and an
//! expiry — and nothing else. No wallet private key, no raw proof bytes, no balance, and no output
//! value are ever written.
//!
//! # Guarantees
//!
//! * **Atomic claim.** Expiry cleanup, cross-subject conflict detection, the capacity check, and
//!   the inserts all run inside one `BEGIN IMMEDIATE` transaction. On any error the transaction
//!   rolls back, so a refused claim records nothing.
//! * **Durability.** The database is a real file in WAL mode, so committed claims survive a process
//!   restart and a crash. Constructing a store over an existing database re-opens the claim set.
//! * **Cross-process safety.** `BEGIN IMMEDIATE` plus a `busy_timeout` serialize writers across
//!   processes sharing the file; the `(network, commitment)` primary key makes a double-insert a
//!   no-op rather than a duplicate.
//! * **Network isolation.** Every row carries the chain's network byte and every query filters on
//!   it, so a commitment claimed on one network can never satisfy or conflict with a claim on
//!   another, even in a shared database file.
//! * **Fail-closed.** Any SQLite error (locked, corrupt, I/O, missing table) surfaces as
//!   `Err(ClaimStorageUnavailable)`. The submission path turns that into a refusal, never a
//!   successful verdict.
//!
//! # Schema (version 1)
//!
//! ```sql
//! CREATE TABLE output_claims (
//!     network      INTEGER NOT NULL,
//!     commitment   BLOB    NOT NULL,
//!     subject_key  BLOB    NOT NULL,
//!     expires_unix INTEGER NOT NULL,
//!     PRIMARY KEY (network, commitment)
//! );
//! ```
//!
//! Migrations are isolated by `PRAGMA user_version`; version 1 is the initial schema. A migration
//! is reversible by dropping the table (claims are ephemeral — they self-expire by TTL — so losing
//! the table only forces fresh proofs, never a loss of authorization, which this store never grants).

use std::path::Path;

use diesel::{connection::SimpleConnection, prelude::*, sql_types::{BigInt, Binary, Integer}};

use crate::server::{Ggbp1ServerError, OutputClaimStore};

/// `"GGC1"` as a big-endian i32 — the SQLite `application_id` that marks a claims database.
const APPLICATION_ID: i32 = 0x4747_4331;
/// The current schema version, stored in `PRAGMA user_version`.
const SCHEMA_VERSION: i32 = 1;

/// A durable output-claim store backed by one SQLite database file.
///
/// Each instance is bound to a single chain network (the server that owns it is single-network),
/// and tags and filters every row by that network so a shared database stays isolated per chain.
pub struct SqliteOutputClaimStore {
    connection: SqliteConnection,
    network: i32,
    ttl_seconds: u64,
    capacity: i64,
}

#[derive(QueryableByName)]
struct ClaimRow {
    #[diesel(sql_type = Binary)]
    subject_key: Vec<u8>,
    #[diesel(sql_type = BigInt)]
    expires_unix: i64,
}

#[derive(QueryableByName)]
struct CountRow {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

/// Transaction-local error, so a conflict or a full store rolls the transaction back without being
/// confused with a database failure. Any SQLite error collapses to `Db`: the caller maps every
/// database failure to one fail-closed `ClaimStorageUnavailable`, so the detail is not retained.
enum TxError {
    Conflict,
    Capacity,
    Db,
}

impl From<diesel::result::Error> for TxError {
    fn from(_: diesel::result::Error) -> Self {
        TxError::Db
    }
}

impl SqliteOutputClaimStore {
    /// Open the claims database at `path`, creating and initializing it if it does not exist.
    ///
    /// `network` is the chain network byte this store is scoped to. `ttl_seconds` is how long a
    /// claim stays bound to its subject. `capacity` bounds the number of live claims per network
    /// (a full store refuses new claims rather than evicting live ones, so flooding can only deny
    /// service, never free another subject's output).
    pub fn open_or_create(
        path: &Path,
        network: u8,
        ttl_seconds: u64,
        capacity: i64,
    ) -> Result<Self, Ggbp1ServerError> {
        let mut connection =
            SqliteConnection::establish(&connection_uri(path)?).map_err(|_| Ggbp1ServerError::ClaimStorageUnavailable)?;
        // WAL + a busy timeout give durable, crash-safe writes that also tolerate another process
        // holding the write lock briefly. synchronous=NORMAL is the WAL-safe durability setting.
        connection
            .batch_execute("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
            .map_err(|_| Ggbp1ServerError::ClaimStorageUnavailable)?;
        connection
            .batch_execute(&format!(
                "BEGIN IMMEDIATE;
                 CREATE TABLE IF NOT EXISTS output_claims (
                     network      INTEGER NOT NULL,
                     commitment   BLOB    NOT NULL,
                     subject_key  BLOB    NOT NULL,
                     expires_unix INTEGER NOT NULL,
                     PRIMARY KEY (network, commitment)
                 );
                 PRAGMA application_id = {APPLICATION_ID};
                 PRAGMA user_version = {SCHEMA_VERSION};
                 COMMIT;"
            ))
            .map_err(|_| Ggbp1ServerError::ClaimStorageUnavailable)?;
        let mut store = Self { connection, network: i32::from(network), ttl_seconds, capacity };
        store.validate()?;
        Ok(store)
    }

    /// Confirm the file really is a claims database with the schema this build expects, and force
    /// SQLite to parse the exact columns before any operation runs against them.
    fn validate(&mut self) -> Result<(), Ggbp1ServerError> {
        #[derive(QueryableByName)]
        struct AppId {
            #[diesel(sql_type = Integer)]
            application_id: i32,
        }
        #[derive(QueryableByName)]
        struct UserVersion {
            #[diesel(sql_type = Integer)]
            user_version: i32,
        }
        let app: AppId = diesel::sql_query("PRAGMA application_id")
            .get_result(&mut self.connection)
            .map_err(|_| Ggbp1ServerError::ClaimStorageUnavailable)?;
        let version: UserVersion = diesel::sql_query("PRAGMA user_version")
            .get_result(&mut self.connection)
            .map_err(|_| Ggbp1ServerError::ClaimStorageUnavailable)?;
        if app.application_id != APPLICATION_ID || version.user_version != SCHEMA_VERSION {
            return Err(Ggbp1ServerError::ClaimStorageUnavailable);
        }
        diesel::sql_query("SELECT network, commitment, subject_key, expires_unix FROM output_claims LIMIT 0")
            .execute(&mut self.connection)
            .map_err(|_| Ggbp1ServerError::ClaimStorageUnavailable)?;
        Ok(())
    }
}

impl OutputClaimStore for SqliteOutputClaimStore {
    fn try_claim(
        &mut self,
        commitments: &[[u8; 32]],
        subject_key: [u8; 32],
        now_unix_seconds: u64,
    ) -> Result<(), Ggbp1ServerError> {
        let network = self.network;
        let capacity = self.capacity;
        let now = i64::try_from(now_unix_seconds).unwrap_or(i64::MAX);
        let expires = i64::try_from(now_unix_seconds.saturating_add(self.ttl_seconds)).unwrap_or(i64::MAX);
        let subject = subject_key.to_vec();

        let result = self.connection.immediate_transaction::<(), TxError, _>(|conn| {
            // 1. Drop expired claims first, so a lapsed claim never blocks a new subject and never
            //    counts against the capacity bound.
            diesel::sql_query("DELETE FROM output_claims WHERE network = ? AND expires_unix <= ?")
                .bind::<Integer, _>(network)
                .bind::<BigInt, _>(now)
                .execute(conn)?;

            // 2. Reject a cross-subject conflict and count how many commitments already belong to
            //    this subject (those are refreshes, not new rows).
            let mut already_present = 0i64;
            for commitment in commitments {
                let rows: Vec<ClaimRow> = diesel::sql_query(
                    "SELECT subject_key, expires_unix FROM output_claims WHERE network = ? AND commitment = ?",
                )
                .bind::<Integer, _>(network)
                .bind::<Binary, _>(commitment.to_vec())
                .load(conn)?;
                if let Some(row) = rows.first() {
                    already_present += 1;
                    if row.expires_unix > now && row.subject_key != subject {
                        return Err(TxError::Conflict);
                    }
                }
            }

            // 3. Capacity bound: count only new rows this claim would add.
            let current: CountRow =
                diesel::sql_query("SELECT COUNT(*) AS count FROM output_claims WHERE network = ?")
                    .bind::<Integer, _>(network)
                    .get_result(conn)?;
            let new_rows = commitments.len() as i64 - already_present;
            if current.count + new_rows > capacity {
                return Err(TxError::Capacity);
            }

            // 4. Bind each commitment to this subject. A same-subject row is replaced (its expiry
            //    refreshed); step 2 has already excluded any different-subject row.
            for commitment in commitments {
                diesel::sql_query(
                    "INSERT OR REPLACE INTO output_claims (network, commitment, subject_key, expires_unix) \
                     VALUES (?, ?, ?, ?)",
                )
                .bind::<Integer, _>(network)
                .bind::<Binary, _>(commitment.to_vec())
                .bind::<Binary, _>(subject.clone())
                .bind::<BigInt, _>(expires)
                .execute(conn)?;
            }
            Ok(())
        });

        match result {
            Ok(()) => Ok(()),
            Err(TxError::Conflict) => Err(Ggbp1ServerError::OutputClaimedByAnotherSubject),
            Err(TxError::Capacity) => Err(Ggbp1ServerError::ClaimCapacity),
            Err(TxError::Db) => Err(Ggbp1ServerError::ClaimStorageUnavailable),
        }
    }
}

/// Build a `file:` URI with `mode=rwc` (read-write, create-if-missing). Percent-encodes the path so
/// a Windows drive path or a directory with unusual bytes is passed verbatim to SQLite.
fn connection_uri(path: &Path) -> Result<String, Ggbp1ServerError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| Ggbp1ServerError::ClaimStorageUnavailable)?
            .join(path)
    };
    let name = absolute
        .to_str()
        .ok_or(Ggbp1ServerError::ClaimStorageUnavailable)?
        .replace('\\', "/");
    let mut uri = String::from("file:");
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'_' | b'.' | b'~') {
            uri.push(byte as char);
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?mode=rwc");
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> std::path::PathBuf {
        let mut nonce = [0u8; 16];
        rand::fill(&mut nonce);
        std::env::temp_dir().join(format!("gg-claims-{}.sqlite", hex::encode(nonce)))
    }

    const NET: u8 = 0x26;
    const C1: [u8; 32] = [1u8; 32];
    const C2: [u8; 32] = [2u8; 32];
    const SUBJECT_A: [u8; 32] = [0xAAu8; 32];
    const SUBJECT_B: [u8; 32] = [0xBBu8; 32];
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn claim_conflict_capacity_and_refresh() {
        let path = temp_db();
        let mut store = SqliteOutputClaimStore::open_or_create(&path, NET, 3600, 4096).unwrap();

        // First subject claims both outputs.
        store.try_claim(&[C1, C2], SUBJECT_A, NOW).unwrap();
        // Same subject may re-prove (refresh).
        store.try_claim(&[C1, C2], SUBJECT_A, NOW + 1).unwrap();
        // A different subject cannot take an output still held by A.
        assert!(matches!(
            store.try_claim(&[C1], SUBJECT_B, NOW + 2).unwrap_err(),
            Ggbp1ServerError::OutputClaimedByAnotherSubject
        ));
        // Capacity: a store of 1 refuses a second distinct output.
        let path2 = temp_db();
        let mut small = SqliteOutputClaimStore::open_or_create(&path2, NET, 3600, 1).unwrap();
        small.try_claim(&[C1], SUBJECT_A, NOW).unwrap();
        assert!(matches!(
            small.try_claim(&[C2], SUBJECT_A, NOW).unwrap_err(),
            Ggbp1ServerError::ClaimCapacity
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&path2);
    }

    #[test]
    fn expired_claims_are_cleaned_and_free_the_output() {
        let path = temp_db();
        let mut store = SqliteOutputClaimStore::open_or_create(&path, NET, 100, 4096).unwrap();
        store.try_claim(&[C1], SUBJECT_A, NOW).unwrap();
        // After the TTL, a different subject may claim the same output.
        store.try_claim(&[C1], SUBJECT_B, NOW + 101).unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn claims_survive_reopen_and_networks_are_isolated() {
        let path = temp_db();
        {
            let mut store = SqliteOutputClaimStore::open_or_create(&path, NET, 3600, 4096).unwrap();
            store.try_claim(&[C1], SUBJECT_A, NOW).unwrap();
        }
        // Reopen the same file: the claim is still held against a different subject.
        {
            let mut store = SqliteOutputClaimStore::open_or_create(&path, NET, 3600, 4096).unwrap();
            assert!(matches!(
                store.try_claim(&[C1], SUBJECT_B, NOW + 1).unwrap_err(),
                Ggbp1ServerError::OutputClaimedByAnotherSubject
            ));
        }
        // A different network sharing the same file is unaffected.
        {
            let mut other = SqliteOutputClaimStore::open_or_create(&path, 0x01, 3600, 4096).unwrap();
            other.try_claim(&[C1], SUBJECT_B, NOW + 1).unwrap();
        }
        let _ = std::fs::remove_file(&path);
    }
}
