# GGBP-1 Durable Output Claims — Integration Report

- **Branch:** `staging/non-authorizing-labs`
- **Builds on:** audit `c48fc64` (which found the claim store to be a dead abstraction — the server
  wrote to a private `BTreeMap`, and `OutputClaimStore` / `MemoryOutputClaimStore` were never
  instantiated).
- **Milestone:** replace the GGBP-1 server's private in-memory output-claim map with a real,
  durable, transactional SQLite-backed `OutputClaimStore`, wired into the actual
  `submit_response` path and proven durable by a restart test.
- **Safety boundary (unchanged):** `authorized=false`, `session=null` in every verdict; public
  remote-node evidence still tops out at `CHAIN_STATE_REPORTED_UNTRUSTED`; the deployed Lab is not
  altered (durable storage is opt-in and off by default); no Telegram authorization, no
  authorization toggle, no deployment.

---

## 1. Runtime call path after integration

```
POST /gate/{gate}/ggbp1/verify
  → ghost_gate_bridge::server::Bridge::ggbp1_verify            (server.rs)
      · gate is MinotariXtm + Esmeralda + not telegram-scoped, else refuse
      · decode bounded hex response
  → ghost_gate_ggbp1::Ggbp1TestServer::submit_response         (server.rs)
      1. verify_synthetic(...)            cryptography; failure ⇒ challenge stays Active, Err
      2. check_distinct_commitments(...)  duplicate-commitment guard
      3. chain evidence (Ggbp1ChainChecker) ⇒ evidence_state + chain snapshot
      4. compute subject_key + commitments from the proof
      5. min-output-age guard (new_authenticated only; 0 elsewhere)
      6. LOCK ServerState (tokio Mutex)
           a. mark challenge Redeemed (single use)
           b. if evidence_state.may_record_output_claim() && outputs_old_enough:
                  state.claims.try_claim(&commitments, subject_key, now)   ← trait call
         UNLOCK
      7. serialize verdict (authorized=false, session=null)
```

Step 6b is the only claim write, and it now goes through the injected
`Box<dyn OutputClaimStore>` held in `ServerState`. Two concrete stores implement the trait:

- `MemoryOutputClaimStore` (ghost-gate-ggbp1) — the default; process-local; configurable TTL and
  capacity. Used by every existing constructor and by deterministic tests.
- `SqliteOutputClaimStore` (ghost-gate-ggbp1, `claim_store_sqlite.rs`) — durable; injected via
  `Ggbp1TestServer::with_claim_store(Box<dyn OutputClaimStore>)`.

The dead private `BTreeMap` (`ServerState::output_claims`) and the dead `ServerState::claim_outputs`
method are **removed**; the server has exactly one claim path.

### Preserved claim semantics (unchanged from the pre-integration `claim_outputs`)

| Property | Behaviour |
|---|---|
| Replay | A redeemed challenge cannot be re-submitted (challenge lifecycle, unchanged). |
| TTL | A claim binds a commitment to its subject for the store's TTL, then lapses. |
| Duplicate commitment | A proof listing the same commitment twice is refused before claiming. |
| Same-subject reuse | The same subject may re-prove the same output (claim refreshed, not refused). |
| Cross-subject exclusion | A different subject is refused (`OutputClaimedByAnotherSubject`) while a claim is live. |
| Capacity | A full store refuses new claims (`ClaimCapacity`); it never evicts a live claim. |
| Claim-recording states | Only `CHAIN_STATE_REPORTED_UNTRUSTED` and `CHAIN_STATE_VERIFIED` record a claim; failed proofs and fabricated/unobserved outputs record nothing. |

The in-memory logic is byte-for-byte the same as before; only the backing store is swappable.

---

## 2. SQLite schema and transaction guarantees

```sql
CREATE TABLE output_claims (
    network      INTEGER NOT NULL,   -- chain network byte (0x26 Esmeralda); isolates chains
    commitment   BLOB    NOT NULL,   -- Pedersen commitment = the output's identity (public)
    subject_key  BLOB    NOT NULL,   -- subject authentication PUBLIC key (never a private key)
    expires_unix INTEGER NOT NULL,
    PRIMARY KEY (network, commitment)
);
PRAGMA application_id = 0x47474331;  -- "GGC1"; marks a claims DB
PRAGMA user_version   = 1;           -- schema/migration version
```

Connection: `file:<path>?mode=rwc`, `PRAGMA busy_timeout=5000`, `journal_mode=WAL`,
`synchronous=NORMAL`.

`try_claim` runs one `BEGIN IMMEDIATE` transaction:

1. `DELETE ... WHERE network=? AND expires_unix<=?` — expire lapsed claims (so a lapsed claim never
   blocks a new subject nor counts toward capacity).
2. For each commitment, read any existing row; a live row with a **different** subject ⇒ roll back
   with `OutputClaimedByAnotherSubject`.
3. Count existing rows for this network; if `current + new_rows > capacity` ⇒ roll back with
   `ClaimCapacity`.
4. `INSERT OR REPLACE` each commitment (a same-subject row is refreshed; a different-subject row was
   already excluded in step 2).

Guarantees:

- **Atomic.** Check and insert are one transaction; on any error nothing is written.
- **Durable / crash-safe.** WAL + committed transactions survive process exit and crash.
- **Cross-process.** `BEGIN IMMEDIATE` + `busy_timeout` serialize writers; the `(network,
  commitment)` primary key makes a racing duplicate a no-op, not a second row.
- **Network isolation.** Every row is tagged with the network and every query filters on it; a
  shared database file stays isolated per chain.
- **Fail-closed.** Any SQLite error (locked, corrupt, I/O, missing table) ⇒
  `Err(ClaimStorageUnavailable)`, which the bridge maps to HTTP 503 — never a verdict.
- **No secrets.** Only a public commitment, a public subject key, and an expiry are stored. No
  private keys, no raw proof bytes, no balances.

---

## 3. Restart and concurrency evidence

The milestone restart test (`claims_survive_a_process_restart`) builds two distinct
`Ggbp1TestServer` instances over the same SQLite file. Session A records a claim and is dropped
(simulating a process exit). Session B, a brand-new server over the same file, refuses a different
subject proving the same outputs (`OutputClaimedByAnotherSubject`). The claim survived intact.

**Concurrency within a process** is serialized by the server's `tokio::sync::Mutex<ServerState>`.
`try_claim` runs synchronously inside the locked section — there is no window between checking and
inserting. The SQLite store additionally uses `BEGIN IMMEDIATE` + `busy_timeout=5000` for
cross-process serialization, so even a future multi-process deployment cannot race past the conflict
check.

**Expiry evidence:** `an_expired_durable_claim_frees_the_output_but_still_requires_a_fresh_proof`
advances wall-clock time past the claim TTL (also advancing the scripted chain tip to stay within
the policy's freshness window); the previously-locked output is free for a new subject, but only
with a fresh cryptographically valid proof and chain evidence.

**Negative evidence:** tampered proofs and fabricated (chain-unobserved) outputs reserve no claim,
so a later legitimate subject is not blocked.

---

## 4. Security issues found and fixed during integration

- **Dead claim abstraction removed.** Before this change the `OutputClaimStore` trait and
  `MemoryOutputClaimStore` were never instantiated; the server used a private `BTreeMap`. The trait
  is now the one real claim path, closing the gap the audit (V2) flagged.
- **`Send + Sync` relaxed to `Send`.** A `SqliteConnection` is `!Sync`; the old bound would have
  made a durable store impossible to hold. The store is only reached through the `&mut` behind the
  server's mutex, so `Send` alone is correct and sufficient.
- **Unused `is_claimed_by_another` dropped** from the trait (no caller anywhere), removing a
  read-without-transaction footgun.
- **Fail-closed storage errors.** A new `Ggbp1ServerError::ClaimStorageUnavailable` ensures a store
  outage is a refusal (HTTP 503), never a successful evidence or authorization result.

No new secret persistence, no privacy regression (the verdict body is unchanged and carries no
identity), and no change to which evidence states record a claim.

---

## 5. Test results

All suites green. Run on WSL2 (Ubuntu), `cargo test -p ghost-gate-ggbp1 -j1 --no-fail-fast`:

| Target | Tests | Result | Time |
|---|---|---|---|
| `lib.rs` (unit tests) | 38 | ✅ all passed | 11s |
| `adversarial.rs` | 21 | ✅ all passed | 140s |
| `audit.rs` | 16 | ✅ all passed | 42s |
| `chain.rs` | 13 | ✅ all passed | 0.2s |
| `crypto.rs` | 11 | ✅ all passed | 27s |
| **`durable_claims.rs`** | **7** | **✅ all passed** | **43s** |
| `server.rs` | 18 | ✅ all passed | 66s |
| **Total** | **124** | **0 failed** | **~330s** |

New durable-claims tests (all through the real `submit_response` path):

1. `a_valid_proof_records_a_durable_claim_and_blocks_a_different_subject`
2. `the_same_subject_may_reprove_against_the_durable_store`
3. **`claims_survive_a_process_restart`** — the milestone durability test
4. `an_expired_durable_claim_frees_the_output_but_still_requires_a_fresh_proof`
5. `a_tampered_proof_reserves_no_durable_claim`
6. `fabricated_outputs_reserve_no_durable_claim`
7. `a_redeemed_challenge_cannot_be_replayed_against_the_durable_store`

New SQLite unit tests (in `claim_store_sqlite.rs`):

1. `claim_conflict_capacity_and_refresh`
2. `expired_claims_are_cleaned_and_free_the_output`
3. `claims_survive_reopen_and_networks_are_isolated`

Bridge lib tests: `cargo test -p ghost-gate-bridge --lib` — **235 passed, 0 failed** (18s).
Confirms the `ClaimStorageUnavailable => 503` match arm compiles and nothing else regressed.

m16-fixture-bridge: `cargo check` blocked by a **pre-existing** cmake generator misconfiguration
(`randomx-rs` picks `Visual Studio 17 2022` in WSL, unrelated to this change). The wiring code
(env-var-gated `SqliteOutputClaimStore` injection) uses only types that compiled and tested in the
main workspace. The deployed Lab does not set `GG_GGBP1_CLAIMS_DB`, so its behaviour is unchanged.

---

## 6. Git commit

`7cf4be1` on `staging/non-authorizing-labs`.

---

## 7. Deployment and migration plan

Durable storage is **opt-in** and **off by default**, so no deployed service changes until an
operator sets the environment variable.

1. **Enable on the isolated diagnostic backend only.** Set `GG_GGBP1_CLAIMS_DB=<path>` for the
   `m16-fixture-bridge` process. Optional: `GG_GGBP1_CLAIM_TTL_SECONDS` (default 86400),
   `GG_GGBP1_CLAIM_CAPACITY` (default 1,000,000). With the variable unset — the current deployed
   Lab — the server keeps the in-memory store and behaves exactly as before.
2. **First run** creates the database file (and WAL/SHM sidecars) with schema version 1. The
   directory must exist and be private to the service user.
3. **Migration isolation.** Schema changes bump `PRAGMA user_version`; a store that reads an
   unexpected version refuses to open (`ClaimStorageUnavailable`) rather than guessing.
4. **Reversibility.** Claims are ephemeral (they self-expire by TTL and never grant authorization),
   so a rollback is: unset the variable (back to in-memory), or delete the database file. No data
   migration is required in either direction.
5. **Backups / retention.** The file holds only public commitments, public subject keys, and
   expiries. Expired rows are pruned on write; a periodic `VACUUM` is optional.

This plan does not enable authorization and does not touch Telegram, Cloudflare, DNS, the VPS, or
any production database.

---

## 8. What remains unwired (explicit)

This milestone wires **durable output claims** only. Still unwired, exactly as the audit
(`GGBP1_AUTH_FOUNDATIONS_REVIEW.md`) found:

- **Telegram identity binding** (`TelegramBoundGgbp1Challenge`) — not called by any route; the
  GGBP-1 route still refuses telegram-scoped gates.
- **`IpRateLimiter`** — not called by any handler; only the Cloudflare edge rate-limits.
- **Revalidation scheduler** — only types + a decision function exist; no task runs.
- **Authenticated chain source** (`new_authenticated`, `OperatorPinnedAuthenticatedBaseNode`) — no
  binary constructs it, so `CHAIN_STATE_VERIFIED` is unreachable in deployment and the 100-block
  min-age guard remains inert on every live path.
- **`GG_GGBP1_AUTHORIZING`** — still does not exist in code; nothing can set `authorized=true`.

Durability is now real, but it backs a store whose claims still grant nothing. **Production
authorization remains NO-GO.**
