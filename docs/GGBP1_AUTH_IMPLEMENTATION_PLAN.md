# GGBP-1 L1 Authorization — Phased Implementation Plan

**Date:** 2026-12-06  
**Branch:** `staging/non-authorizing-labs`  
**Status:** Non-authorizing staging only. All items below are design/plan only — not implemented.  
**Constraint:** Do not implement production admissions or restrict a wallet to one Telegram account until policy is explicitly specified.

---

## 0. Prerequisites (already done in 117ed61)

| Item | Location | State |
|------|----------|-------|
| A-01..A-06 fixes | `crates/ghost-gate-ggbp1/src/server.rs`, `chain.rs`, `challenge.rs` | Merged |
| Audit tests | `crates/ghost-gate-ggbp1/tests/audit.rs` (14 tests) | Passing |
| Mutation coverage (M1b..M7) | `crates/ghost-gate-ggbp1/src/v3.rs` audit_tests + `tests/adversarial.rs` | Killed |
| Non-authorizing Lab deployed | `tools/m16-fixture-bridge` | Pending deploy of 117ed61 |

---

## 1. Telegram Account-to-Wallet Binding

**What:** Bind a Telegram user ID to the GGBP-1 subject public key so a proof can gate Telegram membership.

### Design

- The challenge issued to a wallet must include a `telegram_account_id` (u64) in the GGBP-1 challenge body, committed into the signed challenge bytes so the wallet's Schnorr signature covers it.
- The bot receives a proof-submit event and verifies that the challenge was issued for the requesting Telegram user, not for a relay.

### Source locations

| File | Line | Change needed |
|------|------|---------------|
| `crates/ghost-gate-ggbp1/src/challenge.rs` | 56–80 | Add `telegram_account_id: Option<u64>` to `Ggbp1Challenge`; include in the 223-byte wire format (requires a new wire version or an extension field at byte 223+) |
| `crates/ghost-gate-ggbp1/src/server.rs` | 46–54 (`Ggbp1ChallengeRequest`) | Add `telegram_account_id: Option<u64>` |
| `crates/ghost-gate-bridge/src/server.rs` | 1777–1870 (`ggbp1_challenge`) | Read `telegram_account_id` from route/session context; pass to `Ggbp1ChallengeRequest`; refuse challenges from accounts without an active bot session |
| `crates/ghost-gate-bridge/src/authorization_coordinator.rs` | 68 (`AuthorizationCoordinator`) | Add `get_account_session`, `bind_proof_to_account(telegram_id, subject_key, evidence_hash)` |
| `tools/m16-fixture-bridge/src/main.rs` | 204–275 | Wire `GG_BOT_KEY` path with Telegram-bound GGBP-1 challenges (currently the bot path and the GGBP-1 path are entirely separate) |

### Dependencies
- Wire-format version bump: a `telegram_account_id` field in the challenge changes the 223-byte commitment. The wallet must sign the new layout. Coordinate with the Tari Universe wallet plugin team.
- Policy decision needed: may one Telegram account hold proofs from multiple subject keys? Currently not restricted. Do not restrict until policy is explicit.

---

## 2. Durable Claims and Replay State

**What:** Claims (`OutputClaim`) and challenge nonces (`ChallengeEntry`) survive service restarts.

### Current state

- Claims: `BTreeMap<[u8;32], OutputClaim>` in `Ggbp1ServerState` (`server.rs:167`), held behind a `tokio::sync::Mutex`. Lost on restart.
- Challenge nonces: same `BTreeMap` (`server.rs:166`). Lost on restart — redeemed nonces are forgettable after TTL, but losing _in-flight_ entries may confuse a wallet mid-proof.

### Design

- Claims: move to `AuthorizationCoordinator` (SQLite, `authorization_coordinator.rs:68`). Schema: `(commitment_bytes, subject_key, expires_at_unix_seconds, telegram_account_id?)`.
- Nonce replay state: a lightweight write-once table in SQLite keyed by nonce. TTL-expired rows are compacted at startup.
- The `Ggbp1TestServer` (ggbp1 crate) must accept an injected `ClaimStore` trait so the in-process tests keep the in-memory BTreeMap and production uses SQLite.

### Source locations

| File | Line | Change needed |
|------|------|---------------|
| `crates/ghost-gate-ggbp1/src/server.rs` | 155–170 (`Ggbp1ServerState`) | Extract `ClaimStore` and `NonceStore` traits |
| `crates/ghost-gate-bridge/src/authorization_coordinator.rs` | 68 | Add `claim_output`, `get_claim`, `evict_expired_claims`, `record_nonce`, `nonce_exists` |
| `tools/m16-fixture-bridge/src/main.rs` | 263 | Pass SQLite-backed stores when constructing `Ggbp1TestServer` |
| `crates/ghost-gate-ggbp1/Cargo.toml` | — | New optional `rusqlite`/`tokio-rusqlite` feature gate |

### Dependencies
- Requires Telegram binding (§1) if `telegram_account_id` is a column.
- Durable replay state makes the DoS-via-exhaustion window much smaller (nonces survive restart, so a client cannot reset the table by restarting the server).

---

## 3. Revalidation and Revocation

**What:** Periodically re-check that claimed outputs are still unspent and in the best chain. Revoke claims on reorg or spend.

### Design

- A tokio interval task calls `Ggbp1ChainChecker::revalidate` (`chain.rs:642`) for each live claim.
- On `TipRegressed` or `ReorganizedSinceVerification` → mark all claims as revoked.
- On `OutputSpent` → revoke the specific commitment.
- Grace window: on revocation, a Telegram bot session bound to the proof receives a warning; the session expires at the original `expires_at_unix_seconds` or after the grace window, whichever is sooner.
- Minimum output age: reject claims where `mined_height` is fewer than N blocks below the tip (prevents borrowed-coin proofs). N = 100 blocks (≈ 20 min on Esmeralda) is a sensible default; expose as `GG_GGBP1_MIN_OUTPUT_AGE_BLOCKS`.

### Source locations

| File | Line | Change needed |
|------|------|---------------|
| `crates/ghost-gate-ggbp1/src/chain.rs` | 642 (`revalidate`) | Already implemented; needs a caller |
| `crates/ghost-gate-ggbp1/src/server.rs` | 418–420 (`submit_response` claim recording) | Add `mined_height < tip - MIN_AGE` guard before recording |
| `tools/m16-fixture-bridge/src/main.rs` | 275+ | Spawn a `tokio::spawn` revalidation loop using the chain view and durable claim store |
| New file: `crates/ghost-gate-bridge/src/revalidation.rs` | — | `RevalidationScheduler { interval, checker, claim_store, revocation_tx }` |
| `crates/ghost-gate-bridge/src/authorization_coordinator.rs` | 68 | Add `revoke_claim(commitment_bytes)`, `revoke_all_claims_for_subject(subject_key)` |

### Dependencies
- Requires §2 (durable claims store) so the scheduler survives restart.
- Requires §1 (Telegram binding) to push revocation notifications to the bot.
- The chain view must stay alive in the main process; `RemoteBaseNodeGgbp1ChainView` already implements `Clone` via `Arc`.

---

## 4. Rate Limits

**What:** Limit challenge issuance and verify submissions per IP to prevent table-exhaustion DoS (A-01 residual).

### Design

A-01 (commit 117ed61) prevents exhaustion from a single IP filling the 64-slot table with expired entries. The residual: 64 distinct IPs can each hold one slot, still filling the table for legitimate users. Two layers of defence:

1. **Edge layer (Cloudflare Worker):** rate-limit `/ggbp1/challenge` and `/ggbp1/verify` by IP using Cloudflare Rate Limiting rules (declarative, no code change needed in the bridge). Target: 5 requests/min per IP for challenge; 10/min for verify.

2. **Bridge layer (belt-and-suspenders):** an in-memory `HashMap<IpAddr, (count, window_start)>` cleared per 60 s. Exceeding the per-window limit returns HTTP 429.

### Source locations

| File | Line | Change needed |
|------|------|---------------|
| `cloudflare/src/worker.js` | (ggbp1 route handler) | Add Cloudflare `env.RATE_LIMITER.limit({key: ip})` call before proxying |
| `cloudflare/wrangler.toml` | — | Declare `[[rate_limiting]]` binding |
| `crates/ghost-gate-bridge/src/server.rs` | 670 (route dispatch) | Add bridge-layer per-IP counter for `Route::Ggbp1Challenge` and `Route::Ggbp1Verify` |

### Dependencies
- Cloudflare rate limiting requires the Worker to be deployed with the new binding.
- Bridge-layer rate limiting is independent and can ship first.
- Do not combine with the Telegram session (`bot_key`) path — bot-bound challenges use an authenticated Telegram session and have their own replay guard.

---

## 5. Explicit Provider-Trusted vs Authenticated Policies

**What:** Seal `Ggbp1EvidenceSource` as a server-side label, not a view self-label; prevent non-test code from using `SyntheticFixture`.

### Current state

- `Ggbp1EvidenceSource` is returned by `Ggbp1ChainView::snapshot()` (`chain.rs:36`), which means a mock or misconfigured view could self-report as `OperatorPinnedAuthenticatedBaseNode`.
- `SyntheticFixture` is a test-only source, but the enum is public.

### Design

1. `Ggbp1ChainView::snapshot()` does NOT return a source; the source is determined by the caller (the `Ggbp1ChainChecker`) based on how the view was constructed:
   - `RemoteBaseNodeGgbp1ChainView::connect(endpoint, None, …)` → `UntrustedBaseNodeRpc`
   - `RemoteBaseNodeGgbp1ChainView::connect(endpoint, Some(identity), …)` with matching loopback literal → `OperatorPinnedAuthenticatedBaseNode`
   - `SyntheticChainView` (test-only behind `#[cfg(test)]`) → `SyntheticFixture`
2. Remove `SyntheticFixture` from non-`#[cfg(test)]` builds.

### Source locations

| File | Line | Change needed |
|------|------|---------------|
| `crates/ghost-gate-ggbp1/src/chain.rs` | 36–70 (`Ggbp1EvidenceSource`) | Add `#[cfg(not(test))]` guard on `SyntheticFixture` variant; move source determination to checker |
| `crates/ghost-gate-minotari/src/ggbp1_chain_view.rs` | (detect_source) | Move source binding into the view constructor, not `snapshot()` |
| `crates/ghost-gate-ggbp1/src/chain.rs` | (`Ggbp1ChainChecker`) | Accept `source: Ggbp1EvidenceSource` at construction time, not from view |

### Dependencies
- Low coupling; can be done independently of §1–4.
- Must NOT break the existing `SyntheticChainView` test infrastructure.

---

## 6. Short-Lived Revocable Sessions

**What:** When a proof reaches `CHAIN_STATE_REPORTED_UNTRUSTED` or better AND is Telegram-bound (§1), issue a short-lived session that the bot can revoke.

### Design

- Session TTL: 4 hours by default (`GG_GGBP1_SESSION_TTL_SECONDS`). Revocable on claim revocation (§3) or Telegram account unlink.
- Session token: a random 32-byte nonce stored in `AuthorizationCoordinator` with `(nonce_hash, telegram_account_id, subject_key, expires_at, revoked_at?)`.
- The bridge's `/gate/{id}/credential` route (currently returns 404 for GGBP-1 gates) issues the session token on a valid, non-revoked, non-expired claim.
- **Gate:** `authorized=true` and `session=<token>` are only returned when ALL of: (a) the claim is in `CHAIN_STATE_REPORTED_UNTRUSTED` or better, (b) a Telegram account is bound, (c) the claim is not revoked, (d) the proof of membership in the target Telegram group has been verified by the bot.

### Source locations

| File | Line | Change needed |
|------|------|---------------|
| `crates/ghost-gate-bridge/src/server.rs` | 1395 (`issue_challenge` / credential route) | Implement GGBP-1 credential issuance behind the gate guard |
| `crates/ghost-gate-bridge/src/authorization_coordinator.rs` | 68 | Add `issue_session`, `revoke_session`, `validate_session` |
| `crates/ghost-gate-ggbp1/src/server.rs` | 433 (`Ggbp1TestVerdict`) | `authorized` and `session` fields remain `false`/`null` in the non-authorizing test server; session issuance happens in the bridge layer, not the ggbp1 crate |
| `tools/m16-fixture-bridge/src/main.rs` | 204 | Wire only when `GG_BOT_KEY` is set AND `GG_GGBP1_AUTHORIZING=1`; never in the current non-authorizing Lab |

### Dependencies
- Requires §1 (Telegram binding), §2 (durable claims), §3 (revocation).
- Production gate: `GG_GGBP1_AUTHORIZING=1` env var; the non-authorizing Lab never sets it.
- The `authorized: false, session: null` invariant in `Ggbp1TestVerdict` MUST stay as-is.

---

## 7. Recovery After Outages, Restarts and Reorgs

**What:** Define explicit recovery behaviour so the bridge fails closed, never opens, on each failure mode.

### Recovery matrix

| Event | Current behaviour | Target behaviour |
|-------|------------------|-----------------|
| Bridge restart | In-memory claims lost; sessions lost; all proofs must be re-submitted | §2 durable claims; §6 sessions survive restart |
| gRPC endpoint down | 30 s timeout (A-02) → `CHAIN_EVIDENCE_UNAVAILABLE`; claim NOT recorded | Same (fail closed); no session issued for unavailable chain |
| Node not synced | `is_synced=false` → `ChainEvidenceUnavailable` | Same |
| Stale tip | `StaleTip` → `ChainEvidenceStale` | Same |
| Reorg (depth ≤ finality) | `ReorganizedSinceVerification` on revalidation → revoke claim | §3 revalidation loop catches this within 1 revalidation cycle |
| Reorg (depth > finality) | Same | Same; session revoked, user must re-submit |
| `ContradictoryConfirmations` during active block | `ChainChangedDuringVerification` (A-06) → caller retries | Caller retries; no claim recorded |
| VPS reboot | Service auto-restarts (`Restart=on-failure`); claims lost | §2 durable claims survive; revalidation runs at startup |
| Rate limit hit | 429 (§4) | Same; client backs off |
| SQLite WAL full | Not yet protected | `AuthorizationCoordinator` needs a size limit and a compact-on-startup path |

### Source locations

| File | Line | Change needed |
|------|------|---------------|
| `crates/ghost-gate-ggbp1/src/server.rs` | 389 (chain check timeout) | Already protected by `GGBP1_CHAIN_CHECK_DEADLINE`; no change needed |
| `crates/ghost-gate-bridge/src/authorization_coordinator.rs` | 68 | Add `compact_expired` called at startup and periodically |
| New: `crates/ghost-gate-bridge/src/revalidation.rs` | — | Startup revalidation sweep: for each live claim, call `revalidate` once before accepting new proofs |
| `tools/m16-fixture-bridge/src/main.rs` | 275+ | Log and tolerate revalidation errors at startup; never refuse startup on a temporary chain outage |

---

## Dependency Order

```
§5 (sealed source)         → independent, do first
§4 (rate limits)           → independent, can ship in parallel with §5
§2 (durable claims)        → §4 as a multiplier
§1 (Telegram binding)      → §2 (needs durable store)
§3 (revalidation)          → §1 + §2
§6 (sessions)              → §1 + §2 + §3
§7 (recovery)              → §2 + §3 + §6 as described in the matrix
```

---

## What This Plan Does NOT Decide

The following questions require explicit policy before any implementation:

1. **One wallet per Telegram account?** Not restricted. A subject key may bind to multiple Telegram accounts and vice versa, until policy is specified.
2. **Minimum proof value?** The current threshold (`GG_GGBP1_THRESHOLD_MICRO=1000000` = 1 tXTM) is a gate parameter, not a floor. No floor other than the gate threshold is imposed.
3. **Which Telegram groups are eligible?** The bot-gate catalog is operator-configured; this plan does not change the catalog schema.
4. **When is `CHAIN_STATE_REPORTED_UNTRUSTED` sufficient for session issuance?** This requires an explicit trust policy. The plan marks it as a gate for §6 but does not set the policy.
