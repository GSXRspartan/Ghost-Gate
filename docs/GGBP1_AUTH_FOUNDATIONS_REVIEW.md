# GGBP-1 L1 Authorization Foundations — Independent Security Review

- **Scope:** commit `3ff8e1d` ("secure L1 authorization foundations, Phases 1-6") on
  `staging/non-authorizing-labs`, reviewed against the real execution paths of the
  `ghost-gate-bridge` HTTP server and the deployed binary (`tools/m16-fixture-bridge`,
  `crates/ghost-gate-walletd/src/bin/ghost-gate-bridge.rs`).
- **Date:** 2026-12-07
- **Reviewer stance:** independent auditor. The central question is *which controls are enforced
  through real execution paths* versus *which are standalone primitives with unit tests only*.
- **Method:** static call-graph tracing from the HTTP route table (`http.rs`) and the deployed
  binary's wiring into every Phase 1-6 symbol, plus the full test suites.
- **Bottom line:** the service remains strictly non-authorizing — every GGBP-1 verdict is
  `authorized=false`, `session=null`, hard-coded in the route handlers. Most of the new Phase 1-6
  code is **not wired into any execution path**; it is primitives plus unit tests. One latent
  fail-open in the (currently unwired) revocation subsystem was found and fixed. **Production
  authorization: NO-GO.**

---

## 1. Controls implemented AND enforced on the real path

These are reached by the live HTTP handlers (`Bridge::ggbp1_challenge`, `Bridge::ggbp1_verify`) or
the chain checker they call.

| Control | Where enforced | Notes |
|---|---|---|
| `authorized=false`, `session=null` in every verdict | `server.rs:1873-1874`, `server.rs:1948-1949` | Hard-coded literals in both response bodies. The handlers have no code path that emits a session token. |
| GGBP-1 routes gated behind an explicit opt-in | `server.rs:1778`, `server.rs:1896` (`ggbp1_test` is `None` unless `GG_GGBP1_TEST=1`) | All production `Bridge` constructors set `ggbp1_test: None` (`server.rs:285,325,484,528,571`). |
| Origin binding is never caller-chosen | `server.rs:1812-1835` | Operator pin wins; else must equal the request's allowlisted `Origin`; neither ⇒ refused. |
| Gate-type / network gating | `server.rs:1788-1793`, `server.rs:1906-1911` | Non-`MinotariXtm` or non-Esmeralda gates refused (409). |
| Telegram-scoped gates are refused by the GGBP-1 route | `server.rs:1794`, `server.rs:1912` | The GGBP-1 path and the Telegram-membership path are mutually exclusive in code. |
| Single-use challenge + atomic claim (within one process) | `server.rs:509-516`, `server.rs:563-593` | Challenge → `Redeemed`; claims recorded under the `Mutex<ServerState>`. Claim table capped at `MAX_OUTPUT_CLAIMS=4096`, refuses-when-full (no eviction of live claims). |
| `UntrustedBaseNodeRpc` / third-party can never reach `CHAIN_STATE_VERIFIED` | `chain.rs:376-379`, `chain.rs:685-689` | `positive_state` only returns `ChainStateVerified` for a trusted source; diagnostic path caps at `CHAIN_STATE_REPORTED_UNTRUSTED`. |
| Source-label mismatch is refused | `chain.rs:582` | A view whose `source` ≠ the policy's `required_evidence_source` ⇒ `ChainEvidenceUnavailable`. |
| SyntheticFixture refused in production | `chain.rs:579-581` (runtime guard) | All `esmeralda_*` policies set `permit_synthetic_fixtures: false`; the deployed binary never calls `synthetic_test_fixture()`. The `#[doc(hidden)]` annotation is cosmetic; the runtime guard is the real enforcement. |
| Bounded request body | `server.rs:1921` (24 KB hex cap on verify), `MAX_RESPONSE_BYTES` in `submit_response` | |
| Chain-evidence collection deadline | `server.rs:473-482` (`GGBP1_CHAIN_CHECK_DEADLINE = 30s`) | A slow/hostile node cannot stall the single-threaded bridge indefinitely. |
| Rate limiting (production) | Cloudflare edge rules (external, per `STAGING_LABS_DEPLOYMENT.md`) | The in-process `IpRateLimiter` is **not** the enforcement mechanism — see §2. |

---

## 2. Controls implemented but NOT wired (standalone primitives)

Each of the following compiles, has unit tests, and is exported — but has **zero callers** outside
its own module and test code. None is reachable from an HTTP handler, the coordinator, or the
deployed binary.

1. **Telegram identity binding** — `TelegramBoundGgbp1Challenge` / `verify_against_verdict`
   (`telegram_binding.rs`). No route constructs or verifies it; the GGBP-1 route *refuses*
   Telegram-scoped gates (`server.rs:1794,1912`), so this binding cannot be exercised through the
   GGBP-1 path at all. It is **not linked to the `AuthorizationCoordinator`** (the Telegram
   session store). Phase 1 is a data structure, not an enforced control.

2. **In-process rate limiting** — `IpRateLimiter` (`rate_limit.rs`). No handler calls
   `check_and_record`. Only the Cloudflare edge enforces rate limits in production. The in-process
   belt-and-suspenders described in the module doc does not exist on any path.

3. **Revalidation / revocation decisioning** — `RevocationScope`, `RevalidationConfig`,
   `from_chain_error` (`revalidation.rs`). These are pure data types plus one decision function.
   **There is no scheduler, no tokio task, and no caller.** The `spawn`/`revalidate_once` loop
   described in the module doc does not exist as code. `Ggbp1ChainChecker::revalidate`
   (`chain.rs:652`) exists but is only invoked by tests and the wallet adapter — never by a bridge
   revalidation loop.

4. **Pluggable claim storage** — `OutputClaimStore` trait + `MemoryOutputClaimStore`
   (`server.rs:179-232`). **Dead code.** `ServerState` has no store field; `submit_response` writes
   to a private `BTreeMap` (`ServerState::output_claims`). `MemoryOutputClaimStore` is never
   instantiated anywhere, not even in tests. The "injection point for a SQLite-backed store" is not
   an injection point — nothing injects, and the trait is not a seam the server uses.

5. **Minimum output age guard** — `GGBP1_MIN_OUTPUT_AGE_BLOCKS = 100` (`server.rs:41`,
   `server.rs:502-507`). Enforced **only** in `new_authenticated`, which has **zero callers in any
   binary**. The deployed binary uses `new_diagnostic` (when `GG_GGBP1_CHAIN_ENDPOINT` is set) or
   `new_without_chain` (otherwise) — both default the guard to `0`
   (`m16-fixture-bridge/src/main.rs:251,258`). The borrowed-coin guard is inert in every deployment.

6. **Session revocation** — `initialize_revocation_store`, `revoke_session`,
   `revoke_all_sessions_for_telegram_user`, `is_revoked` (`authorization_coordinator.rs`). Called
   only from the coordinator's own test module. No binary initializes the store or revokes. (After
   this review, the admission path *does* consult revocation if the store is ever initialized — see
   §4/§6 — but no binary enables it yet.)

---

## 3. Missing controls (prerequisites for production authorization)

1. **No `GG_GGBP1_AUTHORIZING` flag exists in code.** It appears only in a doc comment
   (`telegram_binding.rs:31`) and planning docs. No code path reads it; there is no code that could
   set `authorized=true` for a GGBP-1 verdict. *(The task's warning — "do not treat a configuration
   flag as proof the system is safe" — is more than satisfied: the flag is not even implemented.)*
2. **No authenticated chain source wired.** `new_authenticated`
   (`OperatorPinnedAuthenticatedBaseNode`) is never constructed; the only live chain path is the
   diagnostic `UntrustedBaseNodeRpc`, which can never reach `CHAIN_STATE_VERIFIED`.
3. **No durable claim store.** Claims live in an in-memory `BTreeMap`, lost on restart; the
   `OutputClaimStore` trait is not wired to the server, so there is no SQLite-backed path.
4. **No revalidation scheduler running.** Nothing periodically re-checks live claims.
5. **No Telegram↔subject binding on the GGBP-1 path.** The route refuses Telegram gates, and the
   binding type is not connected to the coordinator.
6. **No in-process rate limiting on the GGBP-1 routes.**

---

## 4. Confirmed findings

### V1 — Revocation is not fail-closed (Medium, latent; FIXED in this review)

- **Component:** `crates/ghost-gate-bridge/src/authorization_coordinator.rs`,
  `crates/ghost-gate-bridge/src/bot_admission.rs`.
- **Claim vs reality:** `initialize_revocation_store`'s doc comment stated *"Revoked sessions fail
  `get()` with `Refused`."* In fact `get()` (`authorization_coordinator.rs:276`), `redeem`, and
  `mark_verified_by_trusted_verifier` never consulted the `revocations` table. An existing test,
  `revocation_survives_database_reopen`, even asserts `get()` *succeeds* after a revocation — so the
  code's actual intent contradicted its own doc comment.
- **Impact:** None live today, because (a) no binary initializes the revocation store, and (b) the
  GGBP-1 plane is non-authorizing. But the Telegram **admission plane** (`verify_proof` → `redeem`,
  both entering through `load_in_state`) *is* a real authorizing flow. If a future integration
  enabled revocation and trusted the documented `get()` contract, a session revoked after
  verification (e.g. account unlinked, abuse report) could **still be redeemed and admit a user** —
  a fail-open.
- **Reproduction (pre-fix):** `initialize_revocation_store()`; drive a session to `Verified` via
  `verify_proof`; `revoke_session(id, …)`; then `redeem(id, …)` **succeeds**.
- **Fix:** added `AuthorizationCoordinator::is_revoked_if_enabled` — a soft check that returns
  `false` when the opt-in store was never initialized (no behaviour change for non-revoking
  deployments) and the revocation status otherwise. `load_in_state` now consults it before reading
  or moving any state, so **both** `verify_proof` and `redeem` fail closed. Doc comments on
  `initialize_revocation_store` and `revoke_session` corrected to describe the real, enforced
  behaviour.
- **Regression tests:** `is_revoked_if_enabled_is_fail_closed_and_opt_in`
  (coordinator), `a_revoked_session_cannot_be_redeemed` (end-to-end admission).

### V2 — Dead `OutputClaimStore` abstraction misrepresents durability (Low, correctness)

The committed message and module docs present `OutputClaimStore` / `MemoryOutputClaimStore` as the
claim backend with a SQLite injection point. In reality the server uses a private `BTreeMap` and the
trait is never instantiated. This is not exploitable (claims are in-memory either way, and the plane
is non-authorizing), but it is misleading surface area: a reader could believe claim durability is a
wiring change away when in fact the server does not use the trait at all. **Recommend** either
deleting the dead trait/impl until it is wired, or making `ServerState` hold a
`Box<dyn OutputClaimStore>` so the abstraction is real. *(Left as-is this review — deleting or
re-seating it is a larger change than an audit fix should bundle; flagged for the next phase.)*

### V3 — Inert min-age guard advertised as a borrowed-coin defense (Low, correctness)

`GGBP1_MIN_OUTPUT_AGE_BLOCKS` is only consulted by `new_authenticated`, which no binary constructs.
The guard provides zero protection in any current deployment. Not exploitable today (non-authorizing,
and the diagnostic path's claims never grant anything), but the control should not be counted as
"implemented" for threat-model purposes until an authenticated constructor is actually wired.

### Not findings (verified safe)

- SQL is fully parameterized (`diesel::...bind`); the `revoke_all_sessions_for_telegram_user`
  `json_extract` exact-match correctly avoids the `LIKE`-prefix over-revocation bug (123 vs 1234567).
- No hard-coded secrets, keys, or tokens in the reviewed files.
- No privacy leak on the GGBP-1 routes: the verdict body carries no identity, balance, UTXO id, or
  key material (`server.rs:1944-1957`).
- No unbounded allocation in the reviewed primitives: claim table capped at 4096; rate-limiter map
  GC'd on insert and bounded by distinct IPs per window; `gate_id_str` length-bounded.
- Synthetic chain evidence cannot authorize: the `checked_snapshot` runtime guard (`chain.rs:579`)
  refuses it under every production policy.
- No GGBP-1 route reaches the `authorized=true` code in `ghost-gate-registry` (`lib.rs:1156`) or the
  Cloudflare worker (`worker.js:409`); those are the separate L2 session/access-tier plane.

---

## 5. Test results

Run under WSL, `-j1`, `CARGO_TARGET_DIR=/mnt/d/gg-wsl-target`. All suites exit 0, zero failures.

**`ghost-gate-ggbp1`** (full `cargo test -p ghost-gate-ggbp1`, every binary exit 0):

| Binary | Result |
|---|---|
| `tests/audit.rs` | 16 passed, 0 failed |
| `tests/chain.rs` | 13 passed, 0 failed |
| `tests/crypto.rs` | 11 passed, 0 failed |
| `tests/server.rs` | 18 passed, 0 failed |
| `tests/adversarial.rs`, `tests/v3*`, lib unit tests | passed (suite exit 0) |
| doc-tests | 0 |

Relevant invariant tests observed green:
`a_different_subject_cannot_prove_outputs_claimed_by_another_subject`,
`untrusted_base_node_rpc_is_always_capped_at_reported_untrusted`,
`authenticated_server_rejects_mismatched_source_label`,
`young_outputs_do_not_record_claims_in_production_server`,
`restart_clears_in_memory_claims_as_expected`,
`untrusted_and_synthetic_sources_are_refused_by_an_authenticated_policy`.

**`ghost-gate-bridge`** (`cargo test -p ghost-gate-bridge --lib`): **235 passed, 0 failed**
(233 pre-existing + 2 new regression tests from this review).

New adversarial/regression tests added this review (both passing):
- `authorization_coordinator::tests::is_revoked_if_enabled_is_fail_closed_and_opt_in`
- `bot_admission::tests::a_revoked_session_cannot_be_redeemed`

---

## 6. Fixes applied in this review

Scope-limited, non-authorizing, with regression tests (committed to
`staging/non-authorizing-labs`):

1. `authorization_coordinator.rs`: added `is_revoked_if_enabled` (fail-closed, opt-in soft check);
   corrected the misleading `initialize_revocation_store` / `revoke_session` doc comments.
2. `bot_admission.rs`: `load_in_state` now refuses a revoked session before reading or moving
   state, so `verify_proof` and `redeem` both fail closed.
3. Regression tests: `is_revoked_if_enabled_is_fail_closed_and_opt_in`,
   `a_revoked_session_cannot_be_redeemed`.

No authorization was enabled; `authorized=false` and `session=null` remain invariant.

---

## 7. Recommended next implementation order

1. **Delete or seat the dead abstractions** (V2/V3) so the threat model reflects reality: either
   remove `OutputClaimStore`/`MemoryOutputClaimStore` and the `new_authenticated` min-age path until
   needed, or make `ServerState` own a `Box<dyn OutputClaimStore>` and have a binary construct it.
2. **Durable, injected claim store** (SQLite-backed `OutputClaimStore`) wired into `ServerState`,
   surviving restart, with the min-age guard active on that path.
3. **Authenticated chain source**: construct `new_authenticated` against an operator-pinned node and
   make `CHAIN_STATE_VERIFIED` reachable only there.
4. **Revalidation scheduler**: a real tokio task calling `Ggbp1ChainChecker::revalidate` on live
   claims and routing `RevocationScope` into `revoke_session` (now fail-closed end-to-end).
5. **Telegram↔subject binding** actually wired: construct and `verify_against_verdict` in the route,
   linked to the coordinator; reconcile with the current "GGBP-1 route refuses Telegram gates" rule.
6. **In-process rate limiting** on the GGBP-1 routes as defense-in-depth behind Cloudflare.
7. **Only then** design the `GG_GGBP1_AUTHORIZING` gate — and it must verify the *complete* path
   (steps 2-6 all enforced) before any verdict can carry `authorized=true` or a session.

---

## 8. Production GO / NO-GO

**NO-GO for production L1 authorization.** The authorizing controls (authenticated chain source,
durable claims, revalidation, Telegram binding, in-process rate limiting) exist only as unwired
primitives; the production gate flag does not exist in code; and the one subsystem whose contract
implied enforcement (revocation) was fail-open until this review's fix. The service is, however,
**safe to continue running as the non-authorizing Lab**: every real verdict is `authorized=false`,
`session=null`, enforced structurally in the route handlers and the chain-evidence policy.
