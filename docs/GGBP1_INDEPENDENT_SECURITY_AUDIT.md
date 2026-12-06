# GGBP-1 L1 tXTM Pipeline — Independent Security Audit

Date: 2026-12-06 · Branch: `staging/non-authorizing-labs` · Base commit: `ae26c80`
Scope: GGBP-1 v3 verifier (`crates/ghost-gate-ggbp1`), remote Esmeralda chain view
(`crates/ghost-gate-minotari/src/ggbp1_chain_view.rs`), staging bridge wiring
(`tools/m16-fixture-bridge/src/main.rs`, `crates/ghost-gate-bridge/src/server.rs` GGBP-1 routes),
and upstream Tari behaviour at the pinned `minotari_node` / `tari_core` / `minotari_app_grpc`
`6.0.1-pre.2` sources.

Method: source review of every file on the data path, comparison with the upstream Tari source in
the local cargo registry, reproduction tests written before each fix, and the existing suites. No
wallet was opened, no proof was requested from a real wallet, no transaction was made, no service
was restarted or deployed, and no remote node was queried by the automated tests.

---

## 1. Executive security assessment

**The cryptographic layer is sound for what it claims.** A GGBP-1 v3 response that verifies
proves that the submitter knows the script private key of every listed output *and* the opening of
the sum of their commitments, and that this sum is at least the challenge threshold, bound to one
server-issued, single-use, unexpired challenge for one gate, one configuration, one subject key,
one origin hash, Esmeralda's network byte and genesis. I found no way to satisfy a higher
threshold than the listed unique outputs justify, and no cross-gate, cross-policy or replay path.

**The chain layer proves nothing independently.** Every chain fact — that an output exists, is
unspent, is in the best chain, its depth, the tip itself — is an unauthenticated assertion by the
node answering gRPC. `grpc.esmeralda.tari.com` is such a node. The code labels this honestly
(`CHAIN_STATE_REPORTED_UNTRUSTED`), and no shipped binary can produce `CHAIN_STATE_VERIFIED`.

**Six defects were confirmed and fixed** (two Medium availability bugs in the server, one Medium
origin-binding gap in the bridge, one Medium weakness in the only code path that can earn
`CHAIN_STATE_VERIFIED`, two Low), and mutation testing found that the single check tying the
minimum-value proof to the listed outputs had no isolating test; it now has two. None let an attacker obtain a positive verdict
for coins they do not hold under the deployed configuration; several would matter as soon as the
verdict authorizes anything.

**GO / NO-GO: NO-GO for production L1 token gating.** GO for continuing the non-authorizing Lab.
See §14.

---

## 2. Trust boundaries and threat model

```
Tari Universe wallet ──(1)── GGBP-1 wallet API ──(2)── embedded Lab page (browser JS)
        │                                                   │ HTTPS (3)
        │                                                   ▼
        │                                  Cloudflare tunnel → bridge (loopback, single mutex)
        │                                                   │ (4) Ggbp1TestServer
        │                                       parse → challenge match → verify_synthetic
        │                                                   │ (5) Ggbp1ChainChecker
        │                                                   ▼
        │                         RemoteBaseNodeGgbp1ChainView ──(6) TLS gRPC── public base node
        │                                                   │
        └──────────── (7) evidence state → [future] authorization / session / Telegram
```

| # | Crossing | Untrusted input | Trusted code that consumes it |
|---|---|---|---|
| 1 | Wallet → dApp | proof bytes, subject key, origin echo | Lab JS checks echo; server re-checks everything |
| 2 | Page → bridge | `originHash`, `subjectPublicKey`, `ttlSeconds`, `responseHex` | `ggbp1_challenge`, `ggbp1_verify` |
| 3 | Internet → bridge | Origin / Host headers, body size | origin allowlist, Host check, size caps |
| 4 | Response → verifier | every byte of `GGBP1R` | `Ggbp1WireProof::from_bytes`, `verify_synthetic` |
| 5 | Chain view → checker | every chain fact | `Ggbp1ChainChecker::check_output` |
| 6 | Remote node → adapter | every gRPC field, stream length/timing, `Identify()` | `RemoteBaseNodeGgbp1ChainView` |
| 7 | Verdict → authorization | evidence state | **nothing today** (no consumer; verified by grep) |

Threat actors considered: a malicious user with or without coins; a borrower of coins; a relay /
phishing dApp; a replaying network observer; a compromised or simply stale public node; a
TLS-path attacker; a local process on the bridge host; an operator misconfiguration.

**Independently verified by Ghost Gate:** challenge bytes, freshness, single use, gate /
configuration / threshold / network / genesis / origin / subject binding; Schnorr authority and
subject signatures; Bulletproofs+ minimum-value proof over the aggregate; commitment-sum equality;
canonical encodings; distinct output hashes and commitments; that the node's output record carries
exactly the proved commitment, script and script key; internal consistency of the node's answers.

**Taken on the node's word:** the output exists; it is unspent; its block is in the best chain;
mined height, maturity, type, version, range-proof type and covenant; the tip height, hash and
timestamp; synced state; network byte and genesis hash (fetched once at connect).

---

## 3. Actual cryptographic guarantees (Phase 2)

Reviewed: `src/v3.rs` (vendored upstream package), `src/challenge.rs`, `src/server.rs`.

| Property | Result | Where |
|---|---|---|
| Challenge exact bytes | 223-byte fixed layout; trailing/short refused; the response must echo the issued challenge field-for-field (`entry.challenge != wire.challenge`) | `challenge.rs:86`, `server.rs` submit |
| Freshness / expiry | server-chosen expiry, TTL 30–300 s at the bridge, ≤300 s in the server; `now >= expires` refused and burned | `server.rs` submit |
| Nonce | 32 bytes from `rand::rng()` (OS-seeded CSPRNG); collision refused | bridge `ggbp1_challenge` |
| Origin binding | in the signed transcript; **was caller-chosen unless pinned — fixed (A-04)** | bridge `server.rs:1812` |
| Network + genesis | server constants, in transcript, compared again against the chain snapshot | `server.rs` issue |
| Subject identity | subject key in challenge; separate Schnorr signature under its own domain over the full transcript | `v3.rs:398` |
| Minimum value | BP+ extended proof, `minimum_value_promise = threshold`, 64-bit range, over `Σ C_i` | `v3.rs:408` |
| Commitment sum | recomputed by the verifier; must equal the proof's aggregate | `v3.rs:404` |
| Authority per output | Schnorr under a GGBP-1-only domain by the output's `PushPubKey` key, index-bound, over a transcript including every output record and the BP+ proof hash | `v3.rs:383` |
| Unique outputs | hashes strictly ascending; commitments distinct (server-side `check_distinct_commitments`) | `v3.rs:446`, `chain.rs` |
| Substitution | output hash, commitment, script, script key all signed and all compared to the node record | `chain.rs` `check_output` |
| Cross-gate / cross-policy | gate id, configuration version (hash of id ‖ threshold ‖ network) and threshold must match the route at submit time, before any crypto | `server.rs` submit |
| Concurrency | `Active → Redeeming → Redeemed` under one lock; claims check-and-insert under one lock | `server.rs` |
| Encoding | bounded length, canonical points/scalars, fixed 33-byte script compared to the canonical `PushPubKey` | `v3.rs:680` |
| Failure vs success | any crypto failure is an `Err` (challenge returns to Active); only a valid proof yields a verdict | `server.rs` submit |

**Threshold escalation analysis.** To pass, the prover must know `(Σk_i, Σv_i)` for `Σ C_i`.
Under the discrete-log assumption this requires knowing every individual opening; each on-chain
output's value is range-proved non-negative by consensus, and `Σ v_i < 16·2^64` cannot wrap the
group order. Duplicated outputs are refused by hash and by commitment. Therefore a verifying proof
over distinct on-chain outputs implies their true total is ≥ the threshold. *Caveat:* this holds
only if the outputs really are on chain — without trusted chain state the prover can invent
commitments, which is exactly what `CRYPTOGRAPHY_VALID_CHAIN_UNVERIFIED` and
`CHAIN_STATE_REPORTED_UNTRUSTED` mean.

**Ownership semantics.** The proof shows knowledge of the script key and commitment openings, i.e.
spending capability. It does not show the coins are *not also* controlled by someone else, and it
proves a holding at one instant only (see §9).

**Privacy.** Output hashes and commitments are disclosed to Ghost Gate and, through
`SearchUtxos` / `FetchMatchingUtxos`, to whoever runs the queried node. Proofs from one wallet are
linkable across gates and sessions by their outputs and subject key.

---

## 4. Actual remote-chain evidence guarantees (Phase 3)

Upstream behaviour verified at `minotari_node-6.0.1-pre.2/src/grpc/base_node_grpc_server.rs` and
`tari_core-6.0.1-pre.2`:

* `FetchMatchingUtxos` returns only outputs whose commitment is still a key of the output JMT at
  the tip (`inbound_handlers.rs:205`, `fetch_outputs_with_spend_status_at_tip`). The adapter's
  "unspent" check is therefore the node's real spend status — as reported.
* `SearchUtxos` returns `HistoricalBlock`s from the node's best chain containing the commitment.
* `Identify()` returns `public_key`, `public_addresses`, `node_id` — **no signature, no
  challenge-response**. Any node or proxy can return any key.
* `TransactionOutput.covenant` is Borsh: `varint(len) ‖ Covenant::to_bytes()`
  (`tari_transaction_components covenant.rs:80`). `[0x00]` = empty, `[0x01,0x20]` = one
  `FILTER_IDENTITY` (0x20) token. The `ae26c80` fix is correct.
* `TransactionOutput.script` is raw `TariScript::to_bytes()`; `PushPubKey` is `0x7e ‖ key`.
* Upstream bug (fail-closed for us): on a database error both streaming handlers drop the error
  (`let _ignore = tx.send(...)` is never awaited), so the stream just ends. The adapter then reports
  `OUTPUT_SPENT` / `OUTPUT_NOT_FOUND` instead of `CHAIN_EVIDENCE_UNAVAILABLE`.

| # | Check | What the code does | Independent? |
|---|---|---|---|
| 1 | Existence / unspent | `SearchUtxos(commitment)` then `FetchMatchingUtxos(hash)` | node's word |
| 2 | Hash + commitment | node record must match both; script key re-derived from node script | yes, against node data |
| 3 | Canonical fields | commitment and key parsed canonically; output hash *not* recomputed (pointless against an untrusted node) | partial |
| 4 | Covenant | exact `[]`, `[0x00]`, `[0x01,0x20]` only | yes |
| 5 | Script / features | `PushPubKey` only; output type 0, version 0, range-proof type 0 (coinbase, burn, revealed-value refused) | yes |
| 6 | Maturity / locks | `features.maturity` ≤ tip; `PushPubKey` has no lock opcodes | node's word |
| 7 | Inclusion height | `block.header.height` | node's word |
| 8 | Best-chain header | `ListHeaders(h)` hash = mined block hash; **no PoW or header-chain validation** | node's word |
| 9 | Depth | `tip − mined + 1 ≥ 5`, cross-checked against the node's own count | node's word |
| 10 | Freshness | tip timestamp ≤ now and ≤ 10 min old | node's word |
| 11 | Reorg | tip hash re-read at start and end; `revalidate` exists but is not called by the server | partial |
| 12 | Tip consistency | start/end snapshot equality; header at tip = snapshot hash | yes, against node data |
| 13 | Spent-after-proof | point-in-time only | no |
| 14 | Timeouts | 15 s per call; **no overall bound — fixed (A-02)**; stream caps | — |
| 15 | Network / identity | `GetVersion` network byte and genesis at connect only; not re-checked per request | node's word |
| 16 | Multiple / duplicate | per-output loop; duplicates refused before the chain is asked | yes |
| 17 | Forged replies | a compromised node can make invented outputs look unspent → `REPORTED_UNTRUSTED` | inherent |

### Every route to `CHAIN_STATE_VERIFIED`

`Ggbp1ChainChecker::positive_state` returns `ChainStateVerified` iff
`policy.permits_positive_verdict(snapshot.source)`, after `checked_snapshot` has required
`snapshot.source == policy.required_evidence_source`. So VERIFIED needs **both**:

1. a server whose policy requires `OperatorPinnedAuthenticatedBaseNode`
   (`Ggbp1TestServer::new_authenticated`, or `new_for_tests` with such a policy), or a policy with
   `permit_synthetic_fixtures = true` and a `SyntheticFixture` source; **and**
2. a chain view whose `snapshot().source` says so. The only production view that can say so is
   `RemoteBaseNodeGgbp1ChainView` constructed with `Some(OperatorPinConfig)` against an endpoint
   passing the loopback test and an `Identify()` key equal to the pin.

Shipped binaries: `m16-fixture-bridge` calls `connect(endpoint, None, …)` and `new_diagnostic` (or
`new_without_chain`); `ghost-gate-bridge` (walletd) uses `new_without_chain`. No shipped code
constructs `OperatorPinConfig` or calls `new_authenticated`. **Therefore the public RPC — and any
remote RPC — cannot reach `CHAIN_STATE_VERIFIED` in any shipped configuration**: `connect(…, None,
…)` returns `UntrustedBaseNodeRpc` unconditionally (`detect_source`), and under the diagnostic
policy even a view that forged the operator label is refused as `CHAIN_EVIDENCE_UNAVAILABLE`
(test `a_fabricating_remote_node_cannot_reach_chain_state_verified`).

Before this audit, route 2 could be satisfied by a remote node if an operator ever enabled a pin
(finding A-03). Even after the fix it remains an **operator attestation**: a loopback port forwarded
to a remote node (`ssh -L`, `socat`) is indistinguishable, and `Identify()` proves nothing. It must
never be described as independently verified consensus state.

Residual defence-in-depth gaps (Low, not fixed): `Ggbp1ChainView` is a public trait whose
implementor chooses its own `source` label; `new_for_tests` and `Ggbp1ChainPolicy`'s public fields
are reachable from non-test code. A future authorizing build should make the trusted source a
property of how the *server* was constructed (a sealed type), not of the view's self-label.

---

## 5. Confirmed vulnerabilities

| ID | Severity | Title | Status |
|---|---|---|---|
| A-01 | Medium | Expired, unanswered challenges never evicted → permanent challenge-table exhaustion | Fixed |
| A-02 | Medium | No overall deadline on chain-evidence collection while the bridge serializes all requests | Fixed |
| A-03 | Medium (High once authorizing) | "Operator-pinned" loopback test bypassable (userinfo, host names) and backed only by unsigned `Identify()` | Fixed (parser) + documented |
| A-04 | Medium | Origin hash chosen by the caller when no operator pin is configured | Fixed |
| A-05 | Low | Claim table consumable by unobserved / fabricated outputs | Fixed |
| A-06 | Low | Block landing mid-check reported as `OUTPUT_MISMATCH` | Fixed |
| A-07 | Info | `FetchMatchingUtxos` stream uncapped | Fixed (cap 4) |
| A-08 | Info | Upstream gRPC handlers drop DB errors → misclassified as spent / not found | Documented (upstream) |
| A-09 | Info | Network/genesis read once at connect; per-request binding check compares cached values | Documented |
| A-10 | Info (test gap on a Critical check) | Aggregate-commitment equality (`v3.rs:404`) not covered in isolation; mutation survived | Tests added (§7.4) |

### A-01 — challenge-table exhaustion (Medium, availability)

* Code (before): `crates/ghost-gate-ggbp1/src/server.rs:289` (`ae26c80`)
  `state.challenges.retain(|_, e| e.lifecycle != Redeemed)`.
* An `Active` challenge leaves the table only when someone submits it. 64 issued-and-abandoned
  challenges (`MAX_CHALLENGES`) make every later `issue_challenge` return `ChallengeCapacity`
  (HTTP 429) until restart.
* Prerequisites: reach `/gate/ggbp1xtm/ggbp1/challenge` with an allowlisted `Origin` (a non-browser
  client can send any header), a valid origin hash (public), and any valid Ristretto key. 64 requests.
* Fix: also evict `Active` entries with `now ≥ expires_at`; `Redeeming` entries are always kept
  (`server.rs:296`). A response to an evicted challenge gets `ChallengeNotFound`.
* Residual: an attacker can still hold the table full by re-issuing 64 challenges per TTL window.
  Per-client rate limiting at the edge is required before production (§11).
* Tests: `a01_expired_unanswered_challenges_do_not_exhaust_the_table`,
  `a01_an_evicted_expired_challenge_still_cannot_be_redeemed`.

### A-02 — unbounded chain check under the bridge's global lock (Medium, availability)

* Code (before): `server.rs:375` awaited `checked_outputs` with no bound; the adapter has 15 s per
  call, up to 200 `SearchUtxos` messages per output (≈50 min worst case), and an uncapped
  `FetchMatchingUtxos` stream. `serve` handles one connection at a time under one
  `tokio::sync::Mutex` (`crates/ghost-gate-bridge/src/server.rs:2592`).
* A slow, overloaded or hostile node — the *untrusted* one — stalls every bridge route,
  including health.
* Fix: `GGBP1_CHAIN_CHECK_DEADLINE = 30 s` around the whole evidence collection
  (`server.rs:390`); expiry → `CHAIN_EVIDENCE_UNAVAILABLE`. `FetchMatchingUtxos` capped at 4 messages.
* Test: `a02_a_stalled_chain_view_is_bounded_and_reported_unavailable` (paused tokio clock).

### A-03 — the only path to `CHAIN_STATE_VERIFIED` trusted a string and a self-report

* Code (before): `ggbp1_chain_view.rs:423` `is_loopback_endpoint` + `:307` `Identify()` key match.
* `http://localhost:18142@grpc.esmeralda.tari.com:443` was read as host `localhost` while the
  transport connects to `grpc.esmeralda.tari.com`; any `*.localhost` / `localhost` name was trusted
  although resolution is up to the hosts file / resolver. `Identify()` is unsigned (§4), so the
  remote node simply returns the pinned key if the operator copied it from that node.
* Prerequisite: an operator enabling a pin with such an endpoint. Not reachable in any shipped
  binary today (pin is `None`), hence Medium now, High the day the label authorizes.
* Fix: `ghost_gate_ggbp1::endpoint_is_loopback_ip_literal` (`chain.rs:502`) — scheme
  `http`/`https`, literal `127.0.0.0/8` or `::1` only, optional port, no userinfo, names, `%`,
  path, query or fragment. The adapter calls it (`ggbp1_chain_view.rs:306`); its docs now state the
  label is an operator attestation, not authentication.
* Test: `a04_only_literal_loopback_ip_endpoints_pass` (25 hostile endpoint forms).

### A-04 — caller-chosen origin hash (Medium)

* Code (before): bridge `server.rs:1807`: the body's `originHash` was compared only to the optional
  `GG_GGBP1_ORIGIN_HASH` pin. Without the pin (e.g. `scripts/start-ggbp1-lab.ps1`), any value was
  accepted.
* Attack: a relay page `evil.example` requests a Ghost Gate challenge bound to
  `H("GGBP1/origin" ‖ "https://evil.example")` (non-browser client, forged `Origin`), shows it to a
  victim's wallet on its own origin — where a wallet enforcing origin binding accepts it — and
  submits the victim's proof as its own session. Relies on the wallet binding origin; Ghost Gate
  must not undo that protection.
* Staging sets the pin, and I confirmed it is exactly
  `SHA-256("GGBP1/origin" ‖ "https://labs-ggbp1.ghostgate.boo")`, so the hosted Lab was not exposed.
* Fix: pin wins; otherwise the hash must equal `origin_hash(request Origin)` (the Origin already
  passed the allowlist); with neither, refuse (`server.rs:1812`). Helper
  `ghost_gate_ggbp1::origin_hash` with the staging pin as test vector.
* Tests: bridge `ggbp1_test_routes_issue_challenges_and_never_grant` (relay origin refused, own
  origin accepted, no Origin refused); `challenge::tests::origin_hash_matches_the_lab_formula_and_the_staging_pin`.

### A-05 — claim table filled by fabricated outputs (Low)

* Code (before): `chain.rs:121` recorded claims for `CRYPTOGRAPHY_VALID_CHAIN_UNVERIFIED`,
  `UNAVAILABLE`, `INCONSISTENT`, `STALE`. In those states nobody observed the outputs, and the
  prover can invent commitments. ~256 invented proofs fill the 4096-entry table for 24 h; after
  that every proof ends in `ClaimCapacity`. With the remote chain configured this needs a node
  outage; without a chain view it needs nothing.
* Fix: only `CHAIN_STATE_REPORTED_UNTRUSTED` and `CHAIN_STATE_VERIFIED` record claims
  (`chain.rs:128`). The cross-subject protection for observed outputs is unchanged.
* Residual: an attacker owning many real Esmeralda outputs (free testnet coins) can still fill the
  table. Production needs per-subject quotas and an authenticated subject (§9).
* Tests: `a03_a_proof_no_chain_observed_records_no_claim`,
  `a03_unavailable_chain_evidence_records_no_claim`,
  `a03_observed_outputs_are_still_bound_to_their_subject`,
  `no_evidence_state_records_a_claim_unless_a_chain_observed_the_outputs`.

### A-06 — moving tip reported as output mismatch (Low)

* `check_output` compares the node's confirmation count with `tip − mined + 1` from the earlier
  snapshot; one new block between the two calls gave `ContradictoryConfirmations → OUTPUT_MISMATCH`
  (≈1 % of checks at a 2-minute block time). A future fraud signal on `OUTPUT_MISMATCH` would
  misfire.
* Fix: on that error re-read the tip; if it moved, report `ChainChangedDuringVerification`
  (`CHAIN_EVIDENCE_STALE`) (`chain.rs:611`). Genuine contradictions on a still tip remain mismatches.
* Tests: `a05_a_block_arriving_mid_check_is_stale_not_an_output_mismatch`,
  `a05_contradictory_confirmations_on_a_still_tip_remain_a_mismatch`.

### Not vulnerabilities (re-validated prior fixes)

1. L2 credential routing presented as L1: refused by `proof_kind`/network checks before parsing
   (bridge tests `an_ootle_l2_ttari_gate_cannot_enter_the_ggbp1_route`,
   `an_l2_shield_transaction_hash_cannot_answer_a_ggbp1_l1_gate`).
2. 217 vs 223-byte challenge echo: the response carries the challenge body after `GGBP1R‖3`
   (`a_wire_response_echoes_the_issued_challenge_body_after_the_wire_header`).
3. Duplicate commitments: `check_distinct_commitments` before chain access (`t16`).
4. Wrong gate route: `GateMismatch` before verification (`t17`, `threshold_escalation_after_a_policy_change_is_refused`).
5. Subject-bound reuse: same subject may repeat, other subject refused for 24 h (`server.rs` tests).
6. Covenant Borsh: confirmed against upstream source (§4).
7. Remote node is an assertion: confirmed; enforced by policy (§4).

---

## 6. Verified fixes

| ID | Files | Reproduced before fix | Passes after fix |
|---|---|---|---|
| A-01 | `crates/ghost-gate-ggbp1/src/server.rs` | FAIL (§7.2) | pass |
| A-02 | `crates/ghost-gate-ggbp1/src/server.rs`, `Cargo.toml` (dev `test-util`) | FAIL (§7.2) | pass |
| A-03 | `crates/ghost-gate-ggbp1/src/chain.rs`, `crates/ghost-gate-minotari/src/ggbp1_chain_view.rs` | FAIL (§7.2) | pass |
| A-04 | `crates/ghost-gate-ggbp1/src/challenge.rs`, `crates/ghost-gate-bridge/src/server.rs` | by construction (no pre-fix branch existed) | §7.3 bridge row |
| A-05 | `crates/ghost-gate-ggbp1/src/chain.rs` | FAIL ×3 (§7.2) | pass |
| A-06 | `crates/ghost-gate-ggbp1/src/chain.rs` | FAIL (§7.2) | pass |
| A-07 | `crates/ghost-gate-minotari/src/ggbp1_chain_view.rs` | review only | compile check §7 |
| M6 gap | `crates/ghost-gate-ggbp1/src/v3.rs` (tests only) | mutation survived | mutation killed |

No fix widens a verdict: every change either refuses earlier, bounds time, narrows a trusted
label, or reclassifies a refusal into another refusal. `authorized` remains the literal `false`.

---

## 7. Tests executed

All runs: native Windows, `cargo test -p <crate> -j1 --offline` (single job: the host had
~0.5 GB free RAM; heavy concurrent Rust builds have previously exhausted memory). No network.

### 7.1 Baseline (before any change, `ae26c80`)

| Suite | Result |
|---|---|
| `ghost-gate-ggbp1` lib unit | 4 passed |
| `tests/adversarial.rs` | 21 passed |
| `tests/chain.rs` | 13 passed |
| `tests/crypto.rs` | 11 passed |
| `tests/server.rs` | 14 passed |

A green baseline did not reveal any of A-01…A-06 or the M6 gap below.

### 7.2 Reproduction — fixes reverted, new tests in place

Fix bodies were reverted in place (public names kept so the tests compile), then
`cargo test --test audit`: **7 failed, 7 passed** — exactly the finding-specific tests failed:

| Test | Pre-fix | Post-fix |
|---|---|---|
| `a01_expired_unanswered_challenges_do_not_exhaust_the_table` | **FAIL** (`ChallengeCapacity`) | pass |
| `a02_a_stalled_chain_view_is_bounded_and_reported_unavailable` | **FAIL** (no verdict within 4× deadline) | pass |
| `a04_only_literal_loopback_ip_endpoints_pass` | **FAIL** (userinfo/name forms read as loopback) | pass |
| `a03_a_proof_no_chain_observed_records_no_claim` | **FAIL** (`OutputClaimedByAnotherSubject`) | pass |
| `a03_unavailable_chain_evidence_records_no_claim` | **FAIL** (`OutputClaimedByAnotherSubject`) | pass |
| `no_evidence_state_records_a_claim_unless_a_chain_observed_the_outputs` | **FAIL** | pass |
| `a05_a_block_arriving_mid_check_is_stale_not_an_output_mismatch` | **FAIL** (`OUTPUT_MISMATCH`) | pass |
| `a01_an_evicted_expired_challenge_still_cannot_be_redeemed` | pass | pass (non-regression) |
| `a03_observed_outputs_are_still_bound_to_their_subject` | pass | pass (non-regression) |
| `a05_contradictory_confirmations_on_a_still_tip_remain_a_mismatch` | pass | pass (non-regression) |
| `threshold_escalation_after_a_policy_change_is_refused` | pass | pass |
| `a_fabricating_remote_node_cannot_reach_chain_state_verified` | pass | pass |
| `an_output_mined_above_the_reported_tip_is_refused` | pass | pass |
| `an_output_maturing_above_the_tip_is_immature` | pass | pass |

(Test ids `a03_*`/`a04_*` predate the final numbering in §5: `a04_*` ↔ A-03, `a03_*` ↔ A-05,
`a05_*` ↔ A-06.)

### 7.3 After fixes

| Suite | Result |
|---|---|
| `ghost-gate-ggbp1` lib unit (incl. `origin_hash` vector, 2 new `v3::audit_tests`) | 7 passed |
| `tests/adversarial.rs` | 21 passed |
| `tests/audit.rs` (new) | 14 passed |
| `tests/chain.rs` | 13 passed |
| `tests/crypto.rs` | 11 passed |
| `tests/server.rs` | 14 passed |
| `ghost-gate-bridge` lib, filter `ggbp1` (incl. new relay/own/no-origin cases) | 3 passed |
| `ghost-gate-bridge` lib, full | 216 passed |
| `ghost-gate-minotari --features experimental-ggbp1 --lib` | `cargo check` clean. Unit tests **blocked**: the test build pulls the full `minotari_node` dev-dependency, which previously exhausted WSL memory; the loopback logic it uses is tested in `ghost-gate-ggbp1` (`a04_*`) |
| Live `ggbp1_chain_view_live.rs` (7 `#[ignore]` tests vs public node) | **not run** — the brief forbids depending on live queries for automated tests; previous run 07b4b00: 7/7 |

### 7.4 Mutation testing of critical checks

Each check was disabled in source, the named test run, and the source restored.

| Mutation | Test | Result |
|---|---|---|
| M1 first clause of gate binding (`gate_id`) disabled | `t17` | survived — the configuration-version clause (a hash over the gate id) still refuses: defence in depth, not a gap |
| M1b whole gate/config/threshold binding disabled | `t17` | **killed** |
| M2 distinct-commitment check | `t16` | **killed** |
| M3 evidence-source == policy source | `cryptographic_validity_alone_never_becomes_chain_state_verified` | **killed** |
| M4 unspent check | `t02` | **killed** |
| M5 best-chain header for the mined block | `t05` | **killed** |
| M6 aggregate-commitment equality (`v3.rs:404`) | `crypto::aggregate_preserving_*` | **survived — test gap** |
| M6b same mutation | new `v3::audit_tests::*` (2 tests) | **killed** |
| M7 expired-challenge refusal | `an_expired_challenge_is_refused` | **killed** |

**M6 is the most important result of this section.** BP+ is verified against the prover's
*claimed* `aggregate_commitment`; the only link to the listed outputs is the equality with the
recomputed sum. No existing test isolated that check (the existing rewrite test is stopped
earlier by authority signatures). Without it, a holder of 1 µtXTM passes any threshold by attaching
a fresh commitment it can open at the threshold. The code is correct today; the new tests
`a_detached_aggregate_commitment_cannot_lift_a_tiny_holding_over_the_threshold` and
`a_detached_aggregate_survives_the_wire_and_is_still_refused` now pin it.

### 7.5 Not tested / blocked

* No real wallet proof, no live chain query, no deployment test (by instruction).
* No authorization path exists to test; none was tested.
* Phase-5 items covered only by pre-existing tests: wrong genesis (`t04`, `t18`), fork (`t05`),
  stale node (`t09`), malformed node answers (`t11`), conflicting providers (`t12`), replay (`t14`),
  spent after proof (`t15`), unknown covenant (`chain.rs`), oversized payload (`server.rs`),
  concurrent submissions (`t20`). Canonical identity covenant `[0x01,0x20]`: adapter unit tests
  (`ggbp1_chain_view.rs`) plus upstream source confirmation (§4).

---

## 8. Remaining trust assumptions

1. **The base node tells the truth** about existence, spend status, best chain, depth, maturity and
   tip. A compromised or coerced `grpc.esmeralda.tari.com` (or anyone on its TLS path with a CA
   compromise) can make invented outputs look unspent and old enough.
2. **TLS + CA roots** authenticate the *hostname*, not the chain.
3. **The wallet enforces origin binding** and shows the user the origin, gate and threshold.
4. **The bridge host and its clock** (expiry, tip-age).
5. **Point-in-time**: a verdict says nothing about the next block.
6. **One subject key = one person** is not established; the subject key is wallet-chosen.

---

## 9. Safe authorization architecture (Phase 4)

Nothing below is implemented; admissions remain disabled.

**Which evidence may qualify.** Only `CHAIN_STATE_VERIFIED` from a *trusted-by-construction*
source (operator's own self-validating node or a future authenticated light verifier, §10).
`CHAIN_STATE_REPORTED_UNTRUSTED` must never qualify under that policy. If a "provider-trusted"
mode is ever offered it must be a *separate, named policy* with its own gate flag, its own state
name, visible to members and admins, never silently mapped onto VERIFIED, and with the controls
below plus: two independently operated providers that must agree (`Ggbp1CrossCheckedChainView`
— veto only), hard caps on value at risk, and a kill switch.

**Binding.** Session = (Telegram user id, gate id, configuration version, subject key, set of
output commitments, evidence tip hash, expiry). The Telegram user id must be bound *into the
challenge* (today `subject_id` is 16 random bytes not tied to any account), the challenge must be
issued only to an authenticated Telegram session, and the verdict must be redeemable once, by that
session, within seconds.

**Output reuse.** Claims keyed by commitment must be (a) persistent (today in memory; a restart
frees every output), (b) bound to the Telegram account, not only the wallet subject key — one
wallet currently can serve unlimited accounts, because "same subject" is allowed to re-prove, and
(c) global across gates of one community.

**Borrowed / temporary coins.** A proof shows holding at one instant. Required: minimum output
age (e.g. mined ≥ N blocks *before* the challenge), periodic revalidation (`revalidate` already
exists) at least every few hours and on every privileged action, and revocation within one
revalidation interval when an output is spent, reorganized, or claimed by another account.

**Revocation / replay.** Logout or membership revocation must delete the session and the claim's
account binding; a new admission needs a new challenge. Single-use nonces already prevent replay
of the proof itself.

**Outages / contradictions.** Unavailable, stale or inconsistent evidence must *fail closed for
new admission* and must not revoke an existing member on the first failure (grace window, then
revoke) — otherwise a node outage becomes a mass-kick.

**Freshness.** Tip age ≤ 10 min and depth ≥ 5 are reasonable for Esmeralda; the deadline (A-02)
bounds latency; a verdict older than its tip by more than one block interval should not be issued
into a session.

---

## 10. Feasibility of a lightweight authenticated verifier (Phase 6)

Verified in `tari_core-6.0.1-pre.2`:

* `header.output_mr` is the root of a Jellyfish Merkle tree over the **current UTXO set**:
  `output_mr = FixedHash::from(output_smt_root)` (`blockchain_database.rs:2519`), key =
  `KeyHash(commitment)`, value = `output.smt_hash(mined_height)` (`:1921`, `:2204`). Spend status
  is literally `smt.get(commitment).is_none()` (`:1356`).
* No base-node gRPC method (full list in `base_node.proto`, 6.0.1-pre.2) nor wallet sync RPC
  (`base_node/rpc/service.rs`) returns a JMT proof. The only proof generator exposed is the burn-
  output MMR proof against `block_output_mr` (`blockchain_database.rs:2276`), which proves
  *mining*, not *current unspent membership*. A web search of the Tari repository found no newer
  output-membership RPC either.

**What a light verifier needs.**

1. **Authenticated headers.** A header chain from a pinned checkpoint, with each header's PoW
   checked (SHA3x cheap; RandomX needs the RandomX library — ~256 MB light cache per seed epoch,
   milliseconds per hash — and merge-mined Monero headers need the merge-mining proof), target
   difficulty recomputed per algorithm, and the heaviest accumulated difficulty selected. Headers
   can come from any untrusted source because they self-authenticate.
2. **A membership proof RPC** (missing): `GetUtxoMembershipProof(commitment) → {header_hash,
   output, mined_height, jmt_proof}` at the node's tip version, where `jmt_proof` is
   `JellyfishMerkleTree::get_with_proof(KeyHash(commitment), version)`. The verifier recomputes
   `smt_hash(output, mined_height)`, checks the proof against `output_mr` of a header it has
   authenticated in (1) at sufficient depth, and that the header is within N blocks of its own
   authenticated tip. Non-membership (spent) proofs come for free from the same API.
3. **Freshness against withholding.** A single provider can serve an old-but-valid header and an
   old proof. The verifier must require its authenticated tip be no older than ~10 min of wall
   clock (timestamps are consensus-bounded) and should poll ≥2 header sources.

**Assessment.** Feasible without running a full node, but not with today's RPCs: it needs one
upstream RPC (small: the JMT and its proof type already exist in `tari_core`) plus a header-PoW
verifier, which is the larger piece of work (RandomX + merge-mining). Upstreaming
`GetUtxoMembershipProof` is a worthwhile Tari contribution: wallets, bridges and explorers all
need verifiable UTXO state, and it adds no consensus change. Until both exist, the only route to
genuinely authenticated state is an operator-run self-validating node.

---

## 11. Critical blockers before real Telegram access

1. No authenticated chain source exists in deployment (no operator node, no light verifier).
2. Telegram account ↔ challenge ↔ subject ↔ session binding does not exist.
3. Output claims are in-memory, wallet-keyed, and lost on restart.
4. No revalidation / revocation loop; no minimum output age (borrowed coins).
5. No per-client rate limiting on challenge issuance (A-01 residual) and a single-threaded bridge.
6. Trusted-source label is a view self-label, not a sealed server property (§4 residual).
7. Wallet-side origin enforcement not independently verified for Tari Universe.
8. External review of the vendored GGBP-1 v3 cryptography (BP+ minimum-value use and transcript)
   by a second cryptographer.

---

## 12. Prioritized roadmap

1. (P0) Keep the Lab non-authorizing; deploy these fixes to staging after review.
2. (P0) Edge rate limit on `/ggbp1/challenge` and `/ggbp1/verify` per IP.
3. (P1) Sealed trusted-source type; remove `new_for_tests` / synthetic policies from non-test builds.
4. (P1) Telegram-bound challenge issuance; persistent account-bound claims; minimum output age.
5. (P1) Revalidation scheduler using `Ggbp1ChainChecker::revalidate`; grace-window revocation.
6. (P2) Propose `GetUtxoMembershipProof` upstream (§10); prototype header-PoW light client.
7. (P2) Until then, if production is required sooner: an operator-run Esmeralda/mainnet node on
   the bridge host (loopback literal, pinned), cross-checked against an independent provider.
8. (P3) Report the dropped-error bug in `fetch_matching_utxos` / `search_utxos` upstream.

---

## 13. Git commits and deployment status

One commit on `staging/non-authorizing-labs`, on top of `ae26c80`, containing the fixes above,
`crates/ghost-gate-ggbp1/tests/audit.rs`, the `v3::audit_tests` module, and this report. Pushed to
`origin/staging/non-authorizing-labs` only; no force-push, nothing merged to `main`.

Deployment: **not deployed.** No service was restarted; the hosted staging GGBP-1 service still
runs binary `a1dcf6db…` from `ae26c80` and remains available. Production Ghost Gate, Telegram,
Private Ballot, Cloudflare tunnels and the mainnet Lab were not touched.

---

## 14. GO / NO-GO

| Use | Determination |
|---|---|
| Non-authorizing GGBP-1 Lab on staging | **GO** (with these fixes) |
| Treating `CHAIN_STATE_REPORTED_UNTRUSTED` as access | **NO-GO** — never |
| Production L1 token gating / Telegram admission | **NO-GO** until every item in §11 is closed |

The real Tari Universe test of 2026-12-06 demonstrates a working, interoperable, non-authorizing
cryptographic proof pipeline plus a remotely *reported* chain state. It does not demonstrate
authenticated chain state, and no authorization path was exercised by this audit.
