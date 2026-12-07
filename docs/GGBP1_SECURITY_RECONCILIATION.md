# GGBP-1 Security Audit — Reconciliation Report

Date: 2026-12-07 · Branch: `staging/non-authorizing-labs` · Base commit: `117ed61`
Deployed staging binary (unchanged): `e4b1af28fd849a418ad0a10beeae60bfe8ad982287d0033aa9455ff6ae362af5`

This report reconciles contradictions between the independent audit
(`docs/GGBP1_INDEPENDENT_SECURITY_AUDIT.md`) and an earlier deployment report, with independently
reproduced evidence, and corrects several claims in that deployment report. No production system was
touched; no real wallet was used; no new binary was built for deployment.

## 1. Mutation results (independently reproduced at 117ed61)

All runs: WSL, `cargo test -p ghost-gate-ggbp1 -j1 --offline`, single job. Each mutation is applied
to source, the named target is run, and the source is restored byte-for-byte (verified against HEAD
with `git hash-object`).

| Mutation | Check disabled | Target | Result |
|---|---|---|---|
| M1 gate-id clause only | `entry.challenge.gate_id != gate.gate_id` | full 80-test suite | **SURVIVED** — no isolating test existed |
| M1 gate-id clause only | same | new isolating test | **KILLED** (1 failed, 1 passed) |
| M1 threshold clause only | `… threshold_micro_xtm != gate.threshold_micro_xtm` | new isolating test | **KILLED** (1 failed, 1 passed) |
| M1b whole gate binding | all three clauses (`false && ( … )`) | audit binary | **KILLED** — 13 passed, 3 failed |
| M6 aggregate-commitment equality | `aggregate_commitment != proof.aggregate_commitment` (`v3.rs:404`) | `v3::audit_tests` | **KILLED** — 0 passed, 2 failed |

M2–M5 and M7 were killed in the audit's §7.4 and were not re-run here.

**Why M1 gate-id "survived" the full suite.** Every pre-existing test that reaches `GateMismatch`
changes the gate id together with the configuration version (a cross-gate proof), or raises the
threshold through `binding_for`, which recomputes the version — so the configuration-version clause
(a SHA-256 over gate id + threshold + network) fires first and masks the gate-id and threshold
clauses. This is the audit's own M1 observation. It is defense-in-depth, not an exploitable path:
gates are registered only by the operator, and the deployed bridge always derives the version from
the gate id and threshold, so a binding with a mismatched gate id but a matching version is never
produced in deployment.

**Why the earlier M6 "survived".** It was run against `crypto::aggregate_preserving_*`, which the
audit (§7.4) already states cannot isolate the check (it is stopped earlier by the authority
signatures). The checks that isolate it are the two `v3::audit_tests`, which **kill** the mutation.
**There is no surviving security-critical mutation.**

## 2. New regression tests (`crates/ghost-gate-ggbp1/tests/audit.rs`)

- `the_gate_id_binding_is_enforced_independently_of_version_and_threshold` — holds configuration
  version and threshold at the issued gate's values and varies only the gate id; **kills** the
  gate-id-only mutation while the threshold clause stays enforced.
- `the_threshold_binding_is_enforced_independently_of_gate_id_and_version` — holds gate id and
  configuration version constant and varies only the threshold; **kills** the threshold-only
  mutation while the gate-id clause stays enforced.

Each was verified both ways: removing the matching clause fails exactly the matching test, and the
other test keeps passing (the mutation is surgical).

## 3. Test count

- Baseline at 117ed61, unmutated: **80/80** across 6 binaries — lib 7, adversarial 21, audit 14,
  chain 13, crypto 11, server 14; 0 ignored, 0 filtered, 0 doc-tests. Matches the audit's §7.3
  table exactly. No `#[ignore]` tests; nothing skipped or filtered.
- The "85 tests" figure does not appear in the audit document; its tables total 80. The earlier
  deployment report's 80 was correct.
- **Final count after adding the two isolating tests: 82/82** — lib 7, adversarial 21, audit **16**,
  chain 13, crypto 11, server 14; 0 failed, 0 ignored, 0 filtered. Confirmed by a full-suite rerun.

## 4. A-01 … A-06 evidence matrix

Legend: **source** = a dedicated regression test exists and passes in the suite; **deployment** =
exercised against the live staging bridge; **not tested** = neither, with the reason.

| ID | Issue | Fix (file) | Dedicated test(s) | Source | Deployment |
|---|---|---|---|---|---|
| A-01 | Expired, unanswered challenges never evicted → challenge-table exhaustion (DoS) | `server.rs` evicts Active + expired | `a01_expired_unanswered_challenges_do_not_exhaust_the_table`, `a01_an_evicted_expired_challenge_still_cannot_be_redeemed` | PASS | **TESTED** — 64 requests → 65th `429` "too many outstanding GGBP-1 challenges"; after 35 s expiry, issuance recovers → `200` |
| A-02 | No overall deadline on chain-evidence collection under the single bridge mutex | `server.rs` 30 s `GGBP1_CHAIN_CHECK_DEADLINE` around `checked_outputs` | `a02_a_stalled_chain_view_is_bounded_and_reported_unavailable` (paused clock) | PASS | **NOT TESTED** — needs a stalled/hostile node; would disrupt live users |
| A-03 | Endpoint trust classification bypassable (userinfo/hostname loopback spoof; unsigned `Identify()`) | `chain.rs::endpoint_is_loopback_ip_literal` + adapter `detect_source` | `a04_only_literal_loopback_ip_endpoints_pass` (25 hostile forms) | PASS | **CONFIRMED by config + proof** — deployed adapter connects with pin `None` → source `untrusted_base_node_rpc`; live synthetic verdict shows `chainEvidence=untrusted_base_node_rpc`, `chainTrust="unauthenticated node assertion"`, never `CHAIN_STATE_VERIFIED` |
| A-04 | Caller-chosen origin hash (relay-page attack) | bridge `server.rs` pin / own-origin / refuse | bridge `ggbp1_test_routes_issue_challenges_and_never_grant`; `origin_hash_matches_the_lab_formula_and_the_staging_pin` | PASS | **TESTED** — arbitrary hash → 400, relay hash → 400, foreign `Origin` → 403, pinned → 200 |
| A-05 | Claim table consumable by fabricated/unobserved outputs | `chain.rs::may_record_output_claim` → only REPORTED_UNTRUSTED / VERIFIED record claims | `a03_a_proof_no_chain_observed_records_no_claim`, `a03_unavailable_chain_evidence_records_no_claim`, `no_evidence_state_records_a_claim_unless_a_chain_observed_the_outputs`, `a03_observed_outputs_are_still_bound_to_their_subject` | PASS | **PARTIAL** — live synthetic fabricated output returns `OUTPUT_NOT_FOUND` (an unobserved state that records no claim); full table-capacity exhaustion not exercised in deployment (needs real outputs or a node outage) |
| A-06 | Block landing mid-check misreported as `OUTPUT_MISMATCH` | `chain.rs` re-reads tip → `ChainChangedDuringVerification` (`CHAIN_EVIDENCE_STALE`) | `a05_a_block_arriving_mid_check_is_stale_not_an_output_mismatch`, `a05_contradictory_confirmations_on_a_still_tip_remain_a_mismatch` | PASS | **NOT TESTED** — needs a reorg / new block at a precise instant |

### Corrections to the earlier deployment report

- It paired A-02, A-03, A-05 and A-06 with unrelated health and routing checks. Those four are
  **source-tested**; that run did not exercise them. A-01 and A-04 are the findings with genuine
  live coverage, now joined by the A-03 classification (confirmed from the deployed config and a
  live synthetic proof) and the A-05 no-claim behavior for a fabricated output.
- It reported M1 and M6 as bare "SURVIVED" without the cause. M1 lacked an isolating test (now
  added); M6 was run against a test the audit already flags as blind (now run against the correct
  `v3::audit_tests`, which kill it).

## 5. Staging verification harness

`scripts/verify-ggbp1-staging.sh` (ASCII, LF, pinned by `.gitattributes`). Exit contract: **0** only
when every check ran and passed; **1** when any check failed; **2** when the suite did not run to the
end (missing tool, transport failure, interruption). Bounded and non-destructive; it never requests
a real-wallet proof.

- Base run: **29 passed, 0 failed, exit 0.**
- With `GGBP1_PROBE` (synthetic proof) and `RUN_CAPACITY=1` (A-01): **39 passed, 0 failed, exit 0.**

Assertions: health flags (`ggbp1_test_configured=true`, `xtm_configured=false`,
`registry_backed=false`, serves exactly `[ggbp1xtm]`); staging pin equals
`SHA-256("GGBP1/origin" ‖ origin)`; A-04 (arbitrary → 400, relay → 400, foreign Origin → 403,
TTL < 30 s → 400, pinned → 200, challenge `authorized=false` / `session=null` / 223-byte canonical);
routing and isolation (unknown gate → 404; credential, legacy-XTM, prove/transaction, Telegram and
hosted-verifier routes each either unexposed by the tunnel as an empty-body 404 or refused by the
bridge itself; no transfer route); the synthetic round trip (verdict `authorized=false`,
`session=null`, `cryptographyValid=true`, source `untrusted_base_node_rpc`, state `OUTPUT_NOT_FOUND`,
replay → 409); A-01 fill → 429 and recovery → 200; global invariants over every captured body (no
`"authorized":true`, no `CHAIN_STATE_VERIFIED`, no non-null session); production isolation
(`coordinator=true`, `verifier=false`).

The Cloudflare tunnel exposes only the Lab's own paths and returns an empty-body 404 for other
routes; over loopback the bridge independently refuses them (409/503/400). The harness accepts
either, so it neither relaxes the expectation nor mistakes the edge 404 for the bridge's own answer.

## 6. Newly confirmed vulnerabilities

None that grant access or yield a positive verdict for coins not held. One **test-coverage gap**
(now closed): the gate-id and threshold clauses of the submit-time gate binding had no isolating
tests. Both are real checks in the deployed binary, and neither is individually exploitable as
configured — gate registration is operator-only, and in deployment the configuration-version clause
independently covers the same mismatch. Not a runtime vulnerability.

## 7. Deployed security properties (live, `e4b1af28`)

Running image `/proc/<pid>/exe` = `e4b1af28…`; the unit loads only `ggbp1.env`; its process
environment contains no Telegram, bot, or authorization-DB variables; startup log reads
`UntrustedBaseNodeRpc; diagnostic`. `GG_LAB_PRIMARY_GATE=0`,
`GG_GGBP1_CHAIN_ENDPOINT=grpc.esmeralda.tari.com`. Confirmed live: `authorized=false` and
`session=null` in every response; `untrusted_base_node_rpc` never reaches `CHAIN_STATE_VERIFIED`; no
L2 fallback; no transaction route; no Telegram admission; production (`coordinator=true`,
`verifier=false`) untouched.

## 8. Dispositions

- **Staging binary:** no new binary required. Every fix under audit is already in `e4b1af28`
  (117ed61). The changes here are test-only (`audit.rs`), a verification script, this report, and a
  `.gitattributes` line — none changes the binary. **No redeploy, no service restart.**
- **Git:** test + harness + report changes committed to `staging/non-authorizing-labs` and pushed to
  `origin`. Nothing merged to `main`; no force-push.
- **Real-wallet pipeline (non-authorizing):** remains **qualified** for non-authorizing testing —
  cryptography sound, chain layer honestly labeled untrusted, `authorized=false` / `session=null`
  invariants hold in source and live.
- **Production GO / NO-GO:** **NO-GO** for production L1 token gating / Telegram admission (audit §11
  blockers unchanged). **GO** for the continued non-authorizing Lab.
