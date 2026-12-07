//! Regression tests from the December 2026 independent security audit
//! (`docs/GGBP1_INDEPENDENT_SECURITY_AUDIT.md`). Each test names the finding it pins.
//!
//! Everything is synthetic: deterministic keys, in-memory outputs, scripted chain views. No
//! wallet, network, or real proof request is involved.

mod support;

use std::sync::Arc;

use async_trait::async_trait;
use ghost_gate_ggbp1::{
    ESMERALDA_GENESIS_HASH, ESMERALDA_NETWORK, GGBP1_CHAIN_CHECK_DEADLINE, Ggbp1ChainChecker,
    Ggbp1ChainEvidenceState as State, Ggbp1ChainPolicy, Ggbp1ChainSnapshot, Ggbp1ChainView,
    Ggbp1ChainViewError, Ggbp1EvidenceSource, Ggbp1ObservedOutput, Ggbp1ServerError, Ggbp1TestServer,
    SyntheticStandardOutput, endpoint_is_loopback_ip_literal,
};
use support::*;

const OPERATOR: Ggbp1EvidenceSource = Ggbp1EvidenceSource::OperatorPinnedAuthenticatedBaseNode;

// ─── A-01: expired, never-answered challenges exhausted the challenge table ─────────────────

/// Before the fix, `issue_challenge` evicted only redeemed challenges. 64 challenges that were
/// issued and never answered stayed forever, so every later caller got `ChallengeCapacity`
/// until the process restarted: an unauthenticated, permanent denial of service.
#[tokio::test]
async fn a01_expired_unanswered_challenges_do_not_exhaust_the_table() {
    let server = Ggbp1TestServer::new_without_chain(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH);
    let mut rng = rand::rng();
    let mut filled = 0;
    while server.issue_challenge(request(), NOW, &mut rng).await.is_ok() {
        filled += 1;
        assert!(filled <= 1024, "the challenge table must be bounded");
    }
    // The table is full now; that is the intended bound while the challenges are live.
    assert!(matches!(
        server.issue_challenge(request(), NOW, &mut rng).await.unwrap_err(),
        Ggbp1ServerError::ChallengeCapacity
    ));
    // Every one of them expired unanswered. A new caller must be served.
    let later = NOW + 60 + 1;
    let issued = server.issue_challenge(request(), later, &mut rng).await.expect("expired entries are evicted");
    let verdict = server
        .submit_response(&proof_response(issued.challenge), &binding(), later + 1)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, State::CryptographyValidChainUnverified);
    assert!(!verdict.authorized);
}

/// Evicting expired challenges must not reopen single use: an expired challenge's response is
/// still refused, whether the entry is still present or already evicted.
#[tokio::test]
async fn a01_an_evicted_expired_challenge_still_cannot_be_redeemed() {
    let server = Ggbp1TestServer::new_without_chain(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH);
    let mut rng = rand::rng();
    let stale = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let stale_response = proof_response(stale.challenge);
    // A later issue evicts it.
    server.issue_challenge(request(), NOW + 120, &mut rng).await.unwrap();
    let error = server.submit_response(&stale_response, &binding(), NOW + 121).await.unwrap_err();
    assert!(matches!(error, Ggbp1ServerError::ChallengeNotFound | Ggbp1ServerError::ChallengeExpired));
}

// ─── A-02: chain-evidence collection had no overall deadline ─────────────────────────────────

/// A chain view that answers the tip and then never answers an output lookup: a stalled or
/// hostile remote node trickling a stream just inside each per-call timeout.
struct StallingChain;

#[async_trait]
impl Ggbp1ChainView for StallingChain {
    async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError> {
        Ok(snapshot(Ggbp1EvidenceSource::UntrustedBaseNodeRpc))
    }
    async fn output(&self, _: &SyntheticStandardOutput) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError> {
        std::future::pending().await
    }
    async fn header_hash_at(&self, height: u64) -> Result<Option<[u8; 32]>, Ggbp1ChainViewError> {
        Ok(match height {
            TIP_HEIGHT => Some(TIP_HASH),
            MINED_HEIGHT => Some(MINED_BLOCK),
            _ => None,
        })
    }
}

/// Before the fix, `submit_response` awaited the chain view with no overall bound. The bridge
/// handles one request at a time under one lock, so a stalled node stalled every route.
#[tokio::test(start_paused = true)]
async fn a02_a_stalled_chain_view_is_bounded_and_reported_unavailable() {
    let server = Ggbp1TestServer::new_diagnostic(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, Arc::new(StallingChain));
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge);
    let guard = GGBP1_CHAIN_CHECK_DEADLINE * 4;
    let verdict = tokio::time::timeout(guard, server.submit_response(&response, &binding(), NOW + 1))
        .await
        .expect("chain evidence collection must finish within its deadline")
        .unwrap();
    assert_eq!(verdict.evidence_state, State::ChainEvidenceUnavailable);
    assert!(verdict.chain.is_none());
    assert!(!verdict.authorized);
    assert!(GGBP1_CHAIN_CHECK_DEADLINE <= std::time::Duration::from_secs(60));
}

// ─── A-03: unobserved (possibly fabricated) outputs consumed the bounded claim table ─────────

/// Before the fix, a no-chain verdict recorded a claim. Its outputs are whatever the prover
/// invented, so a few hundred invented proofs filled the 4096-entry table for 24 hours and every
/// genuine proof after that failed with `ClaimCapacity`. Observable here as: an unobserved
/// proof bound its invented outputs to its subject and refused a different subject.
#[tokio::test]
async fn a03_a_proof_no_chain_observed_records_no_claim() {
    let server = Ggbp1TestServer::new_without_chain(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH);
    let mut rng = rand::rng();
    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    server.submit_response(&proof_response(first.challenge), &binding(), NOW + 1).await.unwrap();
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let second = server.issue_challenge(other, NOW + 2, &mut rng).await.unwrap();
    let response = response_for(second.challenge, &other_subject_secret(), &outputs());
    let verdict = server.submit_response(&response, &binding(), NOW + 3).await.unwrap();
    assert_eq!(verdict.evidence_state, State::CryptographyValidChainUnverified);
}

/// The same for a chain view that is down: unavailable evidence never reserves outputs.
#[tokio::test]
async fn a03_unavailable_chain_evidence_records_no_claim() {
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc);
    chain.edit(|script| script.failure = Some(Ggbp1ChainViewError::unavailable("node down")));
    let server = Ggbp1TestServer::new_diagnostic(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, chain.clone());
    let mut rng = rand::rng();
    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(first.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainEvidenceUnavailable);

    chain.edit(|script| script.failure = None);
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let second = server.issue_challenge(other, NOW + 2, &mut rng).await.unwrap();
    let response = response_for(second.challenge, &other_subject_secret(), &outputs());
    let verdict = server.submit_response(&response, &binding(), NOW + 3).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateReportedUntrusted);
}

/// The fix must keep the claim that matters: once a chain view observed the outputs, a second
/// subject is refused, under the diagnostic (remote RPC) policy as well as the trusted one.
#[tokio::test]
async fn a03_observed_outputs_are_still_bound_to_their_subject() {
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc);
    let server = Ggbp1TestServer::new_diagnostic(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, chain);
    let mut rng = rand::rng();
    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(first.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateReportedUntrusted);
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let second = server.issue_challenge(other, NOW + 2, &mut rng).await.unwrap();
    let response = response_for(second.challenge, &other_subject_secret(), &outputs());
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 3).await.unwrap_err(),
        Ggbp1ServerError::OutputClaimedByAnotherSubject
    ));
}

// ─── A-04: the loopback test behind OperatorPinnedAuthenticatedBaseNode ──────────────────────

/// Before the fix, the adapter's string check read `http://localhost:1@remote:443` as host
/// `localhost` (the transport connects to `remote`), and trusted any name ending `.localhost`,
/// which some resolvers send to DNS. Either let a remote node reach the only label that can
/// earn `CHAIN_STATE_VERIFIED`.
#[test]
fn a04_only_literal_loopback_ip_endpoints_pass() {
    for endpoint in [
        "http://127.0.0.1:18142",
        "http://127.0.0.1:18142/",
        "https://127.0.0.1",
        "HTTP://127.0.0.1:18142",
        "http://127.8.9.10:1",
        "http://[::1]:18142",
        "http://[::1]",
    ] {
        assert!(endpoint_is_loopback_ip_literal(endpoint), "{endpoint} should be loopback");
    }
    for endpoint in [
        // Remote hosts, including the public Esmeralda node.
        "https://grpc.esmeralda.tari.com",
        "https://grpc.esmeralda.tari.com:443",
        "http://8.8.8.8:18142",
        // Userinfo: the transport connects to the host after '@'.
        "http://localhost:18142@grpc.esmeralda.tari.com:443",
        "http://127.0.0.1:18142@grpc.esmeralda.tari.com",
        "http://127.0.0.1@8.8.8.8:443",
        // Names are resolved elsewhere, so they are never loopback here.
        "http://localhost:18142",
        "http://node.localhost:18142",
        "http://127.0.0.1.nip.io:18142",
        "http://localhost.:18142",
        // Lookalikes and smuggling.
        "http://[::ffff:127.0.0.1]:18142",
        "http://[::1%25eth0]:18142",
        "http://127.0.0.1:18142/path",
        "http://127.0.0.1:18142?x=@evil",
        "http://127.0.0.1:18142#@evil",
        "http://127.0.0.1\\@evil:80",
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:18142:1",
        "http://[::1",
        "grpc://127.0.0.1:18142",
        "127.0.0.1:18142",
        "",
    ] {
        assert!(!endpoint_is_loopback_ip_literal(endpoint), "{endpoint} must not be loopback");
    }
}

// ─── A-05: a block landing mid-check was reported as OUTPUT_MISMATCH ─────────────────────────

/// A chain that advances by one block after the first snapshot, honestly: the output lookup
/// already counts the new block.
struct AdvancingChain {
    snapshots: std::sync::Mutex<usize>,
}

impl AdvancingChain {
    fn tip(&self) -> (u64, [u8; 32]) {
        if *self.snapshots.lock().unwrap() > 1 { (TIP_HEIGHT + 1, [0x55; 32]) } else { (TIP_HEIGHT, TIP_HASH) }
    }
}

#[async_trait]
impl Ggbp1ChainView for AdvancingChain {
    async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError> {
        *self.snapshots.lock().unwrap() += 1;
        let (height, hash) = self.tip();
        Ok(Ggbp1ChainSnapshot { tip_height: height, tip_hash: hash, ..snapshot(OPERATOR) })
    }
    async fn output(&self, expected: &SyntheticStandardOutput) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError> {
        // The block arrived: the node now counts one more confirmation.
        *self.snapshots.lock().unwrap() += 1;
        let mut output = observed(expected);
        output.confirmations = TIP_HEIGHT + 1 - MINED_HEIGHT + 1;
        Ok(Some(output))
    }
    async fn header_hash_at(&self, height: u64) -> Result<Option<[u8; 32]>, Ggbp1ChainViewError> {
        let (tip_height, tip_hash) = self.tip();
        Ok(match height {
            MINED_HEIGHT => Some(MINED_BLOCK),
            TIP_HEIGHT if tip_height == TIP_HEIGHT => Some(tip_hash),
            TIP_HEIGHT => Some(TIP_HASH),
            h if h == tip_height => Some(tip_hash),
            _ => None,
        })
    }
}

#[tokio::test]
async fn a05_a_block_arriving_mid_check_is_stale_not_an_output_mismatch() {
    let checker = Ggbp1ChainChecker::new(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, Ggbp1ChainPolicy::esmeralda_authenticated_node());
    let view = AdvancingChain { snapshots: std::sync::Mutex::new(0) };
    let error = checker.checked_outputs(&view, &public_outputs(), NOW).await.unwrap_err();
    assert_eq!(error.evidence_state(), State::ChainEvidenceStale, "{error}");
}

/// Genuinely contradictory confirmations on an unchanged tip are still an output mismatch.
#[tokio::test]
async fn a05_contradictory_confirmations_on_a_still_tip_remain_a_mismatch() {
    let chain = ScriptedChain::honest(OPERATOR);
    chain.edit_output([1u8; 32], |output| output.confirmations += 7);
    let checker = Ggbp1ChainChecker::new(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, Ggbp1ChainPolicy::esmeralda_authenticated_node());
    let error = checker.checked_outputs(chain.as_ref(), &public_outputs(), NOW).await.unwrap_err();
    assert_eq!(error.evidence_state(), State::OutputMismatch, "{error}");
}

// ─── Phase 5 adversarial matrix additions ────────────────────────────────────────────────────

/// Threshold escalation: a proof for a lower threshold, submitted after the gate's threshold
/// was raised, is refused before any cryptography runs, and the challenge stays redeemable
/// only against its own policy.
#[tokio::test]
async fn threshold_escalation_after_a_policy_change_is_refused() {
    let server = authenticated_server(ScriptedChain::honest(OPERATOR));
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge);
    let raised = binding_for(GATE_ID, THRESHOLD * 10);
    assert!(matches!(
        server.submit_response(&response, &raised, NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::GateMismatch
    ));
    // The same threshold under a forged configuration version is refused too.
    let mut forged = binding();
    forged.gate_configuration_version ^= 1;
    assert!(matches!(
        server.submit_response(&response, &forged, NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::GateMismatch
    ));
    // And the honest binding still works: the refusals did not consume the challenge.
    let verdict = server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
    assert!(!verdict.authorized);
}

// ─── M1: the gate-id and threshold clauses of the gate binding, each in isolation ──────────
//
// The submit-time gate binding compares three fields (gate id, configuration version, threshold)
// in one `||` expression. Every existing test that reaches GateMismatch changes the gate id
// together with the version (a cross-gate proof via `binding_for`/`OTHER_GATE_ID`) or raises the
// threshold with `binding_for`, which recomputes the version — so the version clause fires first
// and masks the other two. Audit mutation M1 showed the gate-id clause alone had no isolating
// test. These two tests hold every binding field at the issued gate's value except the one under
// test, so exactly one clause can refuse the submission; deleting that clause makes the
// submission wrongly succeed. The refusal is checked before the challenge is reserved, so the
// honest binding afterwards still verifies.

/// Gate-id clause in isolation: same configuration version and threshold as the issued challenge,
/// a different gate id. Only the gate-id comparison can refuse it (audit M1).
#[tokio::test]
async fn the_gate_id_binding_is_enforced_independently_of_version_and_threshold() {
    let server = authenticated_server(ScriptedChain::honest(OPERATOR));
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge);
    let mismatched_gate = ghost_gate_ggbp1::Ggbp1GateBinding {
        gate_id: ghost_gate_ggbp1::gate_id_bytes(OTHER_GATE_ID),
        gate_configuration_version: ghost_gate_ggbp1::gate_configuration_version(
            GATE_ID,
            THRESHOLD,
            ESMERALDA_NETWORK,
        ),
        threshold_micro_xtm: THRESHOLD,
    };
    assert!(matches!(
        server.submit_response(&response, &mismatched_gate, NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::GateMismatch
    ));
    let verdict = server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
    assert!(!verdict.authorized);
}

/// Threshold clause in isolation: same gate id and configuration version as the issued challenge,
/// a raised threshold. `binding_for` would recompute the version from the threshold and trip the
/// version clause first; holding the version constant leaves only the threshold comparison able to
/// refuse it.
#[tokio::test]
async fn the_threshold_binding_is_enforced_independently_of_gate_id_and_version() {
    let server = authenticated_server(ScriptedChain::honest(OPERATOR));
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge);
    let raised_threshold = ghost_gate_ggbp1::Ggbp1GateBinding {
        gate_id: ghost_gate_ggbp1::gate_id_bytes(GATE_ID),
        gate_configuration_version: ghost_gate_ggbp1::gate_configuration_version(
            GATE_ID,
            THRESHOLD,
            ESMERALDA_NETWORK,
        ),
        threshold_micro_xtm: THRESHOLD * 2,
    };
    assert!(matches!(
        server.submit_response(&response, &raised_threshold, NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::GateMismatch
    ));
    let verdict = server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
    assert!(!verdict.authorized);
}

/// A malicious remote node that fabricates every answer (unspent, best chain, confirmed) about
/// outputs it was asked for still cannot lift an untrusted-source server above
/// CHAIN_STATE_REPORTED_UNTRUSTED, and a forged source label cannot be adopted by it either.
#[tokio::test]
async fn a_fabricating_remote_node_cannot_reach_chain_state_verified() {
    // Diagnostic server, node fabricates everything honestly-shaped: best state is reported-untrusted.
    let lying = ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc);
    let server = Ggbp1TestServer::new_diagnostic(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, lying);
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateReportedUntrusted);
    assert!(!verdict.authorized);

    // A view that labels itself operator-pinned is refused by the diagnostic policy...
    let forged_label = ScriptedChain::honest(OPERATOR);
    let server = Ggbp1TestServer::new_diagnostic(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, forged_label);
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainEvidenceUnavailable);

    // ...and an untrusted view is refused by the authenticated policy.
    let server = authenticated_server(ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc));
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainEvidenceUnavailable);
}

/// Inconsistent block heights from one node: the output's mined height is above the tip.
#[tokio::test]
async fn an_output_mined_above_the_reported_tip_is_refused() {
    let chain = ScriptedChain::honest(OPERATOR);
    chain.edit_output([1u8; 32], |output| {
        output.mined_height = TIP_HEIGHT + 3;
        output.confirmations = 0;
    });
    let server = authenticated_server(chain);
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::OutputMismatch);
}

/// An output whose maturity is above the tip is immature, whatever the node says about
/// confirmations.
#[tokio::test]
async fn an_output_maturing_above_the_tip_is_immature() {
    let chain = ScriptedChain::honest(OPERATOR);
    chain.edit_output([2u8; 32], |output| {
        output.maturity_height = TIP_HEIGHT + 10;
        output.effective_lock_height = Some(TIP_HEIGHT + 10);
    });
    let server = authenticated_server(chain);
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::OutputImmature);
}

/// Only the two states in which a chain view observed every output present and unspent may
/// bind those outputs to a subject.
#[test]
fn no_evidence_state_records_a_claim_unless_a_chain_observed_the_outputs() {
    for state in [
        State::CryptographyValidChainUnverified,
        State::ChainEvidenceUnavailable,
        State::ChainEvidenceInconsistent,
        State::ChainEvidenceStale,
        State::ChainBindingMismatch,
        State::OutputNotFound,
        State::OutputSpent,
        State::OutputImmature,
        State::OutputMismatch,
        State::OutputUnsupported,
    ] {
        assert!(!state.may_record_output_claim(), "{}", state.as_str());
    }
    assert!(State::ChainStateReportedUntrusted.may_record_output_claim());
    assert!(State::ChainStateVerified.may_record_output_claim());
}
