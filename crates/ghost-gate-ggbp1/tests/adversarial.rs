//! The adversarial cases for authenticated Esmeralda L1 chain verification, one test (or a
//! small group) per case, numbered as in the verification brief.
//!
//! Every server here uses the production-shaped policy (`esmeralda_authenticated_node`: five
//! confirmations, a ten-minute tip-age bound, an operator-pinned node required) over a scripted
//! chain view, so each case exercises the exact rules a deployed verifier applies. A scripted
//! view labelled `OperatorPinnedAuthenticatedBaseNode` stands in for a real node: these tests pin
//! the decisions, not the transport. Nothing here reaches a wallet or a network.

mod support;

use std::sync::Arc;

use ghost_gate_ggbp1::{
    ESMERALDA_GENESIS_HASH, ESMERALDA_NETWORK, GGBP1_OUTPUT_CLAIM_TTL_SECONDS, Ggbp1ChainChecker,
    Ggbp1ChainError, Ggbp1ChainEvidenceState as State, Ggbp1ChainPolicy, Ggbp1ChainView,
    Ggbp1ChainViewError, Ggbp1CrossCheckedChainView, Ggbp1EvidenceSource, Ggbp1ServerError,
    Ggbp1TestServer, Ggbp1TestVerdict, MAINNET_NETWORK, SyntheticOutputWitness, SyntheticSubjectWitness,
    check_distinct_commitments, prove_synthetic, verify_synthetic,
};
use support::*;
use tari_crypto::ristretto::RistrettoSecretKey;

const OPERATOR: Ggbp1EvidenceSource = Ggbp1EvidenceSource::OperatorPinnedAuthenticatedBaseNode;

fn operator_chain() -> Arc<ScriptedChain> {
    ScriptedChain::honest(OPERATOR)
}

fn checker() -> Ggbp1ChainChecker {
    Ggbp1ChainChecker::new(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, Ggbp1ChainPolicy::esmeralda_authenticated_node())
}

/// Issues a fresh challenge for the default subject and gate, proves it with the default
/// outputs, and submits it at `at + 1`.
async fn prove_once(server: &Ggbp1TestServer, at: u64) -> Result<Ggbp1TestVerdict, Ggbp1ServerError> {
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), at, &mut rng).await.unwrap();
    server.submit_response(&proof_response(issued.challenge), &binding(), at + 1).await
}

async fn state_after(server: &Ggbp1TestServer) -> State {
    let verdict = prove_once(server, NOW).await.unwrap();
    assert!(!verdict.authorized, "no evidence state is ever an authorization");
    assert!(verdict.cryptography_valid);
    verdict.evidence_state
}

// 1. Genuine existing unspent output.
#[tokio::test]
async fn t01_a_genuine_unspent_confirmed_output_is_chain_state_verified_and_still_not_authorized() {
    let server = authenticated_server(operator_chain());
    let verdict = prove_once(&server, NOW).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
    assert!(!verdict.authorized);
    assert_eq!(verdict.chain_source, Some(OPERATOR));
    assert_eq!(verdict.minimum_confirmations, Some(5));
    let evidence = verdict.chain.expect("evidence");
    assert_eq!(evidence.snapshot.network, ESMERALDA_NETWORK);
    assert_eq!(evidence.snapshot.genesis_hash, ESMERALDA_GENESIS_HASH);
    assert_eq!(evidence.outputs.len(), 2);
}

// 2. Spent output.
#[tokio::test]
async fn t02_a_spent_output_is_output_spent() {
    let chain = operator_chain();
    chain.edit_output([2u8; 32], |output| output.is_unspent = false);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputSpent);
}

// 3. Output that never existed.
#[tokio::test]
async fn t03_an_output_that_never_existed_is_output_not_found() {
    let chain = operator_chain();
    chain.edit(|script| {
        script.outputs.remove(&[1u8; 32]);
    });
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputNotFound);
}

// 4. Wrong network or genesis.
#[tokio::test]
async fn t04_a_chain_view_on_another_network_or_genesis_is_a_binding_mismatch() {
    let chain = operator_chain();
    chain.edit(|script| script.snapshot.network = MAINNET_NETWORK);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::ChainBindingMismatch);

    let chain = operator_chain();
    chain.edit(|script| script.snapshot.genesis_hash = [0x5a; 32]);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::ChainBindingMismatch);
}

// 5. Output from a different fork.
#[tokio::test]
async fn t05_an_output_from_a_different_fork_is_refused() {
    // The view flags the output as off the best chain.
    let chain = operator_chain();
    chain.edit_output([1u8; 32], |output| output.is_in_best_chain = false);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputMismatch);

    // The view mislabels it, but its block is not the best-chain header at that height.
    let chain = operator_chain();
    chain.edit_output([1u8; 32], |output| output.mined_block_hash = [0x66; 32]);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputMismatch);

    // A view whose tip is not its own best-chain header at that height.
    let chain = operator_chain();
    chain.edit(|script| {
        script.headers.insert(TIP_HEIGHT, [0x67; 32]);
    });
    assert_eq!(state_after(&authenticated_server(chain)).await, State::ChainEvidenceStale);
}

// 6. Incorrect commitment.
#[tokio::test]
async fn t06_a_chain_output_with_a_different_commitment_is_output_mismatch() {
    let chain = operator_chain();
    let elsewhere = SyntheticOutputWitness::new([1u8; 32], 600_000, RistrettoSecretKey::from(77u64), RistrettoSecretKey::from(31u64));
    chain.edit_output([1u8; 32], |output| output.commitment = elsewhere.public.commitment.clone());
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputMismatch);

    let chain = operator_chain();
    let other_script = SyntheticOutputWitness::new([1u8; 32], 600_000, RistrettoSecretKey::from(21u64), RistrettoSecretKey::from(78u64));
    chain.edit_output([1u8; 32], |output| {
        output.script = other_script.public.script.clone();
        output.script_public_key = other_script.public.script_public_key.clone();
    });
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputMismatch);
}

// 7. Insufficient minimum holding.
#[tokio::test]
async fn t07_an_insufficient_holding_cannot_produce_a_verdict() {
    let server = authenticated_server(operator_chain());
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let only_one = vec![outputs().remove(0)]; // 600,000 < 1,000,000
    let subject = SyntheticSubjectWitness::new(subject_secret());
    assert!(matches!(
        prove_synthetic(&issued.challenge, &subject, &only_one),
        Err(ghost_gate_ggbp1::Ggbp1Error::BelowThreshold)
    ));

    // Lowering the threshold in the proved challenge does not match what was issued.
    let mut lowered = issued.challenge.clone();
    lowered.threshold_micro_xtm = 500_000;
    let response = response_for(lowered, &subject_secret(), &only_one);
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::ChallengeMismatch
    ));

    // Neither does flipping the threshold bytes of a valid response.
    let mut tampered = proof_response(issued.challenge.clone());
    tampered[7 + 137] ^= 0x01; // body offset 137 = challenge offset 143, threshold low byte
    assert!(server.submit_response(&tampered, &binding(), NOW + 1).await.is_err());

    // The honest, sufficient proof still verifies against the untouched challenge.
    let verdict = server
        .submit_response(&proof_response(issued.challenge), &binding(), NOW + 2)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
}

// 8. Immature or insufficiently confirmed output.
#[tokio::test]
async fn t08_immature_or_shallow_outputs_are_output_immature() {
    let chain = operator_chain();
    chain.edit(|script| {
        script.snapshot.tip_height = 103;
        script.snapshot.tip_hash = [0x31; 32];
        script.headers.remove(&TIP_HEIGHT);
        script.headers.insert(103, [0x31; 32]);
        for output in script.outputs.values_mut() {
            output.confirmations = 4;
        }
    });
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputImmature);

    let chain = operator_chain();
    chain.edit_output([1u8; 32], |output| {
        output.maturity_height = 1_000;
        output.effective_lock_height = Some(1_000);
    });
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputImmature);

    // A script lock above maturity counts too.
    let chain = operator_chain();
    chain.edit_output([2u8; 32], |output| output.effective_lock_height = Some(TIP_HEIGHT + 1));
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputImmature);
}

// 9. Stale chain tip.
#[tokio::test]
async fn t09_a_stale_or_future_tip_is_chain_evidence_stale() {
    let chain = operator_chain();
    chain.edit(|script| script.snapshot.tip_timestamp_unix_seconds = NOW - 11 * 60);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::ChainEvidenceStale);

    let chain = operator_chain();
    chain.edit(|script| script.snapshot.tip_timestamp_unix_seconds = NOW + 3_600);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::ChainEvidenceStale);
}

// 10. Node disconnected.
#[tokio::test]
async fn t10_a_disconnected_or_unsynced_node_is_chain_evidence_unavailable() {
    let chain = operator_chain();
    chain.edit(|script| script.failure = Some(Ggbp1ChainViewError::unavailable("connection refused")));
    let server = authenticated_server(chain);
    let verdict = prove_once(&server, NOW).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainEvidenceUnavailable);
    assert!(!verdict.authorized);
    assert!(verdict.chain.is_none());
    // The node's own error text never reaches a client.
    let reason = verdict.chain_refusal.unwrap().public_reason();
    assert_eq!(reason, "the chain view is unavailable");

    let chain = operator_chain();
    chain.edit(|script| script.snapshot.is_synced = false);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::ChainEvidenceUnavailable);
}

// 11. Malformed RPC response.
#[tokio::test]
async fn t11_malformed_or_contradictory_node_answers_fail_closed() {
    let chain = operator_chain();
    chain.edit(|script| script.failure = Some(Ggbp1ChainViewError::malformed("output hash did not recompute")));
    assert_eq!(state_after(&authenticated_server(chain)).await, State::ChainEvidenceUnavailable);

    let chain = operator_chain();
    chain.edit_output([1u8; 32], |output| output.confirmations = 50);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputMismatch);

    let chain = operator_chain();
    chain.edit_output([1u8; 32], |output| output.covenant_is_supported = None);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputUnsupported);

    let chain = operator_chain();
    chain.edit_output([1u8; 32], |output| output.effective_lock_height = None);
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputUnsupported);

    let chain = operator_chain();
    chain.edit_output([1u8; 32], |output| output.effective_lock_height = Some(MINED_HEIGHT - 1));
    assert_eq!(state_after(&authenticated_server(chain)).await, State::OutputMismatch);
}

// 12. Inconsistent responses from different nodes.
#[tokio::test]
async fn t12_independent_sources_can_only_veto() {
    let cross = |secondary: Arc<ScriptedChain>| -> Arc<dyn Ggbp1ChainView> {
        Arc::new(Ggbp1CrossCheckedChainView::new(operator_chain(), vec![secondary], 2))
    };
    let server_over = |view: Arc<dyn Ggbp1ChainView>| {
        Ggbp1TestServer::new_authenticated(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, view)
    };

    // Agreement: provenance is the primary's; the secondary's own label does not matter.
    let agreeing = ScriptedChain::honest(Ggbp1EvidenceSource::ThirdPartyServiceAssertion);
    assert_eq!(state_after(&server_over(cross(agreeing))).await, State::ChainStateVerified);

    // The secondary says spent.
    let spent = ScriptedChain::honest(Ggbp1EvidenceSource::ThirdPartyServiceAssertion);
    spent.edit_output([1u8; 32], |output| output.is_unspent = false);
    assert_eq!(state_after(&server_over(cross(spent))).await, State::ChainEvidenceInconsistent);

    // The secondary is on a different best chain at the common height.
    let forked = ScriptedChain::honest(Ggbp1EvidenceSource::ThirdPartyServiceAssertion);
    forked.edit(|script| {
        script.snapshot.tip_hash = [0x44; 32];
        script.headers.insert(TIP_HEIGHT, [0x44; 32]);
    });
    assert_eq!(state_after(&server_over(cross(forked))).await, State::ChainEvidenceInconsistent);

    // The secondary does not know the output.
    let missing = ScriptedChain::empty(Ggbp1EvidenceSource::ThirdPartyServiceAssertion);
    assert_eq!(state_after(&server_over(cross(missing))).await, State::ChainEvidenceInconsistent);

    // The secondary is far behind.
    let lagging = ScriptedChain::honest(Ggbp1EvidenceSource::ThirdPartyServiceAssertion);
    lagging.edit(|script| script.snapshot.tip_height = TIP_HEIGHT - 10);
    assert_eq!(state_after(&server_over(cross(lagging))).await, State::ChainEvidenceInconsistent);

    // The secondary is down: no silent pass on the primary alone.
    let down = ScriptedChain::honest(Ggbp1EvidenceSource::ThirdPartyServiceAssertion);
    down.edit(|script| script.failure = Some(Ggbp1ChainViewError::unavailable("timeout")));
    assert_eq!(state_after(&server_over(cross(down))).await, State::ChainEvidenceUnavailable);
}

/// Shared set-up for the after-the-fact cases: a verified verdict, its chain, and a checker.
async fn verified() -> (Arc<ScriptedChain>, Ggbp1TestVerdict) {
    let chain = operator_chain();
    let server = authenticated_server(chain.clone());
    let verdict = prove_once(&server, NOW).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
    (chain, verdict)
}

// 13. Reorganization after verification.
#[tokio::test]
async fn t13_a_reorganization_after_verification_is_detected_on_revalidation() {
    // An unchanged chain revalidates (and moves forward).
    let (chain, verdict) = verified().await;
    chain.advance(2);
    let prior = verdict.chain.unwrap();
    let again = checker().revalidate(chain.as_ref(), &public_outputs(), &prior, NOW + 2).await.unwrap();
    assert_eq!(again.snapshot.tip_height, TIP_HEIGHT + 2);

    // The verified tip was replaced by a competing block.
    let (chain, verdict) = verified().await;
    chain.edit(|script| {
        script.headers.insert(TIP_HEIGHT, [0x55; 32]);
        script.snapshot.tip_hash = [0x55; 32];
    });
    let error = checker()
        .revalidate(chain.as_ref(), &public_outputs(), &verdict.chain.unwrap(), NOW + 2)
        .await
        .unwrap_err();
    assert!(matches!(error, Ggbp1ChainError::ReorganizedSinceVerification));
    assert_eq!(error.evidence_state(), State::ChainEvidenceStale);

    // The tip went backwards.
    let (chain, verdict) = verified().await;
    chain.edit(|script| script.snapshot.tip_height = TIP_HEIGHT - 1);
    let error = checker()
        .revalidate(chain.as_ref(), &public_outputs(), &verdict.chain.unwrap(), NOW + 2)
        .await
        .unwrap_err();
    assert!(matches!(error, Ggbp1ChainError::TipRegressed));
    assert_eq!(error.evidence_state(), State::ChainEvidenceStale);
}

// 14. Replay of a previously valid proof.
#[tokio::test]
async fn t14_a_previously_valid_proof_cannot_be_replayed() {
    let server = authenticated_server(operator_chain());
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge);
    let verdict = server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 2).await.unwrap_err(),
        Ggbp1ServerError::ChallengeRedeemed
    ));
    // Another verifier instance never issued that challenge.
    let other = authenticated_server(operator_chain());
    assert!(matches!(
        other.submit_response(&response, &binding(), NOW + 2).await.unwrap_err(),
        Ggbp1ServerError::ChallengeNotFound
    ));
}

// 15. Output spent after an earlier successful check.
#[tokio::test]
async fn t15_an_output_spent_after_verification_fails_every_later_check() {
    let (chain, verdict) = verified().await;
    chain.edit_output([1u8; 32], |output| output.is_unspent = false);
    let error = checker()
        .revalidate(chain.as_ref(), &public_outputs(), &verdict.chain.unwrap(), NOW + 2)
        .await
        .unwrap_err();
    assert_eq!(error.evidence_state(), State::OutputSpent);

    // A fresh proof of the same outputs sees the spend; nothing carries over from the earlier pass.
    let server = authenticated_server(chain);
    assert_eq!(state_after(&server).await, State::OutputSpent);
}

// 16. Duplicate output identifiers and double counting.
#[tokio::test]
async fn t16_duplicate_outputs_cannot_be_double_counted() {
    let server = authenticated_server(operator_chain());
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let subject = SyntheticSubjectWitness::new(subject_secret());

    // One 600,000 output listed twice under two output hashes. Same mask and value, so the same
    // commitment: only 600,000 exists, but the aggregate claims 1,200,000.
    let twice = vec![
        SyntheticOutputWitness::new([1u8; 32], 600_000, RistrettoSecretKey::from(21u64), RistrettoSecretKey::from(31u64)),
        SyntheticOutputWitness::new([2u8; 32], 600_000, RistrettoSecretKey::from(21u64), RistrettoSecretKey::from(32u64)),
    ];
    assert_eq!(twice[0].public.commitment, twice[1].public.commitment);
    let proof = prove_synthetic(&issued.challenge, &subject, &twice).unwrap();
    // Empirically: the vendored cryptographic verifier alone accepts this.
    verify_synthetic(&issued.challenge, &proof).expect("the vendored verifier does not enforce commitment uniqueness");
    // Ghost Gate's server refuses it before any chain lookup, and the chain layer refuses it too.
    let response = response_for(issued.challenge.clone(), &subject_secret(), &twice);
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::DuplicateCommitment
    ));
    assert!(matches!(
        check_distinct_commitments(&proof.outputs),
        Err(Ggbp1ChainError::DuplicateCommitment)
    ));
    let error = checker()
        .checked_outputs(operator_chain().as_ref(), &proof.outputs, NOW + 1)
        .await
        .unwrap_err();
    assert_eq!(error.evidence_state(), State::OutputMismatch);

    // The same output hash twice is refused by the wire grammar itself.
    let mut repeated = proof_response(issued.challenge.clone());
    let first_hash = 7 + 217 + 1;
    let second_hash = first_hash + 32 + 32 + 33 + 32 + 64;
    let hash: [u8; 32] = repeated[first_hash..first_hash + 32].try_into().unwrap();
    repeated[second_hash..second_hash + 32].copy_from_slice(&hash);
    assert!(matches!(
        server.submit_response(&repeated, &binding(), NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::Proof(_)
    ));

    // Refusals before the chain step leave the challenge usable by an honest proof.
    let verdict = server
        .submit_response(&proof_response(issued.challenge), &binding(), NOW + 2)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
}

// 17. Cross-gate proof substitution.
#[tokio::test]
async fn t17_a_proof_for_one_gate_cannot_be_submitted_to_another() {
    let server = authenticated_server(operator_chain());
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge);
    assert!(matches!(
        server
            .submit_response(&response, &binding_for(OTHER_GATE_ID, THRESHOLD), NOW + 1)
            .await
            .unwrap_err(),
        Ggbp1ServerError::GateMismatch
    ));
    // The gate was reconfigured to a higher threshold after the challenge was issued.
    assert!(matches!(
        server
            .submit_response(&response, &binding_for(GATE_ID, THRESHOLD * 2), NOW + 1)
            .await
            .unwrap_err(),
        Ggbp1ServerError::GateMismatch
    ));
    // The refusals did not consume the challenge.
    let verdict = server.submit_response(&response, &binding(), NOW + 2).await.unwrap();
    assert_eq!(verdict.gate_id, ghost_gate_ggbp1::gate_id_bytes(GATE_ID));
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
}

// 18. Cross-network proof substitution.
#[tokio::test]
async fn t18_a_proof_bound_to_another_network_or_genesis_is_refused() {
    let server = authenticated_server(operator_chain());
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();

    let mut mainnet = issued.challenge.clone();
    mainnet.network = MAINNET_NETWORK;
    let response = response_for(mainnet, &subject_secret(), &outputs());
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::ChallengeMismatch
    ));

    let mut other_genesis = issued.challenge.clone();
    other_genesis.genesis_hash = [0x5a; 32];
    let response = response_for(other_genesis, &subject_secret(), &outputs());
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::ChallengeMismatch
    ));

    // The proof is bound to its challenge: re-labelling a valid response's network byte breaks it.
    let mut relabelled = proof_response(issued.challenge.clone());
    relabelled[7] = MAINNET_NETWORK;
    assert!(server.submit_response(&relabelled, &binding(), NOW + 1).await.is_err());

    let verdict = server
        .submit_response(&proof_response(issued.challenge), &binding(), NOW + 2)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, State::ChainStateVerified);
}

// 19. Fake wallet-reported balance.
#[tokio::test]
async fn t19_a_wallet_reported_balance_is_never_chain_evidence() {
    // A wallet that invents outputs (a phantom balance) can still produce valid arithmetic.
    let invented = vec![SyntheticOutputWitness::new(
        [9u8; 32],
        1_000_000_000_000,
        RistrettoSecretKey::from(91u64),
        RistrettoSecretKey::from(92u64),
    )];
    for (server, expected) in [
        (authenticated_server(operator_chain()), State::OutputNotFound),
        (
            Ggbp1TestServer::new_without_chain(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH),
            State::CryptographyValidChainUnverified,
        ),
    ] {
        let mut rng = rand::rng();
        let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
        let response = response_for(issued.challenge, &subject_secret(), &invented);
        let verdict = server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
        assert!(verdict.cryptography_valid);
        assert_eq!(verdict.evidence_state, expected);
        assert_ne!(verdict.evidence_state, State::ChainStateVerified);
        assert!(!verdict.authorized);
    }

    // A real output hash with an invented commitment (the phantom-balance shape) is a mismatch.
    let chain = operator_chain();
    let phantom = SyntheticOutputWitness::new([1u8; 32], 900_000, RistrettoSecretKey::from(93u64), RistrettoSecretKey::from(31u64));
    let real_second = outputs().remove(1);
    let server = authenticated_server(chain);
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = response_for(issued.challenge, &subject_secret(), &[phantom, real_second]);
    let verdict = server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, State::OutputMismatch);
}

// 20. Time-of-check/time-of-use risks.
#[tokio::test]
async fn t20_time_of_check_to_time_of_use_gaps_fail_closed() {
    // A block arrives while the outputs are being checked.
    let chain = operator_chain();
    chain.edit(|script| script.tip_after_first_snapshot = Some([0x88; 32]));
    assert_eq!(state_after(&authenticated_server(chain)).await, State::ChainEvidenceStale);

    // Two submissions of one challenge race: exactly one is evaluated.
    let server = authenticated_server(operator_chain());
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge);
    let gate = binding();
    let (a, b) = tokio::join!(
        server.submit_response(&response, &gate, NOW + 1),
        server.submit_response(&response, &gate, NOW + 1),
    );
    assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count(), 1);
    let loser = if a.is_ok() { b.unwrap_err() } else { a.unwrap_err() };
    assert!(matches!(loser, Ggbp1ServerError::ChallengeInProgress | Ggbp1ServerError::ChallengeRedeemed));

    // Two subjects race to claim the same outputs: exactly one claim lands.
    let server = authenticated_server(operator_chain());
    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let second = server.issue_challenge(other, NOW, &mut rng).await.unwrap();
    let first_response = proof_response(first.challenge);
    let second_response = response_for(second.challenge, &other_subject_secret(), &outputs());
    let (a, b) = tokio::join!(
        server.submit_response(&first_response, &gate, NOW + 1),
        server.submit_response(&second_response, &gate, NOW + 1),
    );
    assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count(), 1);
    let loser = if a.is_ok() { b.unwrap_err() } else { a.unwrap_err() };
    assert!(matches!(loser, Ggbp1ServerError::OutputClaimedByAnotherSubject));

    // Evidence is a point-in-time statement: any later use must revalidate (see t13/t15), and
    // a claim does not outlive its window.
    assert_eq!(GGBP1_OUTPUT_CLAIM_TTL_SECONDS, 24 * 60 * 60);
}

/// Cryptographic validity alone, under every configuration that is not the operator-pinned
/// source with the authenticated policy, never yields `CHAIN_STATE_VERIFIED`.
#[tokio::test]
async fn cryptographic_validity_alone_never_becomes_chain_state_verified() {
    let cases: Vec<(&str, Ggbp1TestServer, State)> = vec![
        (
            "no chain view",
            Ggbp1TestServer::new_without_chain(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH),
            State::CryptographyValidChainUnverified,
        ),
        (
            "plain base-node RPC, every check passing",
            Ggbp1TestServer::new_diagnostic(
                ESMERALDA_NETWORK,
                ESMERALDA_GENESIS_HASH,
                ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc),
            ),
            State::ChainStateReportedUntrusted,
        ),
        (
            "third-party explorer, every check passing",
            Ggbp1TestServer::new_third_party_diagnostic(
                ESMERALDA_NETWORK,
                ESMERALDA_GENESIS_HASH,
                ScriptedChain::honest(Ggbp1EvidenceSource::ThirdPartyServiceAssertion),
            ),
            State::ChainStateReportedUntrusted,
        ),
        (
            "authenticated policy over a plain RPC view",
            authenticated_server(ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc)),
            State::ChainEvidenceUnavailable,
        ),
        (
            "authenticated policy over a synthetic fixture",
            authenticated_server(ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture)),
            State::ChainEvidenceUnavailable,
        ),
        (
            "authenticated policy over a third-party view",
            authenticated_server(ScriptedChain::honest(Ggbp1EvidenceSource::ThirdPartyServiceAssertion)),
            State::ChainEvidenceUnavailable,
        ),
        (
            "diagnostic policy over a view claiming to be the operator node",
            Ggbp1TestServer::new_diagnostic(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, operator_chain()),
            State::ChainEvidenceUnavailable,
        ),
    ];
    for (name, server, expected) in cases {
        let verdict = prove_once(&server, NOW).await.unwrap();
        assert!(verdict.cryptography_valid, "{name}");
        assert_eq!(verdict.evidence_state, expected, "{name}");
        assert_ne!(verdict.evidence_state, State::ChainStateVerified, "{name}");
        assert!(!verdict.authorized, "{name}");
    }
}
