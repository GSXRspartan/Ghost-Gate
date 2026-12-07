//! The test-gate server's lifecycle: challenge binding, single use, evidence states, and
//! subject-bound output claims.

mod support;

use std::sync::Arc;

use ghost_gate_ggbp1::{
    CHALLENGE_BYTES, GGBP1_MIN_OUTPUT_AGE_BLOCKS, GGBP1_OUTPUT_CLAIM_TTL_SECONDS,
    Ggbp1ChainEvidenceState, Ggbp1ChainPolicy, Ggbp1ChainView, Ggbp1EvidenceSource, Ggbp1ServerError,
    Ggbp1TestServer, Ggbp1WireProof, SyntheticSubjectWitness, prove_synthetic,
    ESMERALDA_GENESIS_HASH, ESMERALDA_NETWORK,
};
use support::*;

#[tokio::test]
async fn a_valid_proof_with_trusted_fixture_evidence_is_chain_state_verified_and_never_authorized() {
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), Some(chain));
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge.clone());
    let verdict = server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
    assert!(verdict.cryptography_valid);
    assert!(!verdict.authorized);
    assert_eq!(verdict.output_hashes, vec![[1u8; 32], [2u8; 32]]);
    assert_eq!(verdict.chain_source, Some(Ggbp1EvidenceSource::SyntheticFixture));
    let evidence = verdict.chain.expect("complete chain evidence");
    assert_eq!(evidence.snapshot.tip_height, TIP_HEIGHT);
    assert_eq!(evidence.snapshot.tip_hash, TIP_HASH);
    assert!(evidence.outputs.iter().all(|output| output.confirmations == 5 && output.mined_block_hash == MINED_BLOCK));
    assert!(verdict.chain_refusal.is_none());
    assert_ne!(verdict.binding_digest, [0u8; 32]);
}

/// The browser checks the wallet's echo against the exact bytes this server issued. The response
/// embeds the issued challenge minus its own `GGBP1` ‖ version header, directly after
/// `GGBP1R` ‖ version; anything else would make every genuine wallet response look foreign.
#[tokio::test]
async fn a_wire_response_echoes_the_issued_challenge_body_after_the_wire_header() {
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), None);
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    assert_eq!(issued.bytes.len(), CHALLENGE_BYTES);
    assert_eq!(&issued.bytes[..6], b"GGBP1\x03");
    let response = proof_response(issued.challenge.clone());
    assert_eq!(&response[..7], b"GGBP1R\x03");
    assert_eq!(&response[7..7 + CHALLENGE_BYTES - 6], &issued.bytes[6..]);
    assert_ne!(&response[7..7 + CHALLENGE_BYTES], &issued.bytes[..]);
    let verdict = server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::CryptographyValidChainUnverified);
    assert!(!verdict.authorized);
}

#[tokio::test]
async fn a_redeemed_challenge_cannot_be_replayed() {
    let server = server(
        Ggbp1ChainPolicy::synthetic_test_fixture(),
        Some(ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture)),
    );
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge.clone());
    server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 2).await.unwrap_err(),
        Ggbp1ServerError::ChallengeRedeemed
    ));
}

/// The real-wallet retry that was refused: the same subject reloads and proves the same output
/// under a new challenge. That is one holder, so it must be accepted.
#[tokio::test]
async fn the_same_subject_may_prove_the_same_outputs_again_with_a_new_challenge() {
    let server = server(
        Ggbp1ChainPolicy::synthetic_test_fixture(),
        Some(ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture)),
    );
    let mut rng = rand::rng();
    for attempt in 0..3 {
        let issued = server.issue_challenge(request(), NOW + attempt, &mut rng).await.unwrap();
        let verdict = server
            .submit_response(&proof_response(issued.challenge), &binding(), NOW + attempt + 1)
            .await
            .unwrap();
        assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
        assert!(!verdict.authorized);
    }
}

#[tokio::test]
async fn a_different_subject_cannot_prove_outputs_claimed_by_another_subject() {
    let server = server(
        Ggbp1ChainPolicy::synthetic_test_fixture(),
        Some(ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture)),
    );
    let mut rng = rand::rng();
    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    server
        .submit_response(&proof_response(first.challenge), &binding(), NOW + 1)
        .await
        .unwrap();
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let second = server.issue_challenge(other, NOW + 2, &mut rng).await.unwrap();
    let response = response_for(second.challenge.clone(), &other_subject_secret(), &outputs());
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 3).await.unwrap_err(),
        Ggbp1ServerError::OutputClaimedByAnotherSubject
    ));
    // That challenge is spent: its proof was fully evaluated.
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 4).await.unwrap_err(),
        Ggbp1ServerError::ChallengeRedeemed
    ));
}

#[tokio::test]
async fn a_claim_lapses_after_its_window() {
    let server = server(Ggbp1ChainPolicy::esmeralda_authenticated_node(), None);
    let mut rng = rand::rng();
    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    server
        .submit_response(&proof_response(first.challenge), &binding(), NOW + 1)
        .await
        .unwrap();
    let later = NOW + 1 + GGBP1_OUTPUT_CLAIM_TTL_SECONDS;
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let second = server.issue_challenge(other, later, &mut rng).await.unwrap();
    let response = response_for(second.challenge, &other_subject_secret(), &outputs());
    let verdict = server.submit_response(&response, &binding(), later + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::CryptographyValidChainUnverified);
}

/// A proof the chain refutes must not reserve its outputs: otherwise anyone could pre-claim an
/// output they do not hold by proving it before it exists.
#[tokio::test]
async fn a_refuted_proof_records_no_claim() {
    let chain = ScriptedChain::empty(Ggbp1EvidenceSource::SyntheticFixture);
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), Some(chain.clone()));
    let mut rng = rand::rng();
    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server
        .submit_response(&proof_response(first.challenge), &binding(), NOW + 1)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::OutputNotFound);

    chain.edit(|script| {
        for output in public_outputs() {
            script.outputs.insert(output.output_hash, observed(&output));
        }
    });
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let second = server.issue_challenge(other, NOW + 2, &mut rng).await.unwrap();
    let response = response_for(second.challenge, &other_subject_secret(), &outputs());
    let verdict = server.submit_response(&response, &binding(), NOW + 3).await.unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
}

#[tokio::test]
async fn a_response_for_a_different_challenge_is_refused_before_verification() {
    let server = server(
        Ggbp1ChainPolicy::synthetic_test_fixture(),
        Some(ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture)),
    );
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let mut other = issued.challenge.clone();
    other.origin_hash = [8u8; 32];
    let response = proof_response(other);
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::ChallengeMismatch
    ));
    // The original challenge is still redeemable with the correct response.
    server
        .submit_response(&proof_response(issued.challenge), &binding(), NOW + 1)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_expired_challenge_is_refused() {
    let server = server(
        Ggbp1ChainPolicy::synthetic_test_fixture(),
        Some(ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture)),
    );
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    assert!(matches!(
        server
            .submit_response(&proof_response(issued.challenge), &binding(), NOW + 60)
            .await
            .unwrap_err(),
        Ggbp1ServerError::ChallengeExpired
    ));
}

#[tokio::test]
async fn a_tampered_proof_is_refused_and_the_challenge_stays_active() {
    let server = server(
        Ggbp1ChainPolicy::synthetic_test_fixture(),
        Some(ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture)),
    );
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let subject = SyntheticSubjectWitness::new(subject_secret());
    let outputs = outputs();
    let mut proof = prove_synthetic(&issued.challenge, &subject, &outputs).unwrap();
    proof.outputs[0].commitment = outputs[1].public.commitment.clone();
    let response = Ggbp1WireProof { challenge: issued.challenge.clone(), proof }.to_bytes().unwrap();
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 1).await.unwrap_err(),
        Ggbp1ServerError::Proof(_)
    ));
    // A corrected response can still redeem the same challenge.
    server
        .submit_response(&proof_response(issued.challenge), &binding(), NOW + 2)
        .await
        .unwrap();
}

#[tokio::test]
async fn diagnostic_chain_evidence_is_reported_untrusted_never_verified() {
    let server = server(
        Ggbp1ChainPolicy::esmeralda_diagnostic(),
        Some(ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc)),
    );
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server
        .submit_response(&proof_response(issued.challenge), &binding(), NOW + 1)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateReportedUntrusted);
    assert!(!verdict.authorized);
    assert_eq!(verdict.chain_source, Some(Ggbp1EvidenceSource::UntrustedBaseNodeRpc));
}

#[tokio::test]
async fn no_chain_view_is_explicitly_unverified() {
    let server = server(Ggbp1ChainPolicy::esmeralda_authenticated_node(), None);
    let mut rng = rand::rng();
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server
        .submit_response(&proof_response(issued.challenge), &binding(), NOW + 1)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::CryptographyValidChainUnverified);
    assert!(!verdict.authorized);
    assert_eq!(verdict.chain_source, None);
    assert!(verdict.chain.is_none());
    assert_eq!(verdict.minimum_confirmations, None);
}

#[tokio::test]
async fn binding_digests_differ_across_proofs_and_evidence() {
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let server = server(
        Ggbp1ChainPolicy::synthetic_test_fixture(),
        Some(chain.clone() as Arc<dyn Ggbp1ChainView>),
    );
    let mut rng = rand::rng();
    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let a = server
        .submit_response(&proof_response(first.challenge), &binding(), NOW + 1)
        .await
        .unwrap();
    chain.advance(1);
    let second = server.issue_challenge(request(), NOW + 2, &mut rng).await.unwrap();
    let b = server
        .submit_response(&proof_response(second.challenge), &binding(), NOW + 3)
        .await
        .unwrap();
    assert_eq!(a.evidence_state, b.evidence_state);
    assert_ne!(a.binding_digest, b.binding_digest);
    assert_ne!(a.chain.unwrap().snapshot.tip_hash, b.chain.unwrap().snapshot.tip_hash);
}

#[tokio::test]
async fn malformed_and_oversized_responses_are_refused() {
    let server = server(
        Ggbp1ChainPolicy::synthetic_test_fixture(),
        Some(ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture)),
    );
    assert!(matches!(
        server.submit_response(b"not a ggbp1 response", &binding(), NOW).await.unwrap_err(),
        Ggbp1ServerError::Proof(_)
    ));
    let oversized = vec![0u8; 20_000];
    assert!(matches!(
        server.submit_response(&oversized, &binding(), NOW).await.unwrap_err(),
        Ggbp1ServerError::ResponseTooLarge
    ));
}

// ─── Phase 3: minimum output age guard ───────────────────────────────────────────────────────

/// Young outputs (fewer than GGBP1_MIN_OUTPUT_AGE_BLOCKS confirmations) must NOT have claims
/// recorded in production. The output still produces a valid verdict but the claim registration
/// is skipped, so a second subject can prove the same output. This guards against borrowed-coin
/// attacks where a prover briefly holds outputs to pass the check then transfers them back.
///
/// The production constructors (`new_authenticated`, `new_diagnostic`) enforce the 100-block
/// guard. Here we demonstrate the contrast: an unguarded server (new_for_tests) records claims
/// for 5-confirmation outputs, while an authenticated production server over an operator-pinned
/// chain with equally young outputs would skip recording.
#[tokio::test]
async fn young_outputs_do_not_record_claims_in_production_server() {
    assert_eq!(GGBP1_MIN_OUTPUT_AGE_BLOCKS, 100);

    // Production server with operator-pinned chain: outputs have confirmations=5, guard is 100.
    // The guard fires → claim NOT recorded → second subject can prove the same outputs freely.
    let chain_op = ScriptedChain::honest(Ggbp1EvidenceSource::OperatorPinnedAuthenticatedBaseNode);
    let prod_server = Ggbp1TestServer::new_authenticated(
        ESMERALDA_NETWORK,
        ESMERALDA_GENESIS_HASH,
        chain_op.clone() as Arc<dyn Ggbp1ChainView>,
    );
    let mut rng = rand::rng();

    // First subject proves.
    let first = prod_server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let v1 = prod_server.submit_response(&proof_response(first.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(v1.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
    assert!(!v1.authorized);

    // Second subject proves the SAME outputs. Because the guard skipped claim recording for the
    // first subject (confirmations=5 < 100), this must SUCCEED: no OutputClaimedByAnotherSubject.
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let second = prod_server.issue_challenge(other, NOW + 2, &mut rng).await.unwrap();
    let v2 = prod_server
        .submit_response(&response_for(second.challenge, &other_subject_secret(), &outputs()), &binding(), NOW + 3)
        .await
        .unwrap();
    assert_eq!(v2.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
    assert!(!v2.authorized, "claim not recorded for young outputs means no session, still false");

    // Now advance the chain past the 100-block threshold (96 more blocks → confirmations=101).
    chain_op.advance(96);

    // Third subject proves after the guard passes.
    let third_req = request_for(&subject_secret(), GATE_ID, THRESHOLD);
    let third = prod_server.issue_challenge(third_req, NOW + 100, &mut rng).await.unwrap();
    let v3 = prod_server
        .submit_response(&proof_response(third.challenge), &binding(), NOW + 101)
        .await
        .unwrap();
    // Now outputs are old enough → claim IS recorded.
    assert_eq!(v3.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);

    // A fourth subject now gets OutputClaimedByAnotherSubject because the third's claim landed.
    let fourth_req = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let fourth = prod_server.issue_challenge(fourth_req, NOW + 102, &mut rng).await.unwrap();
    let err = prod_server
        .submit_response(
            &response_for(fourth.challenge, &other_subject_secret(), &outputs()),
            &binding(),
            NOW + 103,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Ggbp1ServerError::OutputClaimedByAnotherSubject));
}

/// After a process restart (new server, in-memory claim store cleared), previously recorded
/// claims are gone. A second subject may then claim the same output. This is the expected
/// behavior for the non-authorizing staging server: the MemoryOutputClaimStore is intentionally
/// not durable. Authorizing deployments would use the SQLite-backed injected store.
#[tokio::test]
async fn restart_clears_in_memory_claims_as_expected() {
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let policy = Ggbp1ChainPolicy::synthetic_test_fixture();

    // Simulate session A: first subject proves and records a claim.
    let server_a = server(policy.clone(), Some(chain.clone() as Arc<dyn Ggbp1ChainView>));
    let mut rng = rand::rng();
    let issued = server_a.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    server_a.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();

    // Simulate a restart: a brand-new server instance. All in-memory state is gone.
    let server_b = server(policy, Some(chain as Arc<dyn Ggbp1ChainView>));

    // After restart, the second subject can claim the same outputs because the claim was lost.
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let issued2 = server_b.issue_challenge(other, NOW + 10, &mut rng).await.unwrap();
    let response2 = response_for(issued2.challenge, &other_subject_secret(), &outputs());
    let v2 = server_b.submit_response(&response2, &binding(), NOW + 11).await.unwrap();
    // This is the documented limitation: in-memory claims don't survive restart.
    assert_eq!(v2.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
    assert!(!v2.authorized);
}

// ─── Phase 5: evidence isolation invariant ───────────────────────────────────────────────────

/// UntrustedBaseNodeRpc can NEVER produce CHAIN_STATE_VERIFIED, even when every chain check
/// passes. The diagnostic server is capped at CHAIN_STATE_REPORTED_UNTRUSTED.
#[tokio::test]
async fn untrusted_base_node_rpc_is_always_capped_at_reported_untrusted() {
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc);
    let diag = Ggbp1TestServer::new_diagnostic(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, chain);
    let mut rng = rand::rng();
    let issued = diag.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = diag.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateReportedUntrusted);
    assert!(!verdict.authorized);
    assert!(verdict.chain.is_some(), "diagnostic server must still return full chain evidence");
}

/// An operator-authenticated server REJECTS a chain view that labels itself as untrusted.
/// The source label must match the policy's required_evidence_source or the check is refused.
#[tokio::test]
async fn authenticated_server_rejects_mismatched_source_label() {
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::UntrustedBaseNodeRpc);
    let auth = Ggbp1TestServer::new_authenticated(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, chain);
    let mut rng = rand::rng();
    let issued = auth.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = auth.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    // Source mismatch → chain evidence unavailable; not verified, not authorized.
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainEvidenceUnavailable);
    assert!(!verdict.authorized);
    assert!(verdict.chain.is_none());
}
