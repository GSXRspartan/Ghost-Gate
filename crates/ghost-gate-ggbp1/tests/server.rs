//! The test-gate server's lifecycle: challenge binding, single use, evidence states, and
//! subject-bound output claims.

mod support;

use std::sync::Arc;

use ghost_gate_ggbp1::{
    CHALLENGE_BYTES, GGBP1_OUTPUT_CLAIM_TTL_SECONDS, Ggbp1ChainEvidenceState, Ggbp1ChainPolicy,
    Ggbp1ChainView, Ggbp1EvidenceSource, Ggbp1ServerError, Ggbp1WireProof, SyntheticSubjectWitness,
    prove_synthetic,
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
