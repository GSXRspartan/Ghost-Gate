//! End-to-end tests for the durable SQLite-backed output-claim store, exercised through the real
//! `Ggbp1TestServer::submit_response` path — not the store's helper methods in isolation.
//!
//! Each test builds a real server with a synthetic-fixture chain (so proofs reach
//! `CHAIN_STATE_VERIFIED` and therefore record a claim) and an injected
//! [`SqliteOutputClaimStore`] over a temporary database file. The restart test drops the whole
//! server and opens a brand-new one over the same file to prove durability.

mod support;

use std::sync::Arc;

use ghost_gate_ggbp1::{
    ESMERALDA_NETWORK, Ggbp1ChainEvidenceState, Ggbp1ChainPolicy, Ggbp1ChainView, Ggbp1EvidenceSource,
    Ggbp1ServerError, SqliteOutputClaimStore,
};
use support::*;

fn temp_db() -> std::path::PathBuf {
    let mut nonce = [0u8; 16];
    rand::fill(&mut nonce);
    std::env::temp_dir().join(format!("gg-durable-{}.sqlite", hex::encode(nonce)))
}

fn sqlite_store(path: &std::path::Path, ttl_seconds: u64) -> Box<dyn ghost_gate_ggbp1::OutputClaimStore> {
    Box::new(SqliteOutputClaimStore::open_or_create(path, ESMERALDA_NETWORK, ttl_seconds, 4096).unwrap())
}

/// Remove the database file and its WAL/SHM sidecars.
fn cleanup(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let p = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            std::path::PathBuf::from(format!("{}{suffix}", path.display()))
        };
        let _ = std::fs::remove_file(p);
    }
}

#[tokio::test]
async fn a_valid_proof_records_a_durable_claim_and_blocks_a_different_subject() {
    let path = temp_db();
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), Some(chain))
        .with_claim_store(sqlite_store(&path, 3600));
    let mut rng = rand::rng();

    // First subject proves: the claim is recorded in SQLite.
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
    assert!(!verdict.authorized);

    // A different subject cannot reuse the same outputs within the window.
    let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
    let issued2 = server.issue_challenge(other, NOW + 2, &mut rng).await.unwrap();
    let response2 = response_for(issued2.challenge, &other_subject_secret(), &outputs());
    assert!(matches!(
        server.submit_response(&response2, &binding(), NOW + 3).await.unwrap_err(),
        Ggbp1ServerError::OutputClaimedByAnotherSubject
    ));
    cleanup(&path);
}

#[tokio::test]
async fn the_same_subject_may_reprove_against_the_durable_store() {
    let path = temp_db();
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), Some(chain))
        .with_claim_store(sqlite_store(&path, 3600));
    let mut rng = rand::rng();

    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    server.submit_response(&proof_response(first.challenge), &binding(), NOW + 1).await.unwrap();
    // The same subject, a new challenge: allowed (claim refreshed, not a conflict).
    let again = server.issue_challenge(request(), NOW + 2, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(again.challenge), &binding(), NOW + 3).await.unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
    cleanup(&path);
}

/// The milestone test: a claim recorded by one server instance is still enforced by a brand-new
/// server instance opened over the same database file — durability across a process restart.
#[tokio::test]
async fn claims_survive_a_process_restart() {
    let path = temp_db();
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let policy = Ggbp1ChainPolicy::synthetic_test_fixture();
    let mut rng = rand::rng();

    // Session A proves and records a claim, then the server is dropped (process exit).
    {
        let server_a = server(policy.clone(), Some(chain.clone() as Arc<dyn Ggbp1ChainView>))
            .with_claim_store(sqlite_store(&path, 3600));
        let issued = server_a.issue_challenge(request(), NOW, &mut rng).await.unwrap();
        let verdict = server_a.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
        assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
        assert!(!verdict.authorized);
    }

    // Session B is a brand-new server over the SAME file. The earlier claim survived: a different
    // subject proving the same outputs is refused.
    {
        let server_b = server(policy, Some(chain as Arc<dyn Ggbp1ChainView>))
            .with_claim_store(sqlite_store(&path, 3600));
        let other = request_for(&other_subject_secret(), GATE_ID, THRESHOLD);
        let issued = server_b.issue_challenge(other, NOW + 2, &mut rng).await.unwrap();
        let response = response_for(issued.challenge, &other_subject_secret(), &outputs());
        assert!(matches!(
            server_b.submit_response(&response, &binding(), NOW + 3).await.unwrap_err(),
            Ggbp1ServerError::OutputClaimedByAnotherSubject
        ));
    }
    cleanup(&path);
}

/// After a claim lapses, the output is free for a new subject — but the new subject still has to
/// present a fresh, cryptographically valid proof against the chain. Expiry frees the *claim*; it
/// does not bypass proof or chain-evidence requirements.
#[tokio::test]
async fn an_expired_durable_claim_frees_the_output_but_still_requires_a_fresh_proof() {
    let path = temp_db();
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let ttl = 100u64;
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), Some(chain.clone() as Arc<dyn Ggbp1ChainView>))
        .with_claim_store(sqlite_store(&path, ttl));
    let mut rng = rand::rng();

    let first = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    server.submit_response(&proof_response(first.challenge), &binding(), NOW + 1).await.unwrap();

    // Before expiry, a different subject is refused.
    let early = server.issue_challenge(request_for(&other_subject_secret(), GATE_ID, THRESHOLD), NOW + 2, &mut rng).await.unwrap();
    assert!(matches!(
        server.submit_response(&response_for(early.challenge, &other_subject_secret(), &outputs()), &binding(), NOW + 3).await.unwrap_err(),
        Ggbp1ServerError::OutputClaimedByAnotherSubject
    ));

    // After expiry, the same different subject now succeeds — with a fresh proof and chain evidence.
    // Wall-clock time has advanced past the claim TTL, so the chain has produced newer blocks too:
    // refresh the scripted tip timestamp so it stays within the policy's freshness window (the
    // claim expiry, not chain staleness, is what frees the output here).
    let after = NOW + 1 + ttl + 1;
    chain.edit(|script| script.snapshot.tip_timestamp_unix_seconds = after);
    let late = server.issue_challenge(request_for(&other_subject_secret(), GATE_ID, THRESHOLD), after, &mut rng).await.unwrap();
    let verdict = server
        .submit_response(&response_for(late.challenge, &other_subject_secret(), &outputs()), &binding(), after + 1)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
    assert!(!verdict.authorized);
    cleanup(&path);
}

/// A proof that fails cryptographic verification must reserve no claim: a later, different subject
/// can still claim the same outputs.
#[tokio::test]
async fn a_tampered_proof_reserves_no_durable_claim() {
    let path = temp_db();
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), Some(chain))
        .with_claim_store(sqlite_store(&path, 3600));
    let mut rng = rand::rng();

    // A valid response, then one byte of its proof flipped: cryptography must fail.
    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let mut response = proof_response(issued.challenge);
    let last = response.len() - 1;
    response[last] ^= 0x01;
    assert!(server.submit_response(&response, &binding(), NOW + 1).await.is_err());

    // The failed proof reserved nothing: a different subject can claim the same outputs.
    let other = server.issue_challenge(request_for(&other_subject_secret(), GATE_ID, THRESHOLD), NOW + 2, &mut rng).await.unwrap();
    let verdict = server
        .submit_response(&response_for(other.challenge, &other_subject_secret(), &outputs()), &binding(), NOW + 3)
        .await
        .unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::ChainStateVerified);
    cleanup(&path);
}

/// Outputs that no chain view observed (fabricated) reach a non-claim-recording evidence state, so
/// they reserve nothing: a different subject proving the same outputs is not refused as "claimed".
#[tokio::test]
async fn fabricated_outputs_reserve_no_durable_claim() {
    let path = temp_db();
    // An empty chain holds none of the proved outputs.
    let chain = ScriptedChain::empty(Ggbp1EvidenceSource::SyntheticFixture);
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), Some(chain))
        .with_claim_store(sqlite_store(&path, 3600));
    let mut rng = rand::rng();

    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let verdict = server.submit_response(&proof_response(issued.challenge), &binding(), NOW + 1).await.unwrap();
    assert_eq!(verdict.evidence_state, Ggbp1ChainEvidenceState::OutputNotFound);
    assert!(!verdict.evidence_state.may_record_output_claim());

    // No claim was reserved, so a different subject is not refused as "claimed by another".
    let other = server.issue_challenge(request_for(&other_subject_secret(), GATE_ID, THRESHOLD), NOW + 2, &mut rng).await.unwrap();
    let second = server
        .submit_response(&response_for(other.challenge, &other_subject_secret(), &outputs()), &binding(), NOW + 3)
        .await
        .unwrap();
    assert_eq!(second.evidence_state, Ggbp1ChainEvidenceState::OutputNotFound);
    cleanup(&path);
}

/// A redeemed challenge cannot be replayed, even with a durable store behind the server.
#[tokio::test]
async fn a_redeemed_challenge_cannot_be_replayed_against_the_durable_store() {
    let path = temp_db();
    let chain = ScriptedChain::honest(Ggbp1EvidenceSource::SyntheticFixture);
    let server = server(Ggbp1ChainPolicy::synthetic_test_fixture(), Some(chain))
        .with_claim_store(sqlite_store(&path, 3600));
    let mut rng = rand::rng();

    let issued = server.issue_challenge(request(), NOW, &mut rng).await.unwrap();
    let response = proof_response(issued.challenge);
    server.submit_response(&response, &binding(), NOW + 1).await.unwrap();
    // The same response again: the challenge is spent.
    assert!(matches!(
        server.submit_response(&response, &binding(), NOW + 2).await.unwrap_err(),
        Ggbp1ServerError::ChallengeRedeemed | Ggbp1ServerError::ChallengeNotFound | Ggbp1ServerError::ChallengeMismatch
    ));
    cleanup(&path);
}
