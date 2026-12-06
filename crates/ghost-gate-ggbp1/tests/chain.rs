//! Tests for the chain-evidence checker's fail-closed boundaries.
//!
//! These are deliberately mock-chain tests. They do not claim that plain base-node RPC is
//! authenticated; they pin the policy decisions that a real authenticated view must satisfy.

use async_trait::async_trait;
use ghost_gate_ggbp1::{
    ESMERALDA_GENESIS_HASH, ESMERALDA_NETWORK, Ggbp1ChainChecker, Ggbp1ChainError,
    Ggbp1ChainEvidenceState as State, Ggbp1ChainEvidenceState, Ggbp1ChainPolicy, Ggbp1ChainSnapshot,
    Ggbp1ChainView, Ggbp1ChainViewError, Ggbp1EvidenceSource, Ggbp1ObservedOutput,
    SyntheticOutputWitness,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSecretKey};

const NOW: u64 = 1_800_000_000;

struct FixedChain {
    snapshot: Ggbp1ChainSnapshot,
    output: Option<Ggbp1ObservedOutput>,
}

#[async_trait]
impl Ggbp1ChainView for FixedChain {
    async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError> {
        Ok(self.snapshot.clone())
    }

    async fn output(
        &self,
        _expected: &ghost_gate_ggbp1::SyntheticStandardOutput,
    ) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError> {
        Ok(self.output.clone())
    }

    async fn header_hash_at(&self, height: u64) -> Result<Option<[u8; 32]>, Ggbp1ChainViewError> {
        Ok(honest_header(&self.snapshot, height))
    }
}

/// The best chain these mocks describe: block 100 mined the output, block 104 is the tip.
fn honest_header(snapshot: &Ggbp1ChainSnapshot, height: u64) -> Option<[u8; 32]> {
    match height {
        100 => Some([7u8; 32]),
        h if h == snapshot.tip_height => Some(snapshot.tip_hash),
        _ => None,
    }
}

struct FlipChain {
    snapshot: Ggbp1ChainSnapshot,
    output: Ggbp1ObservedOutput,
    calls: AtomicUsize,
}

#[async_trait]
impl Ggbp1ChainView for FlipChain {
    async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut snapshot = self.snapshot.clone();
        if call == 1 {
            snapshot.tip_hash = [99u8; 32];
        }
        Ok(snapshot)
    }

    async fn output(
        &self,
        _expected: &ghost_gate_ggbp1::SyntheticStandardOutput,
    ) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError> {
        Ok(Some(self.output.clone()))
    }

    async fn header_hash_at(&self, height: u64) -> Result<Option<[u8; 32]>, Ggbp1ChainViewError> {
        Ok(honest_header(&self.snapshot, height))
    }
}

fn snapshot(source: Ggbp1EvidenceSource) -> Ggbp1ChainSnapshot {
    Ggbp1ChainSnapshot {
        source,
        network: ESMERALDA_NETWORK,
        genesis_hash: ESMERALDA_GENESIS_HASH,
        tip_height: 104,
        tip_hash: [9u8; 32],
        tip_timestamp_unix_seconds: NOW,
        is_synced: true,
    }
}

fn expected_output() -> ghost_gate_ggbp1::SyntheticStandardOutput {
    SyntheticOutputWitness::new(
        [1u8; 32],
        1_000_000,
        RistrettoSecretKey::from(21u64),
        RistrettoSecretKey::from(31u64),
    )
    .public
}

fn observed() -> Ggbp1ObservedOutput {
    let expected = expected_output();
    Ggbp1ObservedOutput {
        output_hash: expected.output_hash,
        commitment: expected.commitment,
        script: expected.script,
        script_public_key: expected.script_public_key,
        mined_height: 100,
        mined_block_hash: [7u8; 32],
        confirmations: 5,
        maturity_height: 100,
        output_version: 0,
        output_type: 0,
        range_proof_type: 0,
        covenant_is_supported: Some(true),
        effective_lock_height: Some(100),
        is_unspent: true,
        is_in_best_chain: true,
    }
}

fn checker() -> Ggbp1ChainChecker {
    Ggbp1ChainChecker::new(
        ESMERALDA_NETWORK,
        ESMERALDA_GENESIS_HASH,
        Ggbp1ChainPolicy::synthetic_test_fixture(),
    )
}

/// Runs the checker and returns the evidence state a verdict would report for it.
async fn state_of(snapshot: Ggbp1ChainSnapshot, output: Option<Ggbp1ObservedOutput>) -> Ggbp1ChainEvidenceState {
    let chain = FixedChain { snapshot, output };
    let checker = checker();
    match checker.checked_outputs(&chain, &[expected_output()], NOW + 1).await {
        Ok(evidence) => checker.positive_state(&evidence),
        Err(error) => error.evidence_state(),
    }
}

async fn assert_ok(snapshot: Ggbp1ChainSnapshot, output: Ggbp1ObservedOutput) {
    let chain = FixedChain {
        snapshot,
        output: Some(output),
    };
    checker()
        .checked_outputs(&chain, &[expected_output()], NOW + 1)
        .await
        .expect("valid chain evidence");
}

#[tokio::test]
async fn valid_synthetic_chain_evidence_passes() {
    assert_ok(snapshot(Ggbp1EvidenceSource::SyntheticFixture), observed()).await;
}

#[tokio::test]
async fn wrong_network_and_genesis_fail_closed() {
    let mut wrong_network = snapshot(Ggbp1EvidenceSource::SyntheticFixture);
    wrong_network.network = 0x00;
    let chain = FixedChain {
        snapshot: wrong_network,
        output: Some(observed()),
    };
    assert!(matches!(
        checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await,
        Err(Ggbp1ChainError::ChainBindingMismatch)
    ));

    let mut wrong_genesis = snapshot(Ggbp1EvidenceSource::SyntheticFixture);
    wrong_genesis.genesis_hash = [0u8; 32];
    let chain = FixedChain {
        snapshot: wrong_genesis,
        output: Some(observed()),
    };
    assert!(matches!(
        checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await,
        Err(Ggbp1ChainError::ChainBindingMismatch)
    ));
}

#[tokio::test]
async fn stale_tip_and_unsynced_node_fail_closed() {
    let mut stale = snapshot(Ggbp1EvidenceSource::SyntheticFixture);
    stale.tip_timestamp_unix_seconds = NOW - 120;
    let chain = FixedChain {
        snapshot: stale,
        output: Some(observed()),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let mut unsynced = snapshot(Ggbp1EvidenceSource::SyntheticFixture);
    unsynced.is_synced = false;
    let chain = FixedChain {
        snapshot: unsynced,
        output: Some(observed()),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());
}

#[tokio::test]
async fn untrusted_and_synthetic_sources_are_refused_by_an_authenticated_policy() {
    let policy = Ggbp1ChainPolicy::esmeralda_authenticated_node();
    let checker = Ggbp1ChainChecker::new(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, policy);

    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::UntrustedBaseNodeRpc),
        output: Some(observed()),
    };
    assert!(checker.checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(observed()),
    };
    assert!(checker.checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());
}

#[tokio::test]
async fn missing_spent_and_not_in_best_chain_outputs_fail_closed() {
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: None,
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let mut spent = observed();
    spent.is_unspent = false;
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(spent),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let mut not_best = observed();
    not_best.is_in_best_chain = false;
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(not_best),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());
}

#[tokio::test]
async fn confirmation_maturity_lock_and_covenant_checks_fail_closed() {
    let mut shallow = observed();
    shallow.confirmations = 1;
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(shallow),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let mut immature = observed();
    immature.maturity_height = 200;
    immature.effective_lock_height = Some(200);
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(immature),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let mut bad_lock = observed();
    bad_lock.effective_lock_height = Some(50);
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(bad_lock),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let mut covenant = observed();
    covenant.covenant_is_supported = Some(false);
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(covenant),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let mut unknown_covenant = observed();
    unknown_covenant.covenant_is_supported = None;
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(unknown_covenant),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());
}

#[tokio::test]
async fn output_mismatch_and_unsupported_format_fail_closed() {
    let mut mismatch = observed();
    mismatch.script_public_key = RistrettoPublicKey::default();
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(mismatch),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());

    let mut format = observed();
    format.output_type = 1;
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(format),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());
}

#[tokio::test]
async fn a_tip_change_during_check_fails_closed() {
    let chain = FlipChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: observed(),
        calls: AtomicUsize::new(0),
    };
    assert!(checker().checked_outputs(&chain, &[expected_output()], NOW + 1).await.is_err());
}
#[tokio::test]
async fn each_refusal_maps_to_its_evidence_state() {
    let fixture = || snapshot(Ggbp1EvidenceSource::SyntheticFixture);
    assert_eq!(state_of(fixture(), Some(observed())).await, State::ChainStateVerified);
    assert_eq!(state_of(fixture(), None).await, State::OutputNotFound);

    let mut spent = observed();
    spent.is_unspent = false;
    assert_eq!(state_of(fixture(), Some(spent)).await, State::OutputSpent);

    let mut shallow = observed();
    shallow.mined_height = 103;
    shallow.confirmations = 2;
    shallow.maturity_height = 103;
    shallow.effective_lock_height = Some(103);
    // 103 is not in this mock's best chain, so the header check would also refuse it; the
    // confirmation rule runs first.
    let mut policy_checker = checker();
    policy_checker.policy.minimum_confirmations = 3;
    let chain = FixedChain { snapshot: fixture(), output: Some(shallow) };
    let error = policy_checker
        .checked_outputs(&chain, &[expected_output()], NOW + 1)
        .await
        .unwrap_err();
    assert!(matches!(error, Ggbp1ChainError::InsufficientConfirmations));
    assert_eq!(error.evidence_state(), State::OutputImmature);

    let mut immature = observed();
    immature.maturity_height = 200;
    immature.effective_lock_height = Some(200);
    assert_eq!(state_of(fixture(), Some(immature)).await, State::OutputImmature);

    let mut wrong_commitment = observed();
    wrong_commitment.commitment = SyntheticOutputWitness::new(
        [1u8; 32],
        1_000_000,
        RistrettoSecretKey::from(99u64),
        RistrettoSecretKey::from(31u64),
    )
    .public
    .commitment;
    assert_eq!(state_of(fixture(), Some(wrong_commitment)).await, State::OutputMismatch);

    let mut format = observed();
    format.range_proof_type = 1;
    assert_eq!(state_of(fixture(), Some(format)).await, State::OutputUnsupported);

    let mut unsupported_covenant = observed();
    unsupported_covenant.covenant_is_supported = Some(false);
    assert_eq!(state_of(fixture(), Some(unsupported_covenant)).await, State::OutputUnsupported);

    let mut stale = fixture();
    stale.tip_timestamp_unix_seconds = NOW - 3_600;
    assert_eq!(state_of(stale, Some(observed())).await, State::ChainEvidenceStale);

    let mut future = fixture();
    future.tip_timestamp_unix_seconds = NOW + 3_600;
    assert_eq!(state_of(future, Some(observed())).await, State::ChainEvidenceStale);

    let mut unsynced = fixture();
    unsynced.is_synced = false;
    assert_eq!(state_of(unsynced, Some(observed())).await, State::ChainEvidenceUnavailable);

    let mut mainnet = fixture();
    mainnet.network = ghost_gate_ggbp1::MAINNET_NETWORK;
    assert_eq!(state_of(mainnet, Some(observed())).await, State::ChainBindingMismatch);
}

/// An output the view places in a block that is not its own best-chain header at that height
/// is a fork output, even if the view's flag says otherwise.
#[tokio::test]
async fn an_output_mined_in_a_block_off_the_best_chain_is_refused() {
    let mut forked = observed();
    forked.mined_block_hash = [66u8; 32];
    assert!(forked.is_in_best_chain, "the view mislabels the fork output");
    let chain = FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(forked),
    };
    let error = checker()
        .checked_outputs(&chain, &[expected_output()], NOW + 1)
        .await
        .unwrap_err();
    assert!(matches!(error, Ggbp1ChainError::OutputNotInBestChain));
    assert_eq!(error.evidence_state(), State::OutputMismatch);
}

/// Contradictory depth data from a view is a malformed answer, not a pass.
#[tokio::test]
async fn contradictory_confirmation_data_is_refused() {
    let mut inflated = observed();
    inflated.confirmations = 500;
    assert_eq!(
        state_of(snapshot(Ggbp1EvidenceSource::SyntheticFixture), Some(inflated)).await,
        State::OutputMismatch
    );
    let mut future_block = observed();
    future_block.mined_height = 105;
    assert_eq!(
        state_of(snapshot(Ggbp1EvidenceSource::SyntheticFixture), Some(future_block)).await,
        State::OutputMismatch
    );
}

#[tokio::test]
async fn a_view_without_header_lookups_cannot_verify() {
    struct NoHeaders(FixedChain);
    #[async_trait]
    impl Ggbp1ChainView for NoHeaders {
        async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError> {
            self.0.snapshot().await
        }
        async fn output(
            &self,
            expected: &ghost_gate_ggbp1::SyntheticStandardOutput,
        ) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError> {
            self.0.output(expected).await
        }
    }
    let chain = NoHeaders(FixedChain {
        snapshot: snapshot(Ggbp1EvidenceSource::SyntheticFixture),
        output: Some(observed()),
    });
    let error = checker()
        .checked_outputs(&chain, &[expected_output()], NOW + 1)
        .await
        .unwrap_err();
    assert_eq!(error.evidence_state(), State::ChainEvidenceUnavailable);
}

#[test]
fn source_trust_is_fixed_by_policy_and_never_by_label_alone() {
    let authenticated = Ggbp1ChainPolicy::esmeralda_authenticated_node();
    assert!(authenticated.permits_positive_verdict(Ggbp1EvidenceSource::OperatorPinnedAuthenticatedBaseNode));
    for source in [
        Ggbp1EvidenceSource::UntrustedBaseNodeRpc,
        Ggbp1EvidenceSource::ThirdPartyServiceAssertion,
        Ggbp1EvidenceSource::SyntheticFixture,
    ] {
        assert!(!authenticated.permits_positive_verdict(source), "{}", source.as_str());
        assert!(!Ggbp1ChainPolicy::esmeralda_diagnostic().permits_positive_verdict(source));
        assert!(!Ggbp1ChainPolicy::esmeralda_third_party_diagnostic().permits_positive_verdict(source));
    }
    assert!(!Ggbp1ChainPolicy::esmeralda_authenticated_node().permit_synthetic_fixtures);
    assert!(!Ggbp1ChainPolicy::esmeralda_diagnostic().permit_synthetic_fixtures);
}
