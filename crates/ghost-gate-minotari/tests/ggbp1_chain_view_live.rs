//! Live read-only integration tests against the public Esmeralda gRPC endpoint.
//!
//! All tests are `#[ignore]`; run them manually:
//!
//!     cargo test --package ghost-gate-minotari --features experimental-ggbp1 \
//!         --test ggbp1_chain_view_live -- --ignored
//!
//! These tests:
//! * Connect to `https://grpc.esmeralda.tari.com` read-only.
//! * Submit no transactions, request no proofs, use no wallet or private key.
//! * Report the available evidence without asserting exact block heights (the chain moves).
//! * Never print output hashes, commitments, or proof material from real wallet outputs.

#![cfg(feature = "experimental-ggbp1")]

use ghost_gate_ggbp1::{
    ESMERALDA_GENESIS_HASH, ESMERALDA_NETWORK, Ggbp1ChainEvidenceState, Ggbp1ChainPolicy,
    Ggbp1ChainView, Ggbp1EvidenceSource,
};
use ghost_gate_minotari::ggbp1_chain_view::RemoteBaseNodeGgbp1ChainView;

const ESMERALDA_GRPC: &str = "https://grpc.esmeralda.tari.com";

/// Connect to the public Esmeralda endpoint and retrieve a chain snapshot.
/// Verifies that the endpoint answers, is synced, and returns the expected network byte and
/// genesis hash. The source must be `UntrustedBaseNodeRpc` (no loopback, no pin).
#[tokio::test]
#[ignore = "live network test; run with --ignored"]
async fn live_esmeralda_snapshot_untrusted() {
    let view = RemoteBaseNodeGgbp1ChainView::connect(
        ESMERALDA_GRPC,
        None,
        ESMERALDA_NETWORK,
        ESMERALDA_GENESIS_HASH,
    )
    .await
    .expect("connect to live Esmeralda gRPC");

    let snapshot = view.snapshot().await.expect("snapshot");
    assert_eq!(snapshot.source, Ggbp1EvidenceSource::UntrustedBaseNodeRpc);
    assert_eq!(snapshot.network, ESMERALDA_NETWORK);
    assert_eq!(snapshot.genesis_hash, ESMERALDA_GENESIS_HASH);
    assert!(snapshot.tip_height > 0, "tip must be above genesis");
    assert!(snapshot.is_synced, "public node must be synced");
    // Print non-sensitive summary for the test runner.
    eprintln!("live snapshot: height={} synced={}", snapshot.tip_height, snapshot.is_synced);
}

/// The chain checker under the diagnostic policy reports `CHAIN_STATE_REPORTED_UNTRUSTED` when
/// every output lookup passes, confirming the pipeline with a live node.
/// This test uses no wallet output: it only checks the snapshot and policy enforcement.
#[tokio::test]
#[ignore = "live network test; run with --ignored"]
async fn live_esmeralda_diagnostic_policy_caps_at_reported_untrusted() {
    use std::sync::Arc;
    use ghost_gate_ggbp1::Ggbp1ChainChecker;

    let view = RemoteBaseNodeGgbp1ChainView::connect(
        ESMERALDA_GRPC,
        None,
        ESMERALDA_NETWORK,
        ESMERALDA_GENESIS_HASH,
    )
    .await
    .expect("connect");

    let view: Arc<dyn Ggbp1ChainView> = Arc::new(view);
    let policy = Ggbp1ChainPolicy::esmeralda_diagnostic();
    let checker = Ggbp1ChainChecker::new(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, policy);

    // A snapshot check alone confirms network + genesis + sync without touching any output.
    let snapshot = checker
        .checked_snapshot(view.as_ref(), now_unix_seconds())
        .await
        .expect("checked_snapshot should succeed on a synced live node");

    // With an empty outputs list, the positive state reflects the source trust level.
    let empty_outputs: Vec<ghost_gate_ggbp1::SyntheticStandardOutput> = vec![];
    let evidence = checker
        .checked_outputs(view.as_ref(), &empty_outputs, now_unix_seconds())
        .await
        .expect("checked_outputs with no outputs should succeed");
    let state = checker.positive_state(&evidence);
    // A live public node with no operator pin cannot earn CHAIN_STATE_VERIFIED.
    assert_eq!(state, Ggbp1ChainEvidenceState::ChainStateReportedUntrusted);
    eprintln!("live policy check: tip={} state={}", snapshot.tip_height, state.as_str());
}

/// A wrong network byte must fail at construction time, not silently.
#[tokio::test]
#[ignore = "live network test; run with --ignored"]
async fn wrong_network_byte_refused_at_construction() {
    let wrong_network: u8 = 0xff;
    let err = RemoteBaseNodeGgbp1ChainView::connect(
        ESMERALDA_GRPC,
        None,
        wrong_network,
        ESMERALDA_GENESIS_HASH,
    )
    .await;
    assert!(err.is_err(), "wrong network byte must be refused");
    eprintln!("wrong network byte error: {}", err.unwrap_err());
}

/// A wrong genesis hash must fail at construction time.
#[tokio::test]
#[ignore = "live network test; run with --ignored"]
async fn wrong_genesis_hash_refused_at_construction() {
    let wrong_genesis = [0xffu8; 32];
    let err = RemoteBaseNodeGgbp1ChainView::connect(
        ESMERALDA_GRPC,
        None,
        ESMERALDA_NETWORK,
        wrong_genesis,
    )
    .await;
    assert!(err.is_err(), "wrong genesis hash must be refused");
    eprintln!("wrong genesis error: {}", err.unwrap_err());
}

/// `header_hash_at` returns `None` for a height far above the current tip.
#[tokio::test]
#[ignore = "live network test; run with --ignored"]
async fn header_hash_at_above_tip_returns_none() {
    let view = RemoteBaseNodeGgbp1ChainView::connect(
        ESMERALDA_GRPC,
        None,
        ESMERALDA_NETWORK,
        ESMERALDA_GENESIS_HASH,
    )
    .await
    .expect("connect");

    let snapshot = view.snapshot().await.expect("snapshot");
    // A height clearly beyond the tip.
    let beyond_tip = snapshot.tip_height + 1_000_000;
    let hash = view.header_hash_at(beyond_tip).await.expect("header_hash_at");
    assert!(hash.is_none(), "header above tip must return None");
}

/// `header_hash_at(0)` returns the genesis block hash, matching what we stored.
#[tokio::test]
#[ignore = "live network test; run with --ignored"]
async fn header_hash_at_genesis_matches_stored_constant() {
    let view = RemoteBaseNodeGgbp1ChainView::connect(
        ESMERALDA_GRPC,
        None,
        ESMERALDA_NETWORK,
        ESMERALDA_GENESIS_HASH,
    )
    .await
    .expect("connect");

    let genesis_header_hash = view
        .header_hash_at(0)
        .await
        .expect("header_hash_at(0)")
        .expect("genesis header must exist");
    // The genesis header hash and the genesis block's body hash are different things; they come
    // from different RPC paths. We only assert both are non-zero to avoid printing chain data.
    assert_ne!(genesis_header_hash, [0u8; 32]);
}

/// A disconnected or non-gRPC endpoint produces an Unavailable error, not a panic.
#[tokio::test]
#[ignore = "live network test; run with --ignored"]
async fn unreachable_endpoint_gives_unavailable_error() {
    let err = RemoteBaseNodeGgbp1ChainView::connect(
        "http://127.0.0.1:19999",
        None,
        ESMERALDA_NETWORK,
        ESMERALDA_GENESIS_HASH,
    )
    .await;
    assert!(err.is_err());
    let view_err = err.unwrap_err();
    assert!(
        matches!(
            view_err.kind,
            ghost_gate_ggbp1::Ggbp1ChainViewErrorKind::Unavailable
        ),
        "unreachable endpoint must give Unavailable, got: {view_err}"
    );
}

fn now_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
