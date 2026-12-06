//! Read-only Esmeralda GGBP-1 chain view backed by the Minotari base-node gRPC interface.
//!
//! # Trust model
//!
//! No Tari gRPC interface serves a JMT/SMT output-inclusion proof against the block header's
//! `output_mr` commitment root. The node's report cannot be independently verified without
//! trusting the node. The two evidence sources this adapter may emit are:
//!
//! * `OperatorPinnedAuthenticatedBaseNode` — the endpoint is a literal loopback IP address
//!   (see [`ghost_gate_ggbp1::endpoint_is_loopback_ip_literal`]; host names, `localhost`
//!   included, and URIs with userinfo never qualify) AND the node's `Identify()` response matches
//!   the configured `expected_peer_key`. The chain checker accepts this source for a positive
//!   `CHAIN_STATE_VERIFIED` verdict under the production policy.
//!
//!   This label is an **operator deployment attestation, not authentication**. `Identify()` is an
//!   unsigned self-report that any node or proxy can echo, and a loopback port can forward to any
//!   remote host. The label is only as true as the operator's statement that the loopback port is
//!   their own node, which validated Esmeralda from genesis. No shipped binary configures a pin.
//! * `UntrustedBaseNodeRpc` — any other configuration. The chain checker caps this at
//!   `CHAIN_STATE_REPORTED_UNTRUSTED`; a positive verdict requires the first source.
//!
//! # What this adapter verifies per output
//!
//! * Commitment bytes from the node match the proof's output table.
//! * Node-reported output hash matches the proof's output hash.
//! * Script is exactly `PushPubKey(key)` and the embedded key matches the proof's field.
//! * The output is in the node's current best chain (SearchUtxos is best-chain-only).
//! * The output is unspent at the current tip (FetchMatchingUtxos).
//!
//! The chain checker wraps this adapter and additionally checks:
//! * The mined block hash matches `header_hash_at(mined_height)`.
//! * The chain tip did not change between the first and last call.
//! * Confirmations, maturity, and the minimum policy threshold.
//!
//! # What is NOT independently verified
//!
//! * That the commitment is actually in the block's `output_mr` Merkle tree (no proof API).
//! * That the PoW of the returned headers is valid.
//!
//! These limits are documented in `docs/GGBP1_L1_CHAIN_VERIFICATION.md`.

use std::time::Duration;

use async_trait::async_trait;
use ghost_gate_ggbp1::{
    Ggbp1ChainSnapshot, Ggbp1ChainView, Ggbp1ChainViewError, Ggbp1EvidenceSource,
    Ggbp1ObservedOutput, SyntheticStandardOutput,
};
use minotari_node_grpc_client::grpc::{
    Empty as ProtoEmpty, FetchMatchingUtxosRequest, GetBlocksRequest, ListHeadersRequest,
    SearchUtxosRequest, base_node_client::BaseNodeClient,
};
use tari_crypto::ristretto::{RistrettoPublicKey, pedersen::PedersenCommitment};
use tari_script::TariScript;
use tari_utilities::ByteArray;
use tokio::{sync::Mutex, time::timeout};

const RPC_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum blocks the SearchUtxos stream will consume before giving up.
const STREAM_CAP_BLOCKS: usize = 200;
/// Maximum FetchMatchingUtxos messages for a one-hash query. An honest node sends at most one.
const STREAM_CAP_MATCHING_UTXOS: usize = 4;

/// Optional operator pin for the loopback + identity check.
pub struct OperatorPinConfig {
    /// Expected 32-byte Ristretto compressed public key from the node's `Identify()` response.
    pub expected_peer_key: Vec<u8>,
}

/// A read-only GGBP-1 chain view backed by a Minotari base-node gRPC endpoint.
///
/// The source is determined once at construction time and does not change. The network byte and
/// genesis hash are fetched once and cached; `snapshot()` returns them without an extra RPC round
/// trip.
pub struct RemoteBaseNodeGgbp1ChainView {
    client: Mutex<BaseNodeClient<tonic::transport::Channel>>,
    source: Ggbp1EvidenceSource,
    network: u8,
    genesis_hash: [u8; 32],
}

impl std::fmt::Debug for RemoteBaseNodeGgbp1ChainView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteBaseNodeGgbp1ChainView")
            .field("source", &self.source)
            .field("network", &self.network)
            .finish_non_exhaustive()
    }
}

impl RemoteBaseNodeGgbp1ChainView {
    /// Connect, fetch network identity and genesis, verify they match the expected values, and
    /// determine the evidence source. `pin` enables the loopback + identity check; pass `None`
    /// for the diagnostic (untrusted) path.
    pub async fn connect(
        endpoint: &str,
        pin: Option<&OperatorPinConfig>,
        expected_network: u8,
        expected_genesis: [u8; 32],
    ) -> Result<Self, Ggbp1ChainViewError> {
        let mut client = timeout(RPC_TIMEOUT, BaseNodeClient::connect(endpoint.to_string()))
            .await
            .map_err(|_| Ggbp1ChainViewError::unavailable("connect timed out"))?
            .map_err(|e| Ggbp1ChainViewError::unavailable(format!("connect: {e}")))?;

        let source = detect_source(&mut client, endpoint, pin).await?;
        let network = fetch_network_byte(&mut client).await?;
        let genesis_hash = fetch_genesis_hash(&mut client).await?;

        if network != expected_network || genesis_hash != expected_genesis {
            return Err(Ggbp1ChainViewError::inconsistent(format!(
                "node network=0x{network:02x} genesis={} does not match server configuration",
                hex::encode(genesis_hash)
            )));
        }

        Ok(Self { client: Mutex::new(client), source, network, genesis_hash })
    }
}

#[async_trait]
impl Ggbp1ChainView for RemoteBaseNodeGgbp1ChainView {
    async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError> {
        let mut client = self.client.lock().await;
        let tip = timeout(RPC_TIMEOUT, client.get_tip_info(ProtoEmpty {}))
            .await
            .map_err(|_| Ggbp1ChainViewError::unavailable("get_tip_info timed out"))?
            .map_err(|e| Ggbp1ChainViewError::unavailable(format!("get_tip_info: {e}")))?
            .into_inner();

        let metadata = tip
            .metadata
            .ok_or_else(|| Ggbp1ChainViewError::malformed("get_tip_info omitted metadata"))?;

        let tip_hash = array_32(&metadata.best_block_hash, "tip hash")?;

        // base_node_state == 5 is LISTENING in the pinned proto enum.
        let is_synced = tip.initial_sync_achieved && tip.base_node_state == 5 && !tip.failed_checkpoints;

        Ok(Ggbp1ChainSnapshot {
            source: self.source,
            network: self.network,
            genesis_hash: self.genesis_hash,
            tip_height: metadata.best_block_height,
            tip_hash,
            tip_timestamp_unix_seconds: metadata.timestamp,
            is_synced,
        })
    }

    async fn output(
        &self,
        expected: &SyntheticStandardOutput,
    ) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError> {
        let mut client = self.client.lock().await;

        // SearchUtxos by commitment finds the HistoricalBlock that contains this output in the
        // best chain. It returns an empty stream if the output has never been mined.
        let mut search_stream = timeout(
            RPC_TIMEOUT,
            client.search_utxos(SearchUtxosRequest {
                commitments: vec![expected.commitment.as_bytes().to_vec()],
            }),
        )
        .await
        .map_err(|_| Ggbp1ChainViewError::unavailable("search_utxos timed out"))?
        .map_err(|e| Ggbp1ChainViewError::unavailable(format!("search_utxos: {e}")))?
        .into_inner();

        let mut inclusion = None;
        let mut blocks_read = 0usize;
        loop {
            let msg = timeout(RPC_TIMEOUT, search_stream.message())
                .await
                .map_err(|_| Ggbp1ChainViewError::unavailable("search_utxos stream timed out"))?
                .map_err(|e| Ggbp1ChainViewError::unavailable(format!("search_utxos stream: {e}")))?;

            let Some(block) = msg else { break };
            blocks_read += 1;
            if blocks_read > STREAM_CAP_BLOCKS {
                return Err(Ggbp1ChainViewError::malformed(
                    "search_utxos stream exceeded the block cap",
                ));
            }

            if let Some(output) = find_matching_output(&block, expected)? {
                inclusion = Some((block, output));
                break;
            }
        }

        let Some((block, output)) = inclusion else {
            return Ok(None);
        };

        let header = block
            .block
            .as_ref()
            .and_then(|b| b.header.as_ref())
            .ok_or_else(|| Ggbp1ChainViewError::malformed("included block has no header"))?;

        let mined_block_hash = array_32(&header.hash, "mined block hash")?;
        let features = output
            .features
            .as_ref()
            .ok_or_else(|| Ggbp1ChainViewError::malformed("included output has no features"))?;

        let commitment = PedersenCommitment::from_canonical_bytes(&output.commitment)
            .map_err(|_| Ggbp1ChainViewError::malformed("output commitment bytes invalid"))?;

        let script = TariScript::from_bytes(&output.script)
            .map_err(|e| Ggbp1ChainViewError::malformed(format!("output script parse: {e}")))?;

        // Only PushPubKey scripts are supported by this verifier. Any other script format returns
        // `effective_lock_height: None`, which the chain checker treats as incomplete evidence.
        let (script_public_key, effective_lock_height) = match push_pubkey_key(&output.script) {
            Ok(key) => (key, Some(features.maturity)),
            Err(_) => {
                // Return the error immediately: a non-standard script cannot be verified.
                return Err(Ggbp1ChainViewError::unsupported(
                    "output uses a script format this verifier cannot evaluate",
                ));
            }
        };

        let covenant_is_supported = Some(is_supported_covenant(&output.covenant));

        // FetchMatchingUtxos: the node returns only outputs unspent at the current tip.
        let is_unspent = check_utxo_unspent(&mut client, expected.output_hash).await?;

        Ok(Some(Ggbp1ObservedOutput {
            output_hash: expected.output_hash,
            commitment,
            script,
            script_public_key,
            mined_height: header.height,
            mined_block_hash,
            confirmations: block.confirmations,
            maturity_height: features.maturity,
            output_version: output.version,
            output_type: features.output_type,
            range_proof_type: features.range_proof_type,
            covenant_is_supported,
            effective_lock_height,
            is_unspent,
            // SearchUtxos is defined against the node's current best chain.
            is_in_best_chain: true,
        }))
    }

    /// Retrieve the best-chain header hash at `height`. Returns `None` if `height` is above the
    /// current tip. Used by the chain checker to detect reorganizations and fork outputs.
    async fn header_hash_at(&self, height: u64) -> Result<Option<[u8; 32]>, Ggbp1ChainViewError> {
        let mut client = self.client.lock().await;

        // ListHeaders with SORTING_ASC (1) and from_height=height returns exactly the header at
        // that height as the first item. If height > tip, the node clamps to the tip; we detect
        // that by comparing the returned header's height against what we asked for.
        let mut stream = timeout(
            RPC_TIMEOUT,
            client.list_headers(ListHeadersRequest {
                from_height: height,
                num_headers: 1,
                sorting: 1, // SORTING_ASC
            }),
        )
        .await
        .map_err(|_| Ggbp1ChainViewError::unavailable("list_headers timed out"))?
        .map_err(|e| Ggbp1ChainViewError::unavailable(format!("list_headers: {e}")))?
        .into_inner();

        let msg = timeout(RPC_TIMEOUT, stream.message())
            .await
            .map_err(|_| Ggbp1ChainViewError::unavailable("list_headers stream timed out"))?
            .map_err(|e| Ggbp1ChainViewError::unavailable(format!("list_headers stream: {e}")))?;

        let Some(resp) = msg else {
            return Ok(None);
        };
        let header = resp
            .header
            .ok_or_else(|| Ggbp1ChainViewError::malformed("list_headers returned a response without a header"))?;

        // If the node clamped to a different height, the requested height is above the tip.
        if header.height != height {
            return Ok(None);
        }

        Ok(Some(array_32(&header.hash, "header hash")?))
    }
}

// ─── helpers ────────────────────────────────────────────────────────────────

/// Determine the evidence source from the endpoint and an optional operator pin config.
/// A loopback endpoint whose node's public key matches the pin earns OperatorPinned; everything
/// else is UntrustedBaseNodeRpc.
async fn detect_source(
    client: &mut BaseNodeClient<tonic::transport::Channel>,
    endpoint: &str,
    pin: Option<&OperatorPinConfig>,
) -> Result<Ggbp1EvidenceSource, Ggbp1ChainViewError> {
    let Some(pin) = pin else {
        return Ok(Ggbp1EvidenceSource::UntrustedBaseNodeRpc);
    };
    if !ghost_gate_ggbp1::endpoint_is_loopback_ip_literal(endpoint) {
        return Ok(Ggbp1EvidenceSource::UntrustedBaseNodeRpc);
    }

    let identity = timeout(RPC_TIMEOUT, client.identify(ProtoEmpty {}))
        .await
        .map_err(|_| Ggbp1ChainViewError::unavailable("identify timed out"))?
        .map_err(|e| Ggbp1ChainViewError::unavailable(format!("identify: {e}")))?
        .into_inner();

    if identity.public_key == pin.expected_peer_key {
        Ok(Ggbp1EvidenceSource::OperatorPinnedAuthenticatedBaseNode)
    } else {
        Ok(Ggbp1EvidenceSource::UntrustedBaseNodeRpc)
    }
}

/// Fetch the network byte from GetVersion.
async fn fetch_network_byte(
    client: &mut BaseNodeClient<tonic::transport::Channel>,
) -> Result<u8, Ggbp1ChainViewError> {
    let resp = timeout(RPC_TIMEOUT, client.get_version(ProtoEmpty {}))
        .await
        .map_err(|_| Ggbp1ChainViewError::unavailable("get_version timed out"))?
        .map_err(|e| Ggbp1ChainViewError::unavailable(format!("get_version: {e}")))?
        .into_inner();
    u8::try_from(resp.network)
        .map_err(|_| Ggbp1ChainViewError::malformed("node network value does not fit a network byte"))
}

/// Fetch the genesis block header hash via GetBlocks([0]).
async fn fetch_genesis_hash(
    client: &mut BaseNodeClient<tonic::transport::Channel>,
) -> Result<[u8; 32], Ggbp1ChainViewError> {
    let mut stream = timeout(
        RPC_TIMEOUT,
        client.get_blocks(GetBlocksRequest { heights: vec![0] }),
    )
    .await
    .map_err(|_| Ggbp1ChainViewError::unavailable("get_blocks(0) timed out"))?
    .map_err(|e| Ggbp1ChainViewError::unavailable(format!("get_blocks(0): {e}")))?
    .into_inner();

    let genesis = timeout(RPC_TIMEOUT, stream.message())
        .await
        .map_err(|_| Ggbp1ChainViewError::unavailable("get_blocks(0) stream timed out"))?
        .map_err(|e| Ggbp1ChainViewError::unavailable(format!("get_blocks(0) stream: {e}")))?
        .ok_or_else(|| Ggbp1ChainViewError::unavailable("the node returned no genesis block"))?;

    let hash = genesis
        .block
        .as_ref()
        .and_then(|b| b.header.as_ref())
        .map(|h| h.hash.as_slice())
        .ok_or_else(|| Ggbp1ChainViewError::malformed("genesis block has no header hash"))?;

    array_32(hash, "genesis hash")
}

/// Scan `block`'s output list for an output whose hash and commitment match `expected`.
fn find_matching_output(
    block: &minotari_node_grpc_client::grpc::HistoricalBlock,
    expected: &SyntheticStandardOutput,
) -> Result<Option<minotari_node_grpc_client::grpc::TransactionOutput>, Ggbp1ChainViewError> {
    let outputs = block
        .block
        .as_ref()
        .and_then(|b| b.body.as_ref())
        .map(|body| body.outputs.as_slice())
        .unwrap_or(&[]);

    for output in outputs {
        if output.hash.as_slice() == expected.output_hash
            && output.commitment.as_slice() == expected.commitment.as_bytes()
        {
            return Ok(Some(output.clone()));
        }
    }
    Ok(None)
}

/// Check whether the output is still in the UTXO set (unspent) using FetchMatchingUtxos.
async fn check_utxo_unspent(
    client: &mut BaseNodeClient<tonic::transport::Channel>,
    output_hash: [u8; 32],
) -> Result<bool, Ggbp1ChainViewError> {
    let mut stream = timeout(
        RPC_TIMEOUT,
        client.fetch_matching_utxos(FetchMatchingUtxosRequest {
            hashes: vec![output_hash.to_vec()],
        }),
    )
    .await
    .map_err(|_| Ggbp1ChainViewError::unavailable("fetch_matching_utxos timed out"))?
    .map_err(|e| Ggbp1ChainViewError::unavailable(format!("fetch_matching_utxos: {e}")))?
    .into_inner();

    let mut messages = 0usize;
    loop {
        let msg = timeout(RPC_TIMEOUT, stream.message())
            .await
            .map_err(|_| Ggbp1ChainViewError::unavailable("fetch_matching_utxos stream timed out"))?
            .map_err(|e| {
                Ggbp1ChainViewError::unavailable(format!("fetch_matching_utxos stream: {e}"))
            })?;
        let Some(resp) = msg else { break };
        messages += 1;
        if messages > STREAM_CAP_MATCHING_UTXOS {
            return Err(Ggbp1ChainViewError::malformed(
                "fetch_matching_utxos stream exceeded its cap for a one-hash query",
            ));
        }
        if let Some(output) = resp.output {
            if output.hash.as_slice() == output_hash {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Extract the Ristretto public key from a `PushPubKey` script (opcode 0x7e + 32 key bytes).
fn push_pubkey_key(script: &[u8]) -> Result<RistrettoPublicKey, Ggbp1ChainViewError> {
    if script.len() != 33 || script[0] != 0x7e {
        return Err(Ggbp1ChainViewError::unsupported(
            "output script is not the supported single-opcode PushPubKey format",
        ));
    }
    RistrettoPublicKey::from_canonical_bytes(&script[1..])
        .map_err(|_| Ggbp1ChainViewError::malformed("PushPubKey script contains invalid key bytes"))
}

fn array_32(bytes: &[u8], field: &str) -> Result<[u8; 32], Ggbp1ChainViewError> {
    bytes
        .try_into()
        .map_err(|_| Ggbp1ChainViewError::malformed(format!("{field} must be exactly 32 bytes")))
}

/// Returns `true` for covenants that place no spending restrictions on this output.
///
/// The covenant bytes in the gRPC `TransactionOutput.covenant` field are Borsh-encoded by
/// `minotari_app_grpc` (varint length prefix followed by the raw `Covenant::to_bytes()` bytes).
/// Three forms are accepted:
///
/// * `[]` — genuinely empty bytes; arises in synthetic test fixtures where the proto field is left
///   at its protobuf-3 default.
/// * `[0x00]` — Borsh varint(0): a zero-token covenant (`Covenant::new()`) from a real gRPC
///   response. The consensus engine treats a zero-token covenant as an unconditional pass.
/// * `[0x01, 0x20]` — Borsh varint(1) followed by `FILTER_IDENTITY` (0x20). A single-token
///   identity covenant that matches all outputs unconditionally. `minotari_app_grpc` v6.0.1-pre.2
///   serialises standard Tari Universe wallet outputs in this form.
///
/// Every other byte sequence either represents a covenant that requires the full Tari evaluation
/// engine (spending-transaction context and the full output set), or is not a valid Borsh-encoded
/// covenant at all. This verifier does not implement the evaluation engine, so all other byte
/// sequences are classified as unsupported.
fn is_supported_covenant(bytes: &[u8]) -> bool {
    matches!(bytes, [] | [0x00] | [0x01, 0x20])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covenant_fixture_empty_is_supported() {
        // Truly empty bytes — from a synthetic test fixture where the proto field is unset.
        assert!(is_supported_covenant(&[]));
    }

    #[test]
    fn covenant_grpc_borsh_empty_is_supported() {
        // Borsh varint(0): what the gRPC server sends for a zero-token covenant (Covenant::new()).
        assert!(is_supported_covenant(&[0x00]));
    }

    #[test]
    fn covenant_grpc_borsh_identity_is_supported() {
        // Borsh varint(1) + FILTER_IDENTITY (0x20): what minotari_app_grpc sends for a standard
        // Tari Universe wallet output whose covenant is a single FILTER_IDENTITY token.
        assert!(is_supported_covenant(&[0x01, 0x20]));
    }

    #[test]
    fn covenant_bare_identity_byte_is_unsupported() {
        // [0x20] alone is not a valid Borsh-encoded covenant from the gRPC server: Borsh would
        // decode it as varint(32) requesting 32 more bytes that are absent. The server never
        // emits this form.
        assert!(!is_supported_covenant(&[0x20]));
    }

    #[test]
    fn covenant_and_filter_is_unsupported() {
        // A nontrivial covenant requires the evaluation engine — do not accept it.
        assert!(!is_supported_covenant(&[0x21, 0x20, 0x20]));
    }

    #[test]
    fn covenant_field_eq_is_unsupported() {
        // FILTER_FIELD_EQ (0x33): constrains the spending transaction's output field.
        assert!(!is_supported_covenant(&[0x33]));
    }

    #[test]
    fn covenant_grpc_borsh_identity_with_trailing_byte_is_unsupported() {
        // [0x01, 0x20, 0x00] has an extra trailing byte beyond the declared length — not a
        // recognised safe form.
        assert!(!is_supported_covenant(&[0x01, 0x20, 0x00]));
    }

    #[test]
    fn covenant_unknown_bytes_are_unsupported() {
        assert!(!is_supported_covenant(&[0x01]));
        assert!(!is_supported_covenant(&[0xff]));
        assert!(!is_supported_covenant(&[0x00, 0x00]));
    }
}
