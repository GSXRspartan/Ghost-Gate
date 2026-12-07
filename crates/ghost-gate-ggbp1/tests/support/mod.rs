//! Shared fixtures for the GGBP-1 server and adversarial tests.
//!
//! Everything here is synthetic: deterministic test keys, in-memory outputs and a scriptable
//! chain view. Nothing reaches a wallet or a network, and no assertion prints proof bytes.
#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use ghost_gate_ggbp1::{
    ESMERALDA_GENESIS_HASH, ESMERALDA_NETWORK, Ggbp1ChainPolicy, Ggbp1ChainSnapshot, Ggbp1ChainView,
    Ggbp1ChainViewError, Ggbp1ChallengeRequest, Ggbp1EvidenceSource, Ggbp1GateBinding,
    Ggbp1ObservedOutput, Ggbp1TestServer, Ggbp1WireProof, SyntheticOutputWitness,
    SyntheticStandardOutput, SyntheticSubjectWitness, gate_configuration_version, gate_id_bytes,
    prove_synthetic,
};
use tari_crypto::{
    keys::PublicKey,
    ristretto::{RistrettoPublicKey, RistrettoSecretKey},
};

pub const GATE_ID: &str = "xtmtest";
pub const OTHER_GATE_ID: &str = "xtmother";
pub const THRESHOLD: u64 = 1_000_000;
pub const NOW: u64 = 1_800_000_000;
pub const MINED_HEIGHT: u64 = 100;
pub const MINED_BLOCK: [u8; 32] = [7u8; 32];
pub const TIP_HEIGHT: u64 = 104;
pub const TIP_HASH: [u8; 32] = [9u8; 32];

pub fn subject_secret() -> RistrettoSecretKey {
    RistrettoSecretKey::from(11u64)
}

pub fn other_subject_secret() -> RistrettoSecretKey {
    RistrettoSecretKey::from(12u64)
}

/// Two outputs worth 600,000 + 500,000 µXTM: enough for the 1,000,000 threshold together, not
/// alone.
pub fn outputs() -> Vec<SyntheticOutputWitness> {
    vec![
        SyntheticOutputWitness::new([1u8; 32], 600_000, RistrettoSecretKey::from(21u64), RistrettoSecretKey::from(31u64)),
        SyntheticOutputWitness::new([2u8; 32], 500_000, RistrettoSecretKey::from(22u64), RistrettoSecretKey::from(32u64)),
    ]
}

pub fn public_outputs() -> Vec<SyntheticStandardOutput> {
    outputs().into_iter().map(|witness| witness.public).collect()
}

pub fn request_for(subject: &RistrettoSecretKey, gate: &str, threshold: u64) -> Ggbp1ChallengeRequest {
    Ggbp1ChallengeRequest {
        subject_id: [3u8; 16],
        origin_hash: [4u8; 32],
        subject_authentication_public_key: RistrettoPublicKey::from_secret_key(subject),
        gate_id: gate_id_bytes(gate),
        gate_configuration_version: gate_configuration_version(gate, threshold, ESMERALDA_NETWORK),
        threshold_micro_xtm: threshold,
        requested_ttl_seconds: 60,
    }
}

pub fn request() -> Ggbp1ChallengeRequest {
    request_for(&subject_secret(), GATE_ID, THRESHOLD)
}

pub fn binding_for(gate: &str, threshold: u64) -> Ggbp1GateBinding {
    Ggbp1GateBinding {
        gate_id: gate_id_bytes(gate),
        gate_configuration_version: gate_configuration_version(gate, threshold, ESMERALDA_NETWORK),
        threshold_micro_xtm: threshold,
    }
}

pub fn binding() -> Ggbp1GateBinding {
    binding_for(GATE_ID, THRESHOLD)
}

pub fn response_for(
    challenge: ghost_gate_ggbp1::Ggbp1Challenge,
    subject: &RistrettoSecretKey,
    witnesses: &[SyntheticOutputWitness],
) -> Vec<u8> {
    let subject = SyntheticSubjectWitness::new(subject.clone());
    let proof = prove_synthetic(&challenge, &subject, witnesses).unwrap();
    Ggbp1WireProof { challenge, proof }.to_bytes().unwrap()
}

pub fn proof_response(challenge: ghost_gate_ggbp1::Ggbp1Challenge) -> Vec<u8> {
    response_for(challenge, &subject_secret(), &outputs())
}

/// Honest chain evidence for `output`: mined at height 100 in block `MINED_BLOCK`, five
/// confirmations at tip 104, unspent, standard format.
pub fn observed(output: &SyntheticStandardOutput) -> Ggbp1ObservedOutput {
    Ggbp1ObservedOutput {
        output_hash: output.output_hash,
        commitment: output.commitment.clone(),
        script: output.script.clone(),
        script_public_key: output.script_public_key.clone(),
        mined_height: MINED_HEIGHT,
        mined_block_hash: MINED_BLOCK,
        confirmations: TIP_HEIGHT - MINED_HEIGHT + 1,
        maturity_height: MINED_HEIGHT,
        output_version: 0,
        output_type: 0,
        range_proof_type: 0,
        covenant_is_supported: Some(true),
        effective_lock_height: Some(MINED_HEIGHT),
        is_unspent: true,
        is_in_best_chain: true,
    }
}

pub fn snapshot(source: Ggbp1EvidenceSource) -> Ggbp1ChainSnapshot {
    Ggbp1ChainSnapshot {
        source,
        network: ESMERALDA_NETWORK,
        genesis_hash: ESMERALDA_GENESIS_HASH,
        tip_height: TIP_HEIGHT,
        tip_hash: TIP_HASH,
        tip_timestamp_unix_seconds: NOW,
        is_synced: true,
    }
}

/// The mutable state behind a [`ScriptedChain`].
pub struct Script {
    pub snapshot: Ggbp1ChainSnapshot,
    pub outputs: BTreeMap<[u8; 32], Ggbp1ObservedOutput>,
    pub headers: BTreeMap<u64, [u8; 32]>,
    /// Every call fails with this error while it is set (a disconnected or broken node).
    pub failure: Option<Ggbp1ChainViewError>,
    /// After the first snapshot of a check, report this tip instead (a block arrives mid-check).
    pub tip_after_first_snapshot: Option<[u8; 32]>,
    pub snapshot_calls: usize,
}

/// A chain view whose answers a test can change between and during checks.
pub struct ScriptedChain {
    script: Mutex<Script>,
}

impl ScriptedChain {
    /// A synced chain that holds every output of [`outputs`] honestly.
    pub fn honest(source: Ggbp1EvidenceSource) -> Arc<Self> {
        let outputs = public_outputs()
            .iter()
            .map(|output| (output.output_hash, observed(output)))
            .collect();
        Self::with(source, outputs)
    }

    /// A synced chain that holds none of the proved outputs.
    pub fn empty(source: Ggbp1EvidenceSource) -> Arc<Self> {
        Self::with(source, BTreeMap::new())
    }

    fn with(source: Ggbp1EvidenceSource, outputs: BTreeMap<[u8; 32], Ggbp1ObservedOutput>) -> Arc<Self> {
        let headers = BTreeMap::from([(MINED_HEIGHT, MINED_BLOCK), (TIP_HEIGHT, TIP_HASH)]);
        Arc::new(Self {
            script: Mutex::new(Script {
                snapshot: snapshot(source),
                outputs,
                headers,
                failure: None,
                tip_after_first_snapshot: None,
                snapshot_calls: 0,
            }),
        })
    }

    pub fn edit(&self, change: impl FnOnce(&mut Script)) {
        change(&mut self.script.lock().unwrap());
    }

    pub fn edit_output(&self, output_hash: [u8; 32], change: impl FnOnce(&mut Ggbp1ObservedOutput)) {
        self.edit(|script| change(script.outputs.get_mut(&output_hash).expect("known output")));
    }

    /// Advances the honest chain by `blocks`, keeping every earlier header.
    pub fn advance(&self, blocks: u64) {
        self.edit(|script| {
            for _ in 0..blocks {
                script.snapshot.tip_height += 1;
                let mut hash = [0u8; 32];
                hash[..8].copy_from_slice(&script.snapshot.tip_height.to_le_bytes());
                hash[31] = 0xab;
                script.snapshot.tip_hash = hash;
                script.headers.insert(script.snapshot.tip_height, hash);
            }
            let tip = script.snapshot.tip_height;
            for output in script.outputs.values_mut() {
                output.confirmations = tip - output.mined_height + 1;
            }
        });
    }
}

#[async_trait]
impl Ggbp1ChainView for ScriptedChain {
    async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError> {
        let mut script = self.script.lock().unwrap();
        if let Some(error) = &script.failure {
            return Err(error.clone());
        }
        script.snapshot_calls += 1;
        let mut snapshot = script.snapshot.clone();
        if let Some(moved) = script.tip_after_first_snapshot {
            if script.snapshot_calls > 1 {
                snapshot.tip_hash = moved;
            }
        }
        Ok(snapshot)
    }

    async fn output(
        &self,
        expected: &SyntheticStandardOutput,
    ) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError> {
        let script = self.script.lock().unwrap();
        if let Some(error) = &script.failure {
            return Err(error.clone());
        }
        Ok(script.outputs.get(&expected.output_hash).cloned())
    }

    async fn header_hash_at(&self, height: u64) -> Result<Option<[u8; 32]>, Ggbp1ChainViewError> {
        let script = self.script.lock().unwrap();
        if let Some(error) = &script.failure {
            return Err(error.clone());
        }
        Ok(script.headers.get(&height).copied())
    }
}

pub fn server(policy: Ggbp1ChainPolicy, chain: Option<Arc<dyn Ggbp1ChainView>>) -> Ggbp1TestServer {
    Ggbp1TestServer::new_for_tests(ESMERALDA_NETWORK, ESMERALDA_GENESIS_HASH, policy, chain)
}

/// A server with the production-shaped policy (five confirmations, ten-minute tip age, operator
/// node required) over `chain`. Uses `new_for_tests` so the minimum output age guard is
/// disabled (0 blocks); low-confirmation synthetic fixtures can still exercise claim logic.
/// Production bridges call `new_authenticated` directly, which enforces the 100-block guard.
pub fn authenticated_server(chain: Arc<ScriptedChain>) -> Ggbp1TestServer {
    Ggbp1TestServer::new_for_tests(
        ESMERALDA_NETWORK,
        ESMERALDA_GENESIS_HASH,
        Ggbp1ChainPolicy::esmeralda_authenticated_node(),
        Some(chain as Arc<dyn Ggbp1ChainView>),
    )
}
