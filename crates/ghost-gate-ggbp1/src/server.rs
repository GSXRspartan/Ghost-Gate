//! A bounded, in-memory GGBP-1 v3 test-gate server.
//!
//! It preserves the order a real integration must keep: a server-issued challenge, a canonical
//! response parse, public cryptographic verification, an explicit chain-evidence step, atomic
//! single use, and output registration. Its success values are named so no caller can mistake
//! them for authorization, and it exposes no method that returns a Ghost Gate session.

use std::{collections::BTreeMap, sync::Arc};

use rand::{Rng, RngExt};
use sha2::{Digest, Sha256};
use tari_crypto::ristretto::RistrettoPublicKey;
use tari_utilities::ByteArray;
use thiserror::Error;
use tokio::sync::Mutex;

use crate::chain::{
    Ggbp1ChainChecker, Ggbp1ChainError, Ggbp1ChainEvidence, Ggbp1ChainEvidenceState, Ggbp1ChainPolicy,
    Ggbp1ChainView, Ggbp1ChainViewError, Ggbp1EvidenceSource, check_distinct_commitments,
};
use crate::challenge::{CHALLENGE_BYTES, ChallengeError, encode_challenge};
use crate::v3::{
    GGBP1_MAX_PROOF_BYTES, Ggbp1Challenge, Ggbp1Error, Ggbp1WireProof, expected_commitment_generator_fingerprint,
    verify_synthetic,
};

const MAX_CHALLENGES: usize = 64;
const MAX_CONCURRENT_VERIFICATIONS: usize = 2;
/// The most output claims kept at once. A full table refuses new claims rather than evicting
/// live ones, so flooding it can only deny service, never free another subject's output.
const MAX_OUTPUT_CLAIMS: usize = 4096;
/// How long a proved output stays bound to the subject that proved it.
pub const GGBP1_OUTPUT_CLAIM_TTL_SECONDS: u64 = 24 * 60 * 60;
/// The longest one proof's chain-evidence collection may take, across every remote call.
pub const GGBP1_CHAIN_CHECK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
/// Minimum number of confirmations an output must have before its proof can record a claim.
/// Belt-and-suspenders against borrowed-coin attacks: an output must be at least this many
/// blocks deep before we bind a claim to it. The chain policy's `minimum_confirmations` (5 for
/// finality) is a separate gate that fires first; this 100-block floor prevents a prover from
/// borrowing coins for a single block, proving ownership, then returning them.
pub const GGBP1_MIN_OUTPUT_AGE_BLOCKS: u64 = 100;
const MAX_RESPONSE_BYTES: usize = 6 + 1 + CHALLENGE_BYTES + 1
    + crate::v3::GGBP1_MAX_OUTPUTS
        * (32 + 32 + crate::v3::GGBP1_STANDARD_SCRIPT_BYTES + 32 + 64)
    + 64
    + 32
    + 2
    + GGBP1_MAX_PROOF_BYTES;

/// The subject and gate binding a caller asks the server to put in a challenge.
#[derive(Clone, Debug)]
pub struct Ggbp1ChallengeRequest {
    pub subject_id: [u8; 16],
    pub origin_hash: [u8; 32],
    pub subject_authentication_public_key: RistrettoPublicKey,
    pub gate_id: [u8; 16],
    pub gate_configuration_version: u64,
    pub threshold_micro_xtm: u64,
    pub requested_ttl_seconds: u64,
}

/// The gate a response is being submitted to, as the caller's route resolves it now. A response
/// whose challenge was issued for another gate, configuration, or threshold is refused before
/// verification and leaves that challenge untouched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ggbp1GateBinding {
    pub gate_id: [u8; 16],
    pub gate_configuration_version: u64,
    pub threshold_micro_xtm: u64,
}

/// A server-issued challenge and its exact wallet-facing encoding.
#[derive(Clone, Debug)]
pub struct Ggbp1ChallengeView {
    pub challenge: Ggbp1Challenge,
    pub bytes: [u8; CHALLENGE_BYTES],
}

/// An audit-only classification of one proof. `authorized` is always false, and there is
/// deliberately no session field: no evidence state, `ChainStateVerified` included, is a grant.
#[derive(Clone, Debug)]
pub struct Ggbp1TestVerdict {
    /// What the chain layer established. Exactly one state applies.
    pub evidence_state: Ggbp1ChainEvidenceState,
    /// Always true in a verdict: a proof whose cryptography fails is an error, not a verdict.
    pub cryptography_valid: bool,
    pub authorized: bool,
    pub challenge_nonce: [u8; 32],
    pub gate_id: [u8; 16],
    pub gate_configuration_version: u64,
    pub threshold_micro_xtm: u64,
    /// Kept for the server's own bookkeeping. The bridge reports only their count.
    pub output_hashes: Vec<[u8; 32]>,
    /// The evidence source this server is configured to consult, or `None` without a chain view.
    pub chain_source: Option<Ggbp1EvidenceSource>,
    /// The confirmation depth the policy demanded, when a chain view is configured.
    pub minimum_confirmations: Option<u64>,
    /// The complete chain evidence, present only when every chain check passed.
    pub chain: Option<Ggbp1ChainEvidence>,
    /// Why the chain layer refused, when it did.
    pub chain_refusal: Option<Ggbp1ChainError>,
    pub checked_at_unix_seconds: u64,
    /// SHA-256 over the issued challenge, the response, the policy, the evidence and the state.
    /// Two verdicts share a digest only if they rest on the same proof and the same evidence.
    pub binding_digest: [u8; 32],
    /// The subject (wallet) authentication public key from the signed challenge. Used by the
    /// bridge-layer Telegram binding to verify that the proof came from the expected wallet.
    pub subject_key: [u8; 32],
    /// The origin hash from the signed challenge. Used by the bridge-layer Telegram binding to
    /// verify that the proof was bound to the expected relying origin.
    pub origin_hash: [u8; 32],
}

#[derive(Debug, Error)]
pub enum Ggbp1ServerError {
    #[error("the configured threshold must be nonzero")]
    ZeroThreshold,
    #[error("the subject authentication key is invalid")]
    InvalidSubjectKey,
    #[error("challenge ttl is zero or exceeds the configured maximum")]
    InvalidChallengeTtl,
    #[error("challenge expiry overflows the Unix timestamp range")]
    ExpiryOverflow,
    #[error("too many outstanding GGBP-1 challenges")]
    ChallengeCapacity,
    #[error("proof response exceeds the bounded experimental limit")]
    ResponseTooLarge,
    #[error("the response does not match a currently issued challenge")]
    ChallengeMismatch,
    #[error("the response's challenge was issued for a different gate, configuration, or threshold")]
    GateMismatch,
    #[error("the challenge nonce is unknown")]
    ChallengeNotFound,
    #[error("the challenge is expired")]
    ChallengeExpired,
    #[error("another request is already redeeming this challenge")]
    ChallengeInProgress,
    #[error("the challenge has already been redeemed")]
    ChallengeRedeemed,
    #[error("the proof lists the same output commitment more than once")]
    DuplicateCommitment,
    #[error("an output in this proof was proved by a different subject within the claim window")]
    OutputClaimedByAnotherSubject,
    #[error("too many outstanding GGBP-1 output claims")]
    ClaimCapacity,
    #[error("the output-claim store is unavailable")]
    ClaimStorageUnavailable,
    #[error(transparent)]
    ChallengeCodec(#[from] ChallengeError),
    #[error(transparent)]
    Proof(#[from] Ggbp1Error),
    #[error(transparent)]
    Chain(#[from] Ggbp1ChainError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChallengeLifecycle {
    Active,
    Redeeming,
    Redeemed,
}

#[derive(Clone)]
struct ChallengeEntry {
    challenge: Ggbp1Challenge,
    lifecycle: ChallengeLifecycle,
}

/// Which subject proved an output, until when. Keyed by commitment: the base layer's UTXO set
/// is keyed by commitment, so it is the output's identity even where no chain view checked the
/// proof's output hash.
#[derive(Clone)]
struct OutputClaim {
    subject_key: [u8; 32],
    expires_at_unix_seconds: u64,
}

/// Pluggable, durable output-claim storage.
///
/// The submission path records a claim for every output whose proof reached a claim-recording
/// evidence state, so a second subject cannot reuse an output that already backed a positive-shaped
/// verdict within the claim window. The default [`MemoryOutputClaimStore`] is process-local; a
/// deployment that needs the claim set to survive a restart injects a durable implementation (the
/// bridge's `SqliteOutputClaimStore`) via [`Ggbp1TestServer::with_claim_store`].
///
/// `try_claim` is the only operation the submission path calls. It runs synchronously under the
/// server's `ServerState` mutex, so a single process serializes claims; a durable store shared by
/// multiple processes is additionally responsible for its own cross-process atomicity.
///
/// Only `Send` is required, not `Sync`: the store is reached only through the `&mut` behind the
/// state mutex, and a durable backend may hold a `!Sync` database handle.
pub trait OutputClaimStore: Send {
    /// Atomically: expire stale claims, reject any cross-subject conflict, enforce the capacity
    /// bound, then bind every commitment in `commitments` to `subject_key` for the store's TTL. The
    /// same subject re-proving the same output is allowed and refreshes that claim's expiry.
    ///
    /// Returns `Err(OutputClaimedByAnotherSubject)` if any commitment is held by a different subject
    /// within the window, `Err(ClaimCapacity)` if the store is full, or
    /// `Err(ClaimStorageUnavailable)` if the backing store cannot complete the operation. The check
    /// and the insert are one atomic unit: on any error, nothing is recorded.
    fn try_claim(
        &mut self,
        commitments: &[[u8; 32]],
        subject_key: [u8; 32],
        now_unix_seconds: u64,
    ) -> Result<(), Ggbp1ServerError>;
}

/// In-memory claim store: fast, process-local, lost on restart. The default backend, used by tests
/// and by a single-process non-authorizing Lab. TTL and capacity are configurable so a test can
/// exercise expiry without waiting a real day.
pub struct MemoryOutputClaimStore {
    claims: BTreeMap<[u8; 32], OutputClaim>,
    ttl_seconds: u64,
    capacity: usize,
}

impl MemoryOutputClaimStore {
    /// A store with an explicit claim TTL and capacity bound.
    pub fn new(ttl_seconds: u64, capacity: usize) -> Self {
        Self { claims: BTreeMap::new(), ttl_seconds, capacity }
    }
}

impl Default for MemoryOutputClaimStore {
    /// The server defaults: a 24-hour claim window and the 4096-claim cap.
    fn default() -> Self { Self::new(GGBP1_OUTPUT_CLAIM_TTL_SECONDS, MAX_OUTPUT_CLAIMS) }
}

impl OutputClaimStore for MemoryOutputClaimStore {
    fn try_claim(
        &mut self,
        commitments: &[[u8; 32]],
        subject_key: [u8; 32],
        now_unix_seconds: u64,
    ) -> Result<(), Ggbp1ServerError> {
        self.claims.retain(|_, claim| claim.expires_at_unix_seconds > now_unix_seconds);
        if commitments.iter().any(|c| {
            self.claims.get(c).is_some_and(|claim| claim.subject_key != subject_key)
        }) {
            return Err(Ggbp1ServerError::OutputClaimedByAnotherSubject);
        }
        let new_claims = commitments.iter()
            .filter(|c| !self.claims.contains_key(*c)).count();
        if self.claims.len() + new_claims > self.capacity {
            return Err(Ggbp1ServerError::ClaimCapacity);
        }
        let expires_at = now_unix_seconds.saturating_add(self.ttl_seconds);
        for c in commitments {
            self.claims.insert(*c, OutputClaim { subject_key, expires_at_unix_seconds: expires_at });
        }
        Ok(())
    }
}

struct ServerState {
    challenges: BTreeMap<[u8; 32], ChallengeEntry>,
    claims: Box<dyn OutputClaimStore>,
}

impl ServerState {
    fn new(claims: Box<dyn OutputClaimStore>) -> Self {
        Self { challenges: BTreeMap::new(), claims }
    }
}

/// The test-gate server. Its only chain view is explicitly diagnostic unless the caller
/// constructs it with an authenticated source.
pub struct Ggbp1TestServer {
    network: u8,
    genesis_hash: [u8; 32],
    policy: Ggbp1ChainPolicy,
    chain: Option<Arc<dyn Ggbp1ChainView>>,
    state: Mutex<ServerState>,
    /// Bounds the number of Bulletproofs+ verifications in flight. A caller can create at most
    /// `MAX_CHALLENGES` outstanding challenges, but without this a burst of valid-looking
    /// responses could still queue expensive proof checks. Two is enough for a single local
    /// browser while keeping CPU use bounded.
    verify_permits: Arc<tokio::sync::Semaphore>,
    /// Minimum confirmations an output must have before its claim is recorded. 0 disables
    /// the check (test-only constructors use 0 so low-confirmation fixtures still exercise
    /// claim logic). Production constructors use `GGBP1_MIN_OUTPUT_AGE_BLOCKS`.
    min_output_age_blocks: u64,
}

impl Ggbp1TestServer {
    /// A server whose chain view is an operator-pinned authenticated source.
    ///
    /// This is the only constructor that enforces the 100-block minimum output age guard.
    /// The guard prevents borrowed-coin attacks: an output must be at least `GGBP1_MIN_OUTPUT_AGE_BLOCKS`
    /// confirmations deep before its claim is recorded. Diagnostic and test servers do not need
    /// this guard because they never issue authorizations.
    pub fn new_authenticated(
        network: u8,
        genesis_hash: [u8; 32],
        chain: Arc<dyn Ggbp1ChainView>,
    ) -> Self {
        let mut server = Self::new(network, genesis_hash, Ggbp1ChainPolicy::esmeralda_authenticated_node(), Some(chain));
        server.min_output_age_blocks = GGBP1_MIN_OUTPUT_AGE_BLOCKS;
        server
    }

    /// A server whose chain view is the plain diagnostic base-node RPC. It can never produce a
    /// positive verdict, even when every chain check passes.
    pub fn new_diagnostic(
        network: u8,
        genesis_hash: [u8; 32],
        chain: Arc<dyn Ggbp1ChainView>,
    ) -> Self {
        Self::new(network, genesis_hash, Ggbp1ChainPolicy::esmeralda_diagnostic(), Some(chain))
    }

    /// A server whose chain view relays a third-party explorer or hosted API. Its best possible
    /// state is `CHAIN_STATE_REPORTED_UNTRUSTED`.
    pub fn new_third_party_diagnostic(
        network: u8,
        genesis_hash: [u8; 32],
        chain: Arc<dyn Ggbp1ChainView>,
    ) -> Self {
        Self::new(network, genesis_hash, Ggbp1ChainPolicy::esmeralda_third_party_diagnostic(), Some(chain))
    }

    /// A server with no chain view. It verifies cryptography only and labels every valid proof
    /// `CRYPTOGRAPHY_VALID_CHAIN_UNVERIFIED`.
    pub fn new_without_chain(network: u8, genesis_hash: [u8; 32]) -> Self {
        Self::new(network, genesis_hash, Ggbp1ChainPolicy::esmeralda_authenticated_node(), None)
    }

    /// Test-only constructor. A shipped bridge must use one of the constructors above.
    /// The minimum output age guard is disabled (0) for the same reason as the diagnostic
    /// constructors: test code uses low-confirmation fixtures.
    pub fn new_for_tests(
        network: u8,
        genesis_hash: [u8; 32],
        policy: Ggbp1ChainPolicy,
        chain: Option<Arc<dyn Ggbp1ChainView>>,
    ) -> Self {
        Self::new(network, genesis_hash, policy, chain)
    }

    fn new(
        network: u8,
        genesis_hash: [u8; 32],
        policy: Ggbp1ChainPolicy,
        chain: Option<Arc<dyn Ggbp1ChainView>>,
    ) -> Self {
        Self {
            network,
            genesis_hash,
            policy,
            chain,
            state: Mutex::new(ServerState::new(Box::new(MemoryOutputClaimStore::default()))),
            verify_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_VERIFICATIONS)),
            min_output_age_blocks: 0,
        }
    }

    /// Replace the output-claim store. Intended for construction time, before any challenge is
    /// issued; it resets challenge state. The default is an in-memory store; a deployment that
    /// needs claims to survive a restart injects a durable store (the bridge's
    /// `SqliteOutputClaimStore`) here. The chain-evidence policy, network and genesis are
    /// unchanged, so the injected store does not alter which proofs record a claim.
    pub fn with_claim_store(mut self, store: Box<dyn OutputClaimStore>) -> Self {
        self.state = Mutex::new(ServerState::new(store));
        self
    }

    pub fn network(&self) -> u8 {
        self.network
    }

    pub fn genesis_hash(&self) -> [u8; 32] {
        self.genesis_hash
    }

    /// Issues an unpredictable single-use challenge. No chain access is required to issue one.
    pub async fn issue_challenge<R: Rng + rand::CryptoRng>(
        &self,
        request: Ggbp1ChallengeRequest,
        now_unix_seconds: u64,
        rng: &mut R,
    ) -> Result<Ggbp1ChallengeView, Ggbp1ServerError> {
        if request.threshold_micro_xtm == 0 {
            return Err(Ggbp1ServerError::ZeroThreshold);
        }
        if request.subject_authentication_public_key == RistrettoPublicKey::default() {
            return Err(Ggbp1ServerError::InvalidSubjectKey);
        }
        if request.requested_ttl_seconds == 0 || request.requested_ttl_seconds > 300 {
            return Err(Ggbp1ServerError::InvalidChallengeTtl);
        }
        let expires_at_unix_seconds = now_unix_seconds
            .checked_add(request.requested_ttl_seconds)
            .ok_or(Ggbp1ServerError::ExpiryOverflow)?;
        let mut nonce = [0u8; 32];
        rng.fill(&mut nonce);
        let challenge = Ggbp1Challenge {
            network: self.network,
            genesis_hash: self.genesis_hash,
            origin_hash: request.origin_hash,
            gate_id: request.gate_id,
            gate_configuration_version: request.gate_configuration_version,
            subject_id: request.subject_id,
            subject_authentication_public_key: request.subject_authentication_public_key,
            threshold_micro_xtm: request.threshold_micro_xtm,
            nonce,
            expires_at_unix_seconds,
            commitment_generator_fingerprint: expected_commitment_generator_fingerprint(),
        };
        let bytes = encode_challenge(&challenge)?;
        let mut state = self.state.lock().await;
        // Drop redeemed challenges and active ones past their expiry. Expired challenges are
        // useless (a response to one is refused) but, kept, they would fill the table: an
        // unanswered challenge is never submitted, so without this a burst of MAX_CHALLENGES
        // unanswered requests refuses every later caller until the process restarts. A
        // challenge being redeemed right now is always kept so its lifecycle stays single-use.
        state.challenges.retain(|_, entry| match entry.lifecycle {
            ChallengeLifecycle::Redeeming => true,
            ChallengeLifecycle::Active => now_unix_seconds < entry.challenge.expires_at_unix_seconds,
            ChallengeLifecycle::Redeemed => false,
        });
        if state.challenges.len() >= MAX_CHALLENGES {
            return Err(Ggbp1ServerError::ChallengeCapacity);
        }
        if state.challenges.contains_key(&nonce) {
            return Err(Ggbp1ServerError::ChallengeCapacity);
        }
        state.challenges.insert(
            nonce,
            ChallengeEntry {
                challenge: challenge.clone(),
                lifecycle: ChallengeLifecycle::Active,
            },
        );
        Ok(Ggbp1ChallengeView { challenge, bytes })
    }

    /// Parses, reserves, verifies, and records a response. The returned verdict is never an
    /// authorization and is never stored as one.
    pub async fn submit_response(
        &self,
        response: &[u8],
        gate: &Ggbp1GateBinding,
        now_unix_seconds: u64,
    ) -> Result<Ggbp1TestVerdict, Ggbp1ServerError> {
        if response.len() > MAX_RESPONSE_BYTES {
            return Err(Ggbp1ServerError::ResponseTooLarge);
        }
        let wire = Ggbp1WireProof::from_bytes(response)?;
        let nonce = wire.challenge.nonce;

        {
            let mut state = self.state.lock().await;
            let entry = state
                .challenges
                .get_mut(&nonce)
                .ok_or(Ggbp1ServerError::ChallengeNotFound)?;
            if entry.challenge != wire.challenge {
                return Err(Ggbp1ServerError::ChallengeMismatch);
            }
            if entry.challenge.gate_id != gate.gate_id
                || entry.challenge.gate_configuration_version != gate.gate_configuration_version
                || entry.challenge.threshold_micro_xtm != gate.threshold_micro_xtm
            {
                return Err(Ggbp1ServerError::GateMismatch);
            }
            if now_unix_seconds >= entry.challenge.expires_at_unix_seconds {
                entry.lifecycle = ChallengeLifecycle::Redeemed;
                return Err(Ggbp1ServerError::ChallengeExpired);
            }
            match entry.lifecycle {
                ChallengeLifecycle::Active => entry.lifecycle = ChallengeLifecycle::Redeeming,
                ChallengeLifecycle::Redeeming => return Err(Ggbp1ServerError::ChallengeInProgress),
                ChallengeLifecycle::Redeemed => return Err(Ggbp1ServerError::ChallengeRedeemed),
            }
        }

        let verify_permit = match self.verify_permits.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                self.restore_active(nonce).await;
                return Err(Ggbp1ServerError::ChallengeInProgress);
            }
        };
        let _verify_permit = verify_permit;

        // Cryptography first. A failure here is an error and the challenge returns to Active, so
        // the same holder can still answer it correctly before it expires.
        let cryptography = verify_synthetic(&wire.challenge, &wire.proof)
            .map_err(Ggbp1ServerError::from)
            .and_then(|()| {
                check_distinct_commitments(&wire.proof.outputs).map_err(|_| Ggbp1ServerError::DuplicateCommitment)
            });
        if let Err(error) = cryptography {
            self.restore_active(nonce).await;
            return Err(error);
        }

        // Chain evidence second. Every outcome from here on is a classification of a proof whose
        // cryptography is valid, so it is a verdict and the challenge is spent.
        let chain_source = self.chain.as_ref().map(|_| self.policy.required_evidence_source);
        let (evidence_state, chain, chain_refusal) = match &self.chain {
            None => (Ggbp1ChainEvidenceState::CryptographyValidChainUnverified, None, None),
            Some(view) => {
                let checker = Ggbp1ChainChecker::new(self.network, self.genesis_hash, self.policy.clone());
                // One deadline for the whole evidence collection. Each remote call has its own
                // timeout, but a slow or hostile node can answer every call just inside it and
                // keep streaming; the bridge serves requests one at a time, so an unbounded
                // check would stall every route. Running out of time is "unavailable".
                let checked = tokio::time::timeout(
                    GGBP1_CHAIN_CHECK_DEADLINE,
                    checker.checked_outputs(view.as_ref(), &wire.proof.outputs, now_unix_seconds),
                )
                .await
                .unwrap_or_else(|_| {
                    Err(Ggbp1ChainError::View(Ggbp1ChainViewError::unavailable(
                        "chain evidence collection exceeded its deadline",
                    )))
                });
                match checked {
                    Ok(evidence) => (checker.positive_state(&evidence), Some(evidence), None),
                    Err(error) => (error.evidence_state(), None, Some(error)),
                }
            }
        };

        let subject_key = to_array(wire.challenge.subject_authentication_public_key.as_bytes());
        let commitments = wire
            .proof
            .outputs
            .iter()
            .map(|output| to_array(output.commitment.as_bytes()))
            .collect::<Vec<_>>();
        // Guard against borrowed-coin attacks: every proved output must be at least
        // `self.min_output_age_blocks` deep before we record a claim for it. The chain policy's
        // `minimum_confirmations` checks finality depth (5 blocks); this floor is an independent
        // server-layer guard applied at claim-recording time. It is 0 in test servers so that
        // low-confirmation synthetic fixtures can still exercise the claim path.
        let min_age = self.min_output_age_blocks;
        let outputs_old_enough = min_age == 0
            || chain
                .as_ref()
                .map(|evidence| evidence.outputs.iter().all(|o| o.confirmations >= min_age))
                .unwrap_or(true); // no chain evidence → claim recording already blocked by state
        {
            let mut state = self.state.lock().await;
            if let Some(entry) = state.challenges.get_mut(&nonce) {
                entry.lifecycle = ChallengeLifecycle::Redeemed;
            }
            if evidence_state.may_record_output_claim() && outputs_old_enough {
                state.claims.try_claim(&commitments, subject_key, now_unix_seconds)?;
            }
        }

        let output_hashes = wire.proof.outputs.iter().map(|output| output.output_hash).collect::<Vec<_>>();
        let binding_digest = binding_digest(
            &encode_challenge(&wire.challenge)?,
            response,
            evidence_state,
            chain_source,
            self.chain.as_ref().map(|_| &self.policy),
            chain.as_ref(),
            now_unix_seconds,
        );
        Ok(Ggbp1TestVerdict {
            evidence_state,
            cryptography_valid: true,
            authorized: false,
            challenge_nonce: nonce,
            gate_id: wire.challenge.gate_id,
            gate_configuration_version: wire.challenge.gate_configuration_version,
            threshold_micro_xtm: wire.challenge.threshold_micro_xtm,
            output_hashes,
            chain_source,
            minimum_confirmations: self.chain.as_ref().map(|_| self.policy.minimum_confirmations),
            chain,
            chain_refusal,
            checked_at_unix_seconds: now_unix_seconds,
            binding_digest,
            subject_key: to_array(wire.challenge.subject_authentication_public_key.as_bytes()),
            origin_hash: wire.challenge.origin_hash,
        })
    }

    async fn restore_active(&self, nonce: [u8; 32]) {
        let mut state = self.state.lock().await;
        if let Some(entry) = state.challenges.get_mut(&nonce) {
            if matches!(entry.lifecycle, ChallengeLifecycle::Redeeming) {
                entry.lifecycle = ChallengeLifecycle::Active;
            }
        }
    }
}

fn to_array(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // Ristretto keys and Pedersen commitments are always 32 bytes; anything else hashes to a
    // distinct value instead of truncating.
    if bytes.len() == 32 {
        out.copy_from_slice(bytes);
    } else {
        out.copy_from_slice(&Sha256::digest(bytes));
    }
    out
}

fn put_str(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u32).to_le_bytes());
    hasher.update(value.as_bytes());
}

/// Binds a verdict to the exact challenge, response, policy, chain evidence and state it rests on.
fn binding_digest(
    challenge_bytes: &[u8; CHALLENGE_BYTES],
    response: &[u8],
    state: Ggbp1ChainEvidenceState,
    source: Option<Ggbp1EvidenceSource>,
    policy: Option<&Ggbp1ChainPolicy>,
    chain: Option<&Ggbp1ChainEvidence>,
    checked_at_unix_seconds: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    put_str(&mut hasher, "GGBP1/verdict-binding/v1");
    hasher.update(challenge_bytes);
    hasher.update(Sha256::digest(response));
    put_str(&mut hasher, state.as_str());
    put_str(&mut hasher, source.map_or("none", Ggbp1EvidenceSource::as_str));
    match policy {
        None => hasher.update([0u8]),
        Some(policy) => {
            hasher.update([1u8]);
            hasher.update(policy.minimum_confirmations.to_le_bytes());
            hasher.update(policy.maximum_tip_age_seconds.to_le_bytes());
            hasher.update(policy.required_output_version.to_le_bytes());
            hasher.update(policy.required_output_type.to_le_bytes());
            hasher.update(policy.required_range_proof_type.to_le_bytes());
            put_str(&mut hasher, policy.required_evidence_source.as_str());
        }
    }
    match chain {
        None => hasher.update([0u8]),
        Some(evidence) => {
            hasher.update([1u8]);
            let snapshot = &evidence.snapshot;
            put_str(&mut hasher, snapshot.source.as_str());
            hasher.update([snapshot.network]);
            hasher.update(snapshot.genesis_hash);
            hasher.update(snapshot.tip_height.to_le_bytes());
            hasher.update(snapshot.tip_hash);
            hasher.update(snapshot.tip_timestamp_unix_seconds.to_le_bytes());
            hasher.update((evidence.outputs.len() as u32).to_le_bytes());
            for output in &evidence.outputs {
                hasher.update(output.output_hash);
                hasher.update(output.mined_height.to_le_bytes());
                hasher.update(output.mined_block_hash);
                hasher.update(output.confirmations.to_le_bytes());
            }
        }
    }
    hasher.update(checked_at_unix_seconds.to_le_bytes());
    hasher.finalize().into()
}
