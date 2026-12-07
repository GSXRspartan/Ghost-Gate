//! The explicit chain-evidence layer for GGBP-1 v3.
//!
//! A valid `GGBP1R` response proves arithmetic and signatures. It does **not** prove that the
//! outputs it names exist, are confirmed, or are unspent. This module is the only place that
//! turns a response's output table into a chain assertion, and it keeps the provenance of that
//! assertion visible.
//!
//! * `OperatorPinnedAuthenticatedBaseNode` is the only source a positive test verdict may use.
//!   It means a base node the operator runs, which validated the Esmeralda chain itself from
//!   genesis, reached over an authenticated channel and pinned by identity. It is still a trust
//!   decision (the operator's own node and host), not a transferable proof.
//! * `UntrustedBaseNodeRpc` is diagnostic: plain gRPC has no transferable response
//!   authentication or inclusion proof, so a verdict built on it is labelled unverified.
//! * `ThirdPartyServiceAssertion` is an explorer or hosted API relaying a node's view. It can
//!   only ever produce `CHAIN_STATE_REPORTED_UNTRUSTED`.
//! * `SyntheticFixture` exists for this crate's tests and is refused unless a test policy
//!   explicitly permits it.
//!
//! Tari's base layer does commit to the UTXO set: every header's `output_mr` is the root of a
//! Jellyfish sparse Merkle tree keyed by output commitment. But no base-node gRPC or wallet RPC
//! method serves inclusion proofs against it, so no view here can be checked against consensus
//! data without trusting whoever answers. See `docs/GGBP1_L1_CHAIN_VERIFICATION.md`.

use std::sync::Arc;

use async_trait::async_trait;
use tari_crypto::ristretto::{RistrettoPublicKey, pedersen::PedersenCommitment};
use tari_script::TariScript;
use tari_utilities::ByteArray;
use thiserror::Error;

use crate::v3::SyntheticStandardOutput;

/// How a chain view obtained its observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ggbp1EvidenceSource {
    SyntheticFixture,
    /// Plain base-node gRPC. Diagnostic only; never a positive authorization input.
    UntrustedBaseNodeRpc,
    /// A block explorer or hosted API relaying a node's view. Never a positive input.
    ThirdPartyServiceAssertion,
    /// The operator's own self-validating node over an authenticated, identity-pinned channel.
    OperatorPinnedAuthenticatedBaseNode,
}

impl Ggbp1EvidenceSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SyntheticFixture => "synthetic_fixture",
            Self::UntrustedBaseNodeRpc => "untrusted_base_node_rpc",
            Self::ThirdPartyServiceAssertion => "third_party_service_assertion",
            Self::OperatorPinnedAuthenticatedBaseNode => "operator_pinned_authenticated_base_node",
        }
    }

    /// The trust a reader may place in this source, in words.
    pub fn trust_level(self) -> &'static str {
        match self {
            Self::SyntheticFixture => "test fixture; not chain data",
            Self::UntrustedBaseNodeRpc => "unauthenticated node assertion",
            Self::ThirdPartyServiceAssertion => "third-party service assertion; not consensus-verified",
            Self::OperatorPinnedAuthenticatedBaseNode => {
                "operator-run self-validating node; trusted as the operator's own chain view"
            }
        }
    }

    /// Whether this source is strong enough to support a positive experimental verdict.
    pub fn is_trusted_for_positive_verdict(self) -> bool {
        matches!(self, Self::OperatorPinnedAuthenticatedBaseNode)
    }
}

/// The classification a verdict reports. Exactly one applies; none of them is an authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ggbp1ChainEvidenceState {
    /// The proof's cryptography verified and no chain view is configured.
    CryptographyValidChainUnverified,
    /// The chain view could not answer: disconnected, unsynced, malformed, or misconfigured.
    ChainEvidenceUnavailable,
    /// Independent sources disagreed about the chain or an output.
    ChainEvidenceInconsistent,
    /// The tip is too old, moved during the check, regressed, or was reorganized away.
    ChainEvidenceStale,
    /// The chain view is not the pinned Esmeralda chain.
    ChainBindingMismatch,
    OutputNotFound,
    OutputSpent,
    /// Below the maturity/lock height or the confirmation policy.
    OutputImmature,
    /// The chain's output differs from the proved output, or the proof double-lists a commitment.
    OutputMismatch,
    /// An output format, covenant, or lock this verifier cannot evaluate.
    OutputUnsupported,
    /// Every chain check passed, but the source is not trusted for a positive verdict.
    ChainStateReportedUntrusted,
    /// Every chain check passed against the policy's trusted source.
    ChainStateVerified,
}

impl Ggbp1ChainEvidenceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CryptographyValidChainUnverified => "CRYPTOGRAPHY_VALID_CHAIN_UNVERIFIED",
            Self::ChainEvidenceUnavailable => "CHAIN_EVIDENCE_UNAVAILABLE",
            Self::ChainEvidenceInconsistent => "CHAIN_EVIDENCE_INCONSISTENT",
            Self::ChainEvidenceStale => "CHAIN_EVIDENCE_STALE",
            Self::ChainBindingMismatch => "CHAIN_BINDING_MISMATCH",
            Self::OutputNotFound => "OUTPUT_NOT_FOUND",
            Self::OutputSpent => "OUTPUT_SPENT",
            Self::OutputImmature => "OUTPUT_IMMATURE",
            Self::OutputMismatch => "OUTPUT_MISMATCH",
            Self::OutputUnsupported => "OUTPUT_UNSUPPORTED",
            Self::ChainStateReportedUntrusted => "CHAIN_STATE_REPORTED_UNTRUSTED",
            Self::ChainStateVerified => "CHAIN_STATE_VERIFIED",
        }
    }

    /// States in which a chain view actually observed every proved output, present and unspent.
    /// Only these record an output claim; none of them is an authorization.
    ///
    /// A claim exists to stop a second subject reusing an output that backed a positive-shaped
    /// verdict. States where no chain view saw the outputs (no view configured, unavailable,
    /// inconsistent, stale) never back access, and their outputs may be fabricated: the
    /// cryptography is satisfiable for any commitment the prover invents. Recording those would
    /// let anyone fill the bounded claim table with invented commitments and so refuse every
    /// later genuine proof for the whole claim window.
    pub fn may_record_output_claim(self) -> bool {
        matches!(self, Self::ChainStateReportedUntrusted | Self::ChainStateVerified)
    }
}

/// A point-in-time assertion about the base chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ggbp1ChainSnapshot {
    pub source: Ggbp1EvidenceSource,
    pub network: u8,
    pub genesis_hash: [u8; 32],
    pub tip_height: u64,
    pub tip_hash: [u8; 32],
    pub tip_timestamp_unix_seconds: u64,
    pub is_synced: bool,
}

/// Full public output evidence needed by the statement. It intentionally contains no opening,
/// private key, encrypted output data, wallet data, or balance.
#[derive(Clone, Debug)]
pub struct Ggbp1ObservedOutput {
    pub output_hash: [u8; 32],
    pub commitment: PedersenCommitment,
    pub script: TariScript,
    pub script_public_key: RistrettoPublicKey,
    pub mined_height: u64,
    pub mined_block_hash: [u8; 32],
    pub confirmations: u64,
    pub maturity_height: u64,
    pub output_version: u32,
    pub output_type: u32,
    pub range_proof_type: u32,
    /// `None` means the chain view did not provide enough data to decide covenant support.
    pub covenant_is_supported: Option<bool>,
    /// The effective maximum of output maturity and script lock height. `None` means the evidence
    /// is incomplete and must fail closed.
    pub effective_lock_height: Option<u64>,
    pub is_unspent: bool,
    pub is_in_best_chain: bool,
}

/// Why a chain view could not answer. The kind decides the evidence state; the message is for
/// operators and never contains proof material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ggbp1ChainViewErrorKind {
    /// Disconnected, timed out, refused, or not synced.
    Unavailable,
    /// The source answered with data that does not parse or contradicts itself.
    Malformed,
    /// Independent sources disagreed.
    Inconsistent,
    /// The source cannot answer this question at all (for example, header-by-height).
    Unsupported,
}

#[derive(Clone, Debug, Error)]
#[error("chain-view failure ({kind:?}): {message}")]
pub struct Ggbp1ChainViewError {
    pub kind: Ggbp1ChainViewErrorKind,
    pub message: String,
}

impl Ggbp1ChainViewError {
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self { kind: Ggbp1ChainViewErrorKind::Unavailable, message: message.into() }
    }

    pub fn malformed(message: impl Into<String>) -> Self {
        Self { kind: Ggbp1ChainViewErrorKind::Malformed, message: message.into() }
    }

    pub fn inconsistent(message: impl Into<String>) -> Self {
        Self { kind: Ggbp1ChainViewErrorKind::Inconsistent, message: message.into() }
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self { kind: Ggbp1ChainViewErrorKind::Unsupported, message: message.into() }
    }
}

/// Read-only view required by the test gate. Implementations must reject missing or contradictory
/// data rather than filling it from a client response.
#[async_trait]
pub trait Ggbp1ChainView: Send + Sync {
    async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError>;
    async fn output(
        &self,
        expected: &SyntheticStandardOutput,
    ) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError>;

    /// The best-chain header hash at `height`, or `None` above the tip. Needed to detect a
    /// reorganization of an earlier verified tip; a view that cannot answer must say so.
    async fn header_hash_at(&self, _height: u64) -> Result<Option<[u8; 32]>, Ggbp1ChainViewError> {
        Err(Ggbp1ChainViewError::unsupported("this chain view cannot look up headers by height"))
    }
}

/// A primary view whose every answer must be matched by each secondary view.
///
/// Provenance is the primary's: secondaries can only veto. A disagreement, or a secondary that
/// cannot answer, is `ChainEvidenceInconsistent` / `ChainEvidenceUnavailable`, never a pass. This
/// is the "hybrid" shape: an operator node, cross-checked against independently operated sources.
pub struct Ggbp1CrossCheckedChainView {
    primary: Arc<dyn Ggbp1ChainView>,
    secondaries: Vec<Arc<dyn Ggbp1ChainView>>,
    maximum_tip_lag_blocks: u64,
}

impl Ggbp1CrossCheckedChainView {
    pub fn new(
        primary: Arc<dyn Ggbp1ChainView>,
        secondaries: Vec<Arc<dyn Ggbp1ChainView>>,
        maximum_tip_lag_blocks: u64,
    ) -> Self {
        Self { primary, secondaries, maximum_tip_lag_blocks }
    }
}

fn same_output_facts(a: &Ggbp1ObservedOutput, b: &Ggbp1ObservedOutput) -> bool {
    a.output_hash == b.output_hash
        && a.commitment == b.commitment
        && a.script == b.script
        && a.script_public_key == b.script_public_key
        && a.mined_height == b.mined_height
        && a.mined_block_hash == b.mined_block_hash
        && a.maturity_height == b.maturity_height
        && a.is_unspent == b.is_unspent
        && a.is_in_best_chain == b.is_in_best_chain
}

#[async_trait]
impl Ggbp1ChainView for Ggbp1CrossCheckedChainView {
    async fn snapshot(&self) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainViewError> {
        let primary = self.primary.snapshot().await?;
        for secondary in &self.secondaries {
            let other = secondary.snapshot().await?;
            if other.network != primary.network || other.genesis_hash != primary.genesis_hash {
                return Err(Ggbp1ChainViewError::inconsistent("sources disagree on network or genesis"));
            }
            if !other.is_synced {
                return Err(Ggbp1ChainViewError::unavailable("a cross-check source is not synced"));
            }
            if other.tip_height.abs_diff(primary.tip_height) > self.maximum_tip_lag_blocks {
                return Err(Ggbp1ChainViewError::inconsistent("source tips differ by more than the allowed lag"));
            }
            // Both sources must agree on the block at the lower of the two tips.
            let common = other.tip_height.min(primary.tip_height);
            let mine = self.primary.header_hash_at(common).await?;
            let theirs = secondary.header_hash_at(common).await?;
            if mine.is_none() || mine != theirs {
                return Err(Ggbp1ChainViewError::inconsistent("sources disagree on the best chain"));
            }
        }
        Ok(primary)
    }

    async fn output(
        &self,
        expected: &SyntheticStandardOutput,
    ) -> Result<Option<Ggbp1ObservedOutput>, Ggbp1ChainViewError> {
        let primary = self.primary.output(expected).await?;
        for secondary in &self.secondaries {
            let other = secondary.output(expected).await?;
            let agree = match (&primary, &other) {
                (None, None) => true,
                (Some(a), Some(b)) => same_output_facts(a, b),
                _ => false,
            };
            if !agree {
                return Err(Ggbp1ChainViewError::inconsistent("sources disagree about a proved output"));
            }
        }
        Ok(primary)
    }

    async fn header_hash_at(&self, height: u64) -> Result<Option<[u8; 32]>, Ggbp1ChainViewError> {
        self.primary.header_hash_at(height).await
    }
}

/// Verifier policy for the chain-evidence layer.
#[derive(Clone, Debug)]
pub struct Ggbp1ChainPolicy {
    pub minimum_confirmations: u64,
    pub maximum_tip_age_seconds: u64,
    pub required_output_version: u32,
    pub required_output_type: u32,
    pub required_range_proof_type: u32,
    pub required_evidence_source: Ggbp1EvidenceSource,
    /// Tests opt in to fixtures. Any process configured for a node must leave this false.
    pub permit_synthetic_fixtures: bool,
}

impl Ggbp1ChainPolicy {
    /// The production-shaped policy: five confirmations, standard BulletProofPlus outputs, and
    /// only an operator-pinned authenticated node may produce a positive verdict.
    pub fn esmeralda_authenticated_node() -> Self {
        Self {
            minimum_confirmations: 5,
            maximum_tip_age_seconds: 10 * 60,
            required_output_version: 0,
            required_output_type: 0,
            required_range_proof_type: 0,
            required_evidence_source: Ggbp1EvidenceSource::OperatorPinnedAuthenticatedBaseNode,
            permit_synthetic_fixtures: false,
        }
    }

    /// The same confirmation and format rules, but explicitly diagnostic.
    pub fn esmeralda_diagnostic() -> Self {
        Self {
            required_evidence_source: Ggbp1EvidenceSource::UntrustedBaseNodeRpc,
            ..Self::esmeralda_authenticated_node()
        }
    }

    /// The same rules for a third-party explorer/API source. It can never verify.
    pub fn esmeralda_third_party_diagnostic() -> Self {
        Self {
            required_evidence_source: Ggbp1EvidenceSource::ThirdPartyServiceAssertion,
            ..Self::esmeralda_authenticated_node()
        }
    }

    /// Test-only policy that accepts `SyntheticFixture` as a chain source.
    ///
    /// **Not for production use.** Production code must use one of the `esmeralda_*` constructors
    /// above, all of which have `permit_synthetic_fixtures: false`. This constructor cannot be
    /// called from non-test code without also implementing a view that self-reports as
    /// `SyntheticFixture` — which the chain checker rejects in production via the runtime guard at
    /// `Ggbp1ChainChecker::checked_snapshot`. The runtime guard is the enforcement mechanism;
    /// integration-test crates need this symbol to be visible in both `#[test]` and `tests/`
    /// contexts, so a compile-time `#[cfg(test)]` gate cannot be used here.
    #[doc(hidden)]
    pub fn synthetic_test_fixture() -> Self {
        Self {
            minimum_confirmations: 2,
            maximum_tip_age_seconds: 60,
            required_output_version: 0,
            required_output_type: 0,
            required_range_proof_type: 0,
            required_evidence_source: Ggbp1EvidenceSource::SyntheticFixture,
            permit_synthetic_fixtures: true,
        }
    }

    /// A positive experimental verdict needs a source this policy accepts as authoritative.
    /// Synthetic fixtures count only when the policy explicitly opted into them for tests.
    pub fn permits_positive_verdict(&self, source: Ggbp1EvidenceSource) -> bool {
        source.is_trusted_for_positive_verdict()
            || (source == Ggbp1EvidenceSource::SyntheticFixture && self.permit_synthetic_fixtures)
    }
}

/// Why the chain layer refused an otherwise well-formed proof.
#[derive(Clone, Debug, Error)]
pub enum Ggbp1ChainError {
    #[error("the chain view is not synced")]
    ChainNotSynced,
    #[error("synthetic evidence is not permitted by this verifier configuration")]
    SyntheticEvidenceNotPermitted,
    #[error("the chain view is not the evidence source this verifier is configured for")]
    UntrustedChainEvidence,
    #[error("the chain network or genesis does not match the server configuration")]
    ChainBindingMismatch,
    #[error("the chain tip is stale or has a future timestamp")]
    StaleTip,
    #[error("the best chain changed while the proof was being checked")]
    ChainChangedDuringVerification,
    #[error("the chain tip is lower than a previously verified tip")]
    TipRegressed,
    #[error("the previously verified chain was reorganized")]
    ReorganizedSinceVerification,
    #[error("the proof lists the same commitment more than once")]
    DuplicateCommitment,
    #[error("a referenced output was not found in the chain view")]
    OutputNotFound,
    #[error("a referenced output differs from its proof response")]
    OutputMismatch,
    #[error("a referenced output is spent")]
    OutputSpent,
    #[error("a referenced output is not in the best chain")]
    OutputNotInBestChain,
    #[error("a referenced output has contradictory confirmation evidence")]
    ContradictoryConfirmations,
    #[error("a referenced output is immature")]
    OutputImmature,
    #[error("a referenced output does not have enough confirmations")]
    InsufficientConfirmations,
    #[error("a referenced output has an unsupported consensus format")]
    UnsupportedOutputFormat,
    #[error("a referenced output has an unsupported covenant")]
    UnsupportedCovenant,
    #[error("the chain view omitted required output lock or covenant evidence")]
    IncompleteOutputEvidence,
    #[error("the chain view supplied an effective lock lower than output maturity")]
    ContradictoryLockHeight,
    #[error(transparent)]
    View(#[from] Ggbp1ChainViewError),
}

impl Ggbp1ChainError {
    /// A reason safe to show a client. A view's own message can quote a node's error text, so it
    /// is reduced to its kind here; every other variant's text is fixed and carries no data.
    pub fn public_reason(&self) -> String {
        match self {
            Self::View(error) => match error.kind {
                Ggbp1ChainViewErrorKind::Unavailable => "the chain view is unavailable",
                Ggbp1ChainViewErrorKind::Malformed => "the chain view returned malformed data",
                Ggbp1ChainViewErrorKind::Inconsistent => "independent chain sources disagree",
                Ggbp1ChainViewErrorKind::Unsupported => "the chain view cannot answer a required check",
            }
            .to_string(),
            other => other.to_string(),
        }
    }

    /// The single evidence state a verdict reports for this refusal.
    pub fn evidence_state(&self) -> Ggbp1ChainEvidenceState {
        use Ggbp1ChainEvidenceState as S;
        match self {
            Self::ChainNotSynced | Self::SyntheticEvidenceNotPermitted | Self::UntrustedChainEvidence => {
                S::ChainEvidenceUnavailable
            }
            Self::ChainBindingMismatch => S::ChainBindingMismatch,
            Self::StaleTip
            | Self::ChainChangedDuringVerification
            | Self::TipRegressed
            | Self::ReorganizedSinceVerification => S::ChainEvidenceStale,
            Self::OutputNotFound => S::OutputNotFound,
            Self::OutputSpent => S::OutputSpent,
            Self::OutputImmature | Self::InsufficientConfirmations => S::OutputImmature,
            Self::DuplicateCommitment
            | Self::OutputMismatch
            | Self::OutputNotInBestChain
            | Self::ContradictoryConfirmations
            | Self::ContradictoryLockHeight => S::OutputMismatch,
            Self::UnsupportedOutputFormat | Self::UnsupportedCovenant | Self::IncompleteOutputEvidence => {
                S::OutputUnsupported
            }
            Self::View(error) => match error.kind {
                Ggbp1ChainViewErrorKind::Inconsistent => S::ChainEvidenceInconsistent,
                Ggbp1ChainViewErrorKind::Unavailable
                | Ggbp1ChainViewErrorKind::Malformed
                | Ggbp1ChainViewErrorKind::Unsupported => S::ChainEvidenceUnavailable,
            },
        }
    }
}

/// What the chain layer established for one proved output, at one tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ggbp1OutputEvidence {
    pub output_hash: [u8; 32],
    pub mined_height: u64,
    pub mined_block_hash: [u8; 32],
    pub confirmations: u64,
}

/// The complete chain evidence for one proof, bound to a single unchanged tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ggbp1ChainEvidence {
    pub snapshot: Ggbp1ChainSnapshot,
    pub outputs: Vec<Ggbp1OutputEvidence>,
}

/// True only for an `http://` or `https://` endpoint whose host is a literal loopback IP address
/// (`127.0.0.0/8` or `::1`), with an optional port and nothing else.
///
/// This is the precondition a chain-view adapter must meet before it may even consider labelling
/// itself [`Ggbp1EvidenceSource::OperatorPinnedAuthenticatedBaseNode`]. It is deliberately
/// stricter than a URI parser:
///
/// * Host names, `localhost` included, are refused. A name is resolved by the system resolver
///   at connect time (hosts file, DNS, `*.localhost` handling differs between resolvers), so a
///   string check on the name says nothing about where the connection goes.
/// * `@` (userinfo), `%` (zone ids, percent-encoding), `\`, query, fragment and any path other
///   than `/` are refused, so the authority this function reads is byte-for-byte the authority
///   the transport connects to. `http://localhost:1@remote.example:443` is not loopback.
///
/// Passing this check is NOT authentication. A loopback port can be a forward to any remote
/// host, and a node's `Identify()` answer is an unsigned self-report. Loopback plus an identity
/// match is an operator deployment attestation ("this port is my own self-validating node"),
/// never independently verified consensus state.
pub fn endpoint_is_loopback_ip_literal(endpoint: &str) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let lower = endpoint.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://").or_else(|| lower.strip_prefix("https://")) else {
        return false;
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'[' | b']'))
    {
        return false;
    }
    let valid_port = |port: &str| !port.is_empty() && port.len() <= 5 && port.parse::<u16>().is_ok_and(|p| p != 0);
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, after)) = bracketed.split_once(']') else {
            return false;
        };
        let port_ok = match after {
            "" => true,
            _ => after.strip_prefix(':').is_some_and(valid_port),
        };
        return port_ok && host.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    }
    let (host, port_ok) = match authority.split_once(':') {
        Some((host, port)) => (host, valid_port(port)),
        None => (authority, true),
    };
    port_ok && host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

/// Refuses a proof that lists one commitment under two output hashes. The vendored verifier only
/// requires distinct hashes, so without this a single real output could be counted twice toward
/// the aggregate minimum. On chain, the UTXO tree is keyed by commitment, so two live outputs can
/// never share one.
pub fn check_distinct_commitments(outputs: &[SyntheticStandardOutput]) -> Result<(), Ggbp1ChainError> {
    let mut seen = std::collections::BTreeSet::new();
    for output in outputs {
        if !seen.insert(output.commitment.as_bytes().to_vec()) {
            return Err(Ggbp1ChainError::DuplicateCommitment);
        }
    }
    Ok(())
}

/// Runs the before/after-tip and per-output checks against one chain view.
pub struct Ggbp1ChainChecker {
    pub network: u8,
    pub genesis_hash: [u8; 32],
    pub policy: Ggbp1ChainPolicy,
}

impl Ggbp1ChainChecker {
    pub fn new(network: u8, genesis_hash: [u8; 32], policy: Ggbp1ChainPolicy) -> Self {
        Self { network, genesis_hash, policy }
    }

    pub async fn checked_snapshot(
        &self,
        view: &dyn Ggbp1ChainView,
        now_unix_seconds: u64,
    ) -> Result<Ggbp1ChainSnapshot, Ggbp1ChainError> {
        let snapshot = view.snapshot().await?;
        if !snapshot.is_synced {
            return Err(Ggbp1ChainError::ChainNotSynced);
        }
        if snapshot.source == Ggbp1EvidenceSource::SyntheticFixture && !self.policy.permit_synthetic_fixtures {
            return Err(Ggbp1ChainError::SyntheticEvidenceNotPermitted);
        }
        if snapshot.source != self.policy.required_evidence_source {
            return Err(Ggbp1ChainError::UntrustedChainEvidence);
        }
        if snapshot.network != self.network || snapshot.genesis_hash != self.genesis_hash {
            return Err(Ggbp1ChainError::ChainBindingMismatch);
        }
        if snapshot.tip_timestamp_unix_seconds > now_unix_seconds
            || now_unix_seconds.saturating_sub(snapshot.tip_timestamp_unix_seconds)
                > self.policy.maximum_tip_age_seconds
        {
            return Err(Ggbp1ChainError::StaleTip);
        }
        Ok(snapshot)
    }

    /// Checks every proved output against one tip, and that the tip did not move meanwhile.
    pub async fn checked_outputs(
        &self,
        view: &dyn Ggbp1ChainView,
        outputs: &[SyntheticStandardOutput],
        now_unix_seconds: u64,
    ) -> Result<Ggbp1ChainEvidence, Ggbp1ChainError> {
        check_distinct_commitments(outputs)?;
        let snapshot = self.checked_snapshot(view, now_unix_seconds).await?;
        // The reported tip must be the view's own best-chain header at that height.
        if view.header_hash_at(snapshot.tip_height).await? != Some(snapshot.tip_hash) {
            return Err(Ggbp1ChainError::ChainChangedDuringVerification);
        }
        let mut evidence = Vec::with_capacity(outputs.len());
        for expected in outputs {
            let observed = view
                .output(expected)
                .await?
                .ok_or(Ggbp1ChainError::OutputNotFound)?;
            if let Err(error) = self.check_output(&snapshot, expected, &observed) {
                // A block that lands between the tip snapshot and the output lookup makes the
                // view's confirmation count one higher than the snapshot predicts. That is a
                // moving chain, not a mismatched output: report it as such rather than as
                // OUTPUT_MISMATCH, which a caller may treat as evidence of a forged proof.
                if matches!(error, Ggbp1ChainError::ContradictoryConfirmations) {
                    let now = view.snapshot().await?;
                    if now.tip_height != snapshot.tip_height || now.tip_hash != snapshot.tip_hash {
                        return Err(Ggbp1ChainError::ChainChangedDuringVerification);
                    }
                }
                return Err(error);
            }
            // Do not rely on the view's own best-chain flag alone: the block it says mined the
            // output must be the best-chain header at that height. An output from another fork
            // fails here even if the view mislabels it.
            if view.header_hash_at(observed.mined_height).await? != Some(observed.mined_block_hash) {
                return Err(Ggbp1ChainError::OutputNotInBestChain);
            }
            evidence.push(Ggbp1OutputEvidence {
                output_hash: observed.output_hash,
                mined_height: observed.mined_height,
                mined_block_hash: observed.mined_block_hash,
                confirmations: observed.confirmations,
            });
        }
        let end_snapshot = self.checked_snapshot(view, now_unix_seconds).await?;
        if end_snapshot.tip_hash != snapshot.tip_hash || end_snapshot.tip_height != snapshot.tip_height {
            return Err(Ggbp1ChainError::ChainChangedDuringVerification);
        }
        Ok(Ggbp1ChainEvidence { snapshot, outputs: evidence })
    }

    /// Re-checks earlier evidence at the current tip, for any later use of it. The earlier tip
    /// must still be in the best chain, every output must still be unspent and still mined in the
    /// same block, and the tip may not have gone backwards. Nothing earlier is ever reused as-is.
    pub async fn revalidate(
        &self,
        view: &dyn Ggbp1ChainView,
        outputs: &[SyntheticStandardOutput],
        prior: &Ggbp1ChainEvidence,
        now_unix_seconds: u64,
    ) -> Result<Ggbp1ChainEvidence, Ggbp1ChainError> {
        // Chain continuity first: a lower tip or a replaced block is a reorganization whatever
        // the outputs look like now.
        let snapshot = self.checked_snapshot(view, now_unix_seconds).await?;
        if snapshot.tip_height < prior.snapshot.tip_height {
            return Err(Ggbp1ChainError::TipRegressed);
        }
        if view.header_hash_at(prior.snapshot.tip_height).await? != Some(prior.snapshot.tip_hash) {
            return Err(Ggbp1ChainError::ReorganizedSinceVerification);
        }
        let current = self.checked_outputs(view, outputs, now_unix_seconds).await?;
        if current.snapshot.tip_height < prior.snapshot.tip_height {
            return Err(Ggbp1ChainError::TipRegressed);
        }
        if current.outputs.len() != prior.outputs.len()
            || current.outputs.iter().zip(&prior.outputs).any(|(now, then)| {
                now.output_hash != then.output_hash
                    || now.mined_height != then.mined_height
                    || now.mined_block_hash != then.mined_block_hash
            })
        {
            return Err(Ggbp1ChainError::ReorganizedSinceVerification);
        }
        Ok(current)
    }

    /// The state a successful check earns under this policy.
    pub fn positive_state(&self, evidence: &Ggbp1ChainEvidence) -> Ggbp1ChainEvidenceState {
        if self.policy.permits_positive_verdict(evidence.snapshot.source) {
            Ggbp1ChainEvidenceState::ChainStateVerified
        } else {
            Ggbp1ChainEvidenceState::ChainStateReportedUntrusted
        }
    }

    fn check_output(
        &self,
        snapshot: &Ggbp1ChainSnapshot,
        expected: &SyntheticStandardOutput,
        observed: &Ggbp1ObservedOutput,
    ) -> Result<(), Ggbp1ChainError> {
        if observed.output_hash != expected.output_hash
            || observed.commitment != expected.commitment
            || observed.script != expected.script
            || observed.script_public_key != expected.script_public_key
        {
            return Err(Ggbp1ChainError::OutputMismatch);
        }
        if !observed.is_in_best_chain {
            return Err(Ggbp1ChainError::OutputNotInBestChain);
        }
        if !observed.is_unspent {
            return Err(Ggbp1ChainError::OutputSpent);
        }
        if observed.output_version != self.policy.required_output_version
            || observed.output_type != self.policy.required_output_type
            || observed.range_proof_type != self.policy.required_range_proof_type
        {
            return Err(Ggbp1ChainError::UnsupportedOutputFormat);
        }
        match observed.covenant_is_supported {
            Some(true) => {}
            Some(false) => return Err(Ggbp1ChainError::UnsupportedCovenant),
            None => return Err(Ggbp1ChainError::IncompleteOutputEvidence),
        }
        let effective_lock_height = observed
            .effective_lock_height
            .ok_or(Ggbp1ChainError::IncompleteOutputEvidence)?;
        if effective_lock_height < observed.maturity_height {
            return Err(Ggbp1ChainError::ContradictoryLockHeight);
        }
        if observed.mined_height > snapshot.tip_height {
            return Err(Ggbp1ChainError::ContradictoryConfirmations);
        }
        let confirmations = snapshot
            .tip_height
            .checked_sub(observed.mined_height)
            .and_then(|depth| depth.checked_add(1))
            .ok_or(Ggbp1ChainError::ContradictoryConfirmations)?;
        if confirmations != observed.confirmations {
            return Err(Ggbp1ChainError::ContradictoryConfirmations);
        }
        if snapshot.tip_height < effective_lock_height {
            return Err(Ggbp1ChainError::OutputImmature);
        }
        if confirmations < self.policy.minimum_confirmations {
            return Err(Ggbp1ChainError::InsufficientConfirmations);
        }
        Ok(())
    }
}
