//! GGBP-1 v3 Esmeralda tXTM balance proofs, for a deliberately non-authorizing test gate.
//!
//! This crate has three layers:
//!
//! * [`v3`] is the vendored upstream cryptographic package: a canonical 223-byte challenge,
//!   a bounded `GGBP1R` response grammar, and a synthetic-only verifier. It proves arithmetic
//!   and signatures; it does not prove that any output exists on a chain.
//! * [`challenge`] is Ghost Gate's exact challenge codec and binding helpers. The gate id,
//!   configuration version, network and genesis are chosen by Ghost Gate, never by the caller.
//! * [`chain`] is the explicit chain-evidence layer, separate from the cryptography. It reports
//!   one [`Ggbp1ChainEvidenceState`] per proof. Only an operator-pinned authenticated base node
//!   can earn `CHAIN_STATE_VERIFIED`; plain gRPC and third-party services top out at
//!   `CHAIN_STATE_REPORTED_UNTRUSTED`.
//!
//! [`server::Ggbp1TestServer`] ties those together. Every verdict carries `authorized == false`,
//! has no session field, and is deliberately not convertible into a Ghost Gate session, access
//! grant, or Telegram authorization, whatever its evidence state.

pub mod chain;
pub mod challenge;
pub mod claim_store_sqlite;
pub mod rate_limit;
pub mod server;
pub mod telegram_binding;
pub mod v3;

pub use chain::{
    Ggbp1ChainChecker, Ggbp1ChainError, Ggbp1ChainEvidence, Ggbp1ChainEvidenceState, Ggbp1ChainPolicy,
    Ggbp1ChainSnapshot, Ggbp1ChainView, Ggbp1ChainViewError, Ggbp1ChainViewErrorKind,
    Ggbp1CrossCheckedChainView, Ggbp1EvidenceSource, Ggbp1ObservedOutput, Ggbp1OutputEvidence,
    check_distinct_commitments, endpoint_is_loopback_ip_literal,
};
pub use challenge::{
    CHALLENGE_BYTES, ESMERALDA_GENESIS_HASH, ESMERALDA_NETWORK, MAINNET_NETWORK,
    decode_challenge, encode_challenge, gate_configuration_version, gate_id_bytes, origin_hash,
};
pub use server::{
    GGBP1_CHAIN_CHECK_DEADLINE, GGBP1_MIN_OUTPUT_AGE_BLOCKS, GGBP1_OUTPUT_CLAIM_TTL_SECONDS,
    Ggbp1ChallengeRequest, Ggbp1ChallengeView, Ggbp1GateBinding,
    Ggbp1ServerError, Ggbp1TestServer, Ggbp1TestVerdict, MemoryOutputClaimStore, OutputClaimStore,
};
pub use claim_store_sqlite::SqliteOutputClaimStore;
pub use rate_limit::{IpRateLimiter, RateLimitError};
pub use telegram_binding::{TelegramBindingAction, TelegramBindingError, TelegramBoundGgbp1Challenge};
pub use v3::{
    GGBP1_EXPERIMENTAL_VERSION, GGBP1_MAX_OUTPUTS, GGBP1_MAX_PROOF_BYTES,
    GGBP1_STANDARD_SCRIPT_BYTES, Ggbp1Challenge, Ggbp1Error, Ggbp1Proof, Ggbp1WireProof,
    SyntheticOutputWitness, SyntheticStandardOutput, SyntheticSubjectWitness,
    expected_commitment_generator_fingerprint, prove_synthetic, verify_synthetic,
};
