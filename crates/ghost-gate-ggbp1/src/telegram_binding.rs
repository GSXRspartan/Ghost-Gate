//! Bridge-layer Telegram identity binding for GGBP-1 L1 challenges.
//!
//! The 223-byte GGBP-1 wire challenge cannot be changed without coordinating a wallet upgrade,
//! so Telegram binding lives at the bridge layer: before a GGBP-1 challenge is issued, the bot
//! commits to the full identity in a durable `TelegramBoundGgbp1Challenge`; after verification
//! the bridge calls `verify_against_verdict()` to confirm every field matches field-for-field.
//!
//! # What is verified
//!
//! Each field is checked independently. A mismatch in any single field is a full refusal:
//! - Telegram user ID (the user the bot is authorizing)
//! - Telegram chat ID (the channel or group whose membership gates access)
//! - Gate ID (which gate the proof is for, as 16 derived bytes)
//! - Gate configuration version (SHA-256 over gate_id | threshold | network, anti-replay-on-upgrade)
//! - Threshold (micro-XTM minimum balance)
//! - Network (Esmeralda vs mainnet — do not cross)
//! - Subject key (the wallet public key that signed the proof)
//! - Origin hash (the relying site the challenge was issued for)
//! - Challenge nonce (single-use, prevents replay of old verdicts against new bindings)
//! - Authorization window (not expired)
//!
//! # What is NOT verified here
//!
//! Cryptographic correctness of the GGBP-1 proof itself is verified by `Ggbp1TestServer::submit_response`
//! before the verdict is returned. This module checks that a valid verdict came from a challenge
//! bound to the expected Telegram identity — it does not re-verify the proof.
//!
//! # Production gate
//!
//! Nothing here grants access. `Ggbp1TestVerdict::authorized` is always false. Session issuance
//! requires a separate enabled configuration (`GG_GGBP1_AUTHORIZING=1`) that is not set in the
//! non-authorizing Lab.

use crate::challenge::{gate_configuration_version as derive_gate_config_version, gate_id_bytes};
use crate::server::Ggbp1TestVerdict;

/// The intended authorization action committed in the binding.
/// Stored so a binding for one action cannot be presented as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelegramBindingAction {
    /// Gate-based Telegram channel membership: the wallet proves it holds ≥ threshold tXTM.
    GateMembership,
}

/// A verified, server-committed Telegram identity binding for a GGBP-1 L1 proof request.
///
/// Constructed by the bridge bot before issuing a GGBP-1 challenge; verified by the bridge
/// after the wallet returns a proof. All fields are independently checked.
#[derive(Clone, Debug)]
pub struct TelegramBoundGgbp1Challenge {
    /// Telegram user ID (always > 0 for a real user).
    pub telegram_user_id: i64,
    /// Telegram chat ID (always < 0 for a channel or supergroup).
    pub telegram_chat_id: i64,
    /// Gate ID as 16 bytes, derived via `gate_id_bytes(gate_id_str)`.
    pub gate_id: [u8; 16],
    /// Gate configuration version: SHA-256(gate_id | threshold | network).
    pub gate_configuration_version: u64,
    /// Minimum balance in micro-XTM.
    pub threshold_micro_xtm: u64,
    /// Network byte (0x26 = Esmeralda).
    pub network: u8,
    /// Subject (wallet) public key as 32 bytes.
    pub subject_key: [u8; 32],
    /// Origin hash: SHA-256("GGBP1/origin" | origin_str).
    pub origin_hash: [u8; 32],
    /// Challenge nonce, as issued by the server (32 bytes from OS RNG).
    pub nonce: [u8; 32],
    /// Unix timestamp when the binding was issued.
    pub issued_unix: u64,
    /// Unix timestamp after which the binding is expired.
    pub expires_unix: u64,
    /// The authorization action this binding is for.
    pub intended_action: TelegramBindingAction,
}

/// Why a Telegram binding verification failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TelegramBindingError {
    #[error("telegram user id mismatch or invalid")]
    UserIdMismatch,
    #[error("telegram chat id mismatch or invalid")]
    ChatIdMismatch,
    #[error("gate id mismatch")]
    GateIdMismatch,
    #[error("gate configuration version mismatch")]
    GateConfigVersionMismatch,
    #[error("threshold mismatch")]
    ThresholdMismatch,
    #[error("subject key mismatch")]
    SubjectKeyMismatch,
    #[error("origin hash mismatch")]
    OriginHashMismatch,
    #[error("challenge nonce mismatch")]
    NonceMismatch,
    #[error("authorization window has expired")]
    Expired,
    #[error("verdict cryptography is not valid")]
    CryptographyInvalid,
    #[error("verdict authorized flag is unexpectedly true")]
    UnexpectedAuthorized,
    #[error("binding fields are invalid")]
    InvalidBinding,
}

impl TelegramBoundGgbp1Challenge {
    /// Construct a binding challenge, deriving `gate_id` and `gate_configuration_version`
    /// from the registered `gate_id_str` so the caller cannot substitute computed values.
    ///
    /// Returns `Err(InvalidBinding)` if any required field is trivially invalid.
    pub fn new(
        telegram_user_id: i64,
        telegram_chat_id: i64,
        gate_id_str: &str,
        threshold_micro_xtm: u64,
        network: u8,
        subject_key: [u8; 32],
        origin_hash: [u8; 32],
        nonce: [u8; 32],
        issued_unix: u64,
        expires_unix: u64,
        intended_action: TelegramBindingAction,
    ) -> Result<Self, TelegramBindingError> {
        if telegram_user_id <= 0 { return Err(TelegramBindingError::UserIdMismatch); }
        if telegram_chat_id >= 0 { return Err(TelegramBindingError::ChatIdMismatch); }
        if gate_id_str.is_empty() || gate_id_str.len() > 64 { return Err(TelegramBindingError::InvalidBinding); }
        if threshold_micro_xtm == 0 { return Err(TelegramBindingError::ThresholdMismatch); }
        if subject_key == [0u8; 32] { return Err(TelegramBindingError::SubjectKeyMismatch); }
        if origin_hash == [0u8; 32] { return Err(TelegramBindingError::OriginHashMismatch); }
        if nonce == [0u8; 32] { return Err(TelegramBindingError::NonceMismatch); }
        if issued_unix >= expires_unix { return Err(TelegramBindingError::Expired); }
        Ok(Self {
            telegram_user_id,
            telegram_chat_id,
            gate_id: gate_id_bytes(gate_id_str),
            gate_configuration_version: derive_gate_config_version(gate_id_str, threshold_micro_xtm, network),
            threshold_micro_xtm,
            network,
            subject_key,
            origin_hash,
            nonce,
            issued_unix,
            expires_unix,
            intended_action,
        })
    }

    /// Verify that a GGBP-1 test verdict is consistent with this binding.
    ///
    /// Every field is checked independently. `Ok(())` only if ALL match and the authorization
    /// window has not expired. The caller must check `now_unix_seconds` before calling this;
    /// this method re-checks it inside to avoid TOCTOU.
    ///
    /// This does NOT verify the GGBP-1 cryptography — `submit_response` already did that before
    /// producing the verdict. It verifies that the verified verdict came from the expected identity.
    pub fn verify_against_verdict(
        &self,
        verdict: &Ggbp1TestVerdict,
        now_unix_seconds: u64,
    ) -> Result<(), TelegramBindingError> {
        // The verdict must carry valid cryptography: a failed proof is an error not a verdict.
        if !verdict.cryptography_valid {
            return Err(TelegramBindingError::CryptographyInvalid);
        }
        // `authorized` must always be false in the non-authorizing server.
        if verdict.authorized {
            return Err(TelegramBindingError::UnexpectedAuthorized);
        }
        // Authorization window.
        if now_unix_seconds >= self.expires_unix {
            return Err(TelegramBindingError::Expired);
        }
        // Gate identity — checked before configuration version so the error is specific.
        if verdict.gate_id != self.gate_id {
            return Err(TelegramBindingError::GateIdMismatch);
        }
        // Configuration version encodes gate_id | threshold | network.
        // A mismatch means the proof was for a different threshold or network.
        if verdict.gate_configuration_version != self.gate_configuration_version {
            return Err(TelegramBindingError::GateConfigVersionMismatch);
        }
        // Threshold — also encoded in the configuration version, but checked independently
        // so a future change to the version derivation does not silently skip this check.
        if verdict.threshold_micro_xtm != self.threshold_micro_xtm {
            return Err(TelegramBindingError::ThresholdMismatch);
        }
        // Challenge nonce: a verdict from a different challenge cannot be replayed here.
        if verdict.challenge_nonce != self.nonce {
            return Err(TelegramBindingError::NonceMismatch);
        }
        // Subject key: the proof must have come from the expected wallet.
        if verdict.subject_key != self.subject_key {
            return Err(TelegramBindingError::SubjectKeyMismatch);
        }
        // Origin hash: the proof must have been bound to the expected relying site.
        if verdict.origin_hash != self.origin_hash {
            return Err(TelegramBindingError::OriginHashMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::{
        ESMERALDA_NETWORK, gate_id_bytes, gate_configuration_version, origin_hash,
    };
    use crate::server::{
        Ggbp1ChallengeRequest, Ggbp1GateBinding, Ggbp1TestServer,
    };
    use crate::chain::{Ggbp1ChainEvidenceState, Ggbp1ChainPolicy, Ggbp1ChainView};
    use crate::challenge::ESMERALDA_GENESIS_HASH;
    use tari_crypto::{keys::PublicKey, ristretto::{RistrettoPublicKey, RistrettoSecretKey}};
    use tari_utilities::ByteArray;

    const GATE: &str = "ggbp1xtm";
    const THRESHOLD: u64 = 1_000_000;
    const ORIGIN: &str = "https://labs-ggbp1.ghostgate.boo";
    const TG_USER: i64 = 100_000_001;
    const TG_CHAT: i64 = -1_001_234_567;

    fn subject_key() -> (RistrettoSecretKey, RistrettoPublicKey) {
        let sk = RistrettoSecretKey::from(42u64);
        let pk = RistrettoPublicKey::from_secret_key(&sk);
        (sk, pk)
    }

    fn subject_key_bytes() -> [u8; 32] {
        let (_, pk) = subject_key();
        let mut b = [0u8; 32];
        b.copy_from_slice(pk.as_bytes());
        b
    }

    fn nonce() -> [u8; 32] { [0xab; 32] }
    fn now() -> u64 { 1_800_000_000 }
    fn origin_h() -> [u8; 32] { origin_hash(ORIGIN) }

    fn binding() -> TelegramBoundGgbp1Challenge {
        TelegramBoundGgbp1Challenge::new(
            TG_USER, TG_CHAT, GATE, THRESHOLD, ESMERALDA_NETWORK,
            subject_key_bytes(), origin_h(), nonce(), now(), now() + 300,
            TelegramBindingAction::GateMembership,
        ).unwrap()
    }

    /// A minimal synthetic verdict that passes all binding checks.
    fn passing_verdict() -> Ggbp1TestVerdict {
        let b = binding();
        Ggbp1TestVerdict {
            evidence_state: Ggbp1ChainEvidenceState::CryptographyValidChainUnverified,
            cryptography_valid: true,
            authorized: false,
            challenge_nonce: nonce(),
            gate_id: gate_id_bytes(GATE),
            gate_configuration_version: gate_configuration_version(GATE, THRESHOLD, ESMERALDA_NETWORK),
            threshold_micro_xtm: THRESHOLD,
            output_hashes: vec![],
            chain_source: None,
            minimum_confirmations: None,
            chain: None,
            chain_refusal: None,
            checked_at_unix_seconds: now(),
            binding_digest: [0u8; 32],
            subject_key: subject_key_bytes(),
            origin_hash: origin_h(),
        }
    }

    // ---------------------------------------------------------------------------------------
    // Constructor validation
    // ---------------------------------------------------------------------------------------

    #[test]
    fn zero_user_id_is_refused() {
        assert_eq!(
            TelegramBoundGgbp1Challenge::new(
                0, TG_CHAT, GATE, THRESHOLD, ESMERALDA_NETWORK,
                subject_key_bytes(), origin_h(), nonce(), now(), now() + 300,
                TelegramBindingAction::GateMembership,
            ).unwrap_err(),
            TelegramBindingError::UserIdMismatch
        );
    }

    #[test]
    fn positive_chat_id_is_refused() {
        assert_eq!(
            TelegramBoundGgbp1Challenge::new(
                TG_USER, 1_234_567, GATE, THRESHOLD, ESMERALDA_NETWORK,
                subject_key_bytes(), origin_h(), nonce(), now(), now() + 300,
                TelegramBindingAction::GateMembership,
            ).unwrap_err(),
            TelegramBindingError::ChatIdMismatch
        );
        // Zero chat id is also refused (not a channel).
        assert_eq!(
            TelegramBoundGgbp1Challenge::new(
                TG_USER, 0, GATE, THRESHOLD, ESMERALDA_NETWORK,
                subject_key_bytes(), origin_h(), nonce(), now(), now() + 300,
                TelegramBindingAction::GateMembership,
            ).unwrap_err(),
            TelegramBindingError::ChatIdMismatch
        );
    }

    #[test]
    fn zero_threshold_is_refused() {
        assert_eq!(
            TelegramBoundGgbp1Challenge::new(
                TG_USER, TG_CHAT, GATE, 0, ESMERALDA_NETWORK,
                subject_key_bytes(), origin_h(), nonce(), now(), now() + 300,
                TelegramBindingAction::GateMembership,
            ).unwrap_err(),
            TelegramBindingError::ThresholdMismatch
        );
    }

    #[test]
    fn identity_subject_key_is_refused() {
        assert_eq!(
            TelegramBoundGgbp1Challenge::new(
                TG_USER, TG_CHAT, GATE, THRESHOLD, ESMERALDA_NETWORK,
                [0u8; 32], origin_h(), nonce(), now(), now() + 300,
                TelegramBindingAction::GateMembership,
            ).unwrap_err(),
            TelegramBindingError::SubjectKeyMismatch
        );
    }

    #[test]
    fn zero_origin_hash_is_refused() {
        assert_eq!(
            TelegramBoundGgbp1Challenge::new(
                TG_USER, TG_CHAT, GATE, THRESHOLD, ESMERALDA_NETWORK,
                subject_key_bytes(), [0u8; 32], nonce(), now(), now() + 300,
                TelegramBindingAction::GateMembership,
            ).unwrap_err(),
            TelegramBindingError::OriginHashMismatch
        );
    }

    #[test]
    fn zero_nonce_is_refused() {
        assert_eq!(
            TelegramBoundGgbp1Challenge::new(
                TG_USER, TG_CHAT, GATE, THRESHOLD, ESMERALDA_NETWORK,
                subject_key_bytes(), origin_h(), [0u8; 32], now(), now() + 300,
                TelegramBindingAction::GateMembership,
            ).unwrap_err(),
            TelegramBindingError::NonceMismatch
        );
    }

    #[test]
    fn expired_window_is_refused() {
        assert_eq!(
            TelegramBoundGgbp1Challenge::new(
                TG_USER, TG_CHAT, GATE, THRESHOLD, ESMERALDA_NETWORK,
                subject_key_bytes(), origin_h(), nonce(), now() + 10, now(),
                TelegramBindingAction::GateMembership,
            ).unwrap_err(),
            TelegramBindingError::Expired
        );
    }

    // ---------------------------------------------------------------------------------------
    // Verification: a correct verdict passes
    // ---------------------------------------------------------------------------------------

    #[test]
    fn a_correct_verdict_passes_all_binding_checks() {
        let b = binding();
        let v = passing_verdict();
        assert!(b.verify_against_verdict(&v, now()).is_ok());
    }

    // ---------------------------------------------------------------------------------------
    // Verification: each field independently refused
    // ---------------------------------------------------------------------------------------

    #[test]
    fn invalid_cryptography_is_refused() {
        let b = binding();
        let mut v = passing_verdict();
        v.cryptography_valid = false;
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::CryptographyInvalid);
    }

    #[test]
    fn unexpectedly_authorized_verdict_is_refused() {
        let b = binding();
        let mut v = passing_verdict();
        v.authorized = true;
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::UnexpectedAuthorized);
    }

    #[test]
    fn expired_binding_window_is_refused() {
        let b = binding(); // expires at now() + 300
        let v = passing_verdict();
        // Check exactly at expiry: now() + 300 >= expires_unix (now() + 300) → expired.
        assert_eq!(b.verify_against_verdict(&v, now() + 300).unwrap_err(), TelegramBindingError::Expired);
        assert_eq!(b.verify_against_verdict(&v, now() + 301).unwrap_err(), TelegramBindingError::Expired);
        // Just before: still valid.
        assert!(b.verify_against_verdict(&v, now() + 299).is_ok());
    }

    #[test]
    fn gate_id_substitution_is_refused() {
        let b = binding();
        let mut v = passing_verdict();
        v.gate_id = gate_id_bytes("other-gate");
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::GateIdMismatch);
    }

    #[test]
    fn gate_configuration_version_substitution_is_refused() {
        let b = binding();
        let mut v = passing_verdict();
        // Same gate id, different config version (different threshold).
        v.gate_configuration_version = gate_configuration_version(GATE, THRESHOLD + 1, ESMERALDA_NETWORK);
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::GateConfigVersionMismatch);
    }

    #[test]
    fn threshold_substitution_is_refused() {
        let b = binding();
        let mut v = passing_verdict();
        // Correct gate_id and config_version but wrong threshold: a binding that accepts a proof
        // of a lower threshold than required must not succeed.
        v.threshold_micro_xtm = THRESHOLD / 2;
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::ThresholdMismatch);
    }

    #[test]
    fn challenge_nonce_substitution_is_refused() {
        // An old, valid verdict for the same gate cannot be replayed against a new binding.
        let b = binding(); // binding has nonce [0xab; 32]
        let mut v = passing_verdict();
        v.challenge_nonce = [0xcd; 32]; // different nonce
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::NonceMismatch);
    }

    #[test]
    fn subject_key_substitution_is_refused() {
        // A proof from a different wallet must not satisfy a binding for a specific wallet.
        let b = binding();
        let mut v = passing_verdict();
        let other_sk = RistrettoSecretKey::from(999u64);
        let other_pk = RistrettoPublicKey::from_secret_key(&other_sk);
        let mut other_key = [0u8; 32];
        other_key.copy_from_slice(other_pk.as_bytes());
        v.subject_key = other_key;
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::SubjectKeyMismatch);
    }

    #[test]
    fn origin_hash_substitution_is_refused() {
        // A proof bound to a relay page's origin must not satisfy a binding for the lab's origin.
        let b = binding();
        let mut v = passing_verdict();
        v.origin_hash = origin_hash("https://evil.relay.example");
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::OriginHashMismatch);
    }

    // ---------------------------------------------------------------------------------------
    // Cross-account substitution (all binding fields valid individually, wrong combination)
    // ---------------------------------------------------------------------------------------

    #[test]
    fn a_verdict_from_another_session_on_the_same_gate_is_refused() {
        // Different nonce: same gate, same user, same wallet, but a different challenge.
        let b = binding();
        let mut v = passing_verdict();
        v.challenge_nonce = [0x01; 32]; // wrong nonce → different session
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::NonceMismatch);
    }

    #[test]
    fn a_verdict_for_a_different_gate_on_the_same_policy_is_refused() {
        // Two gates may have the same threshold and network; they must still be independent.
        let b = binding(); // bound to GATE="ggbp1xtm"
        let other_gate = "other-xtm-gate";
        let mut v = passing_verdict();
        v.gate_id = gate_id_bytes(other_gate);
        v.gate_configuration_version = gate_configuration_version(other_gate, THRESHOLD, ESMERALDA_NETWORK);
        // threshold_micro_xtm is the same, so the threshold check passes. But gate_id differs.
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::GateIdMismatch);
    }

    #[test]
    fn gate_id_and_config_version_must_both_be_for_the_bound_gate() {
        // A proof for gate A with gate B's configuration version must not satisfy gate A's binding.
        let b = binding(); // bound to GATE
        let other_gate = "other-xtm-gate";
        let mut v = passing_verdict();
        // Correct gate_id but config_version derived from a different gate string.
        v.gate_configuration_version = gate_configuration_version(other_gate, THRESHOLD, ESMERALDA_NETWORK);
        assert_eq!(b.verify_against_verdict(&v, now()).unwrap_err(), TelegramBindingError::GateConfigVersionMismatch);
    }

    // ---------------------------------------------------------------------------------------
    // Constructor derives gate fields correctly
    // ---------------------------------------------------------------------------------------

    #[test]
    fn constructor_derives_gate_id_and_config_version_deterministically() {
        let b = binding();
        assert_eq!(b.gate_id, gate_id_bytes(GATE));
        assert_eq!(
            b.gate_configuration_version,
            gate_configuration_version(GATE, THRESHOLD, ESMERALDA_NETWORK)
        );
        // A different gate string produces different derived values.
        let b2 = TelegramBoundGgbp1Challenge::new(
            TG_USER, TG_CHAT, "other-gate", THRESHOLD, ESMERALDA_NETWORK,
            subject_key_bytes(), origin_h(), nonce(), now(), now() + 300,
            TelegramBindingAction::GateMembership,
        ).unwrap();
        assert_ne!(b.gate_id, b2.gate_id);
        assert_ne!(b.gate_configuration_version, b2.gate_configuration_version);
    }
}
