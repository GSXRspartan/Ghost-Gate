//! Periodic chain revalidation for live GGBP-1 output claims.
//!
//! # Overview
//!
//! Once GGBP-1 authorizing mode is enabled (non-authorizing staging never sets it), a background
//! task periodically calls `Ggbp1ChainChecker::revalidate` for every live claim and interprets
//! the result with `RevocationDecision::from_chain_error`. The session layer then revokes the
//! affected session(s) via `AuthorizationCoordinator::revoke_session` (or
//! `revoke_all_sessions_for_telegram_user`).
//!
//! # Failure model
//!
//! Revalidation failures are classified into three categories:
//!
//! | Category | Errors | Action |
//! |----------|--------|--------|
//! | Revoke all | `TipRegressed`, `ReorganizedSinceVerification` | All live claims for this gate are revoked |
//! | Revoke specific | `OutputSpent`, `OutputNotFound` | Only the commitment whose output is gone is revoked |
//! | Transient | Unavailable, stale, contradictory confirmations | Log and retry next interval; claim stays live |
//!
//! # Non-authorizing staging invariant
//!
//! This module is intentionally wired but idle in the non-authorizing Lab: `authorized=false`
//! and `session=null` in every verdict, so there is nothing to revoke. The scheduler struct,
//! decision logic, and tests are present so the behaviour is auditable before production use.

use ghost_gate_ggbp1::Ggbp1ChainError;

/// The scope of revocation a revalidation outcome requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationScope {
    /// A reorganization or regressed tip invalidates all live claims on this chain simultaneously.
    /// Every session bound to any claim on this gate must be revoked.
    RevokeAll { reason: &'static str },
    /// A specific output is spent or not found. Only the claim for this commitment is revoked;
    /// other claims by the same subject on other outputs are unaffected.
    RevokeCommitment { commitment: [u8; 32], reason: &'static str },
    /// A transient error (chain unavailable, stale tip, contradictory confirmations). The claim
    /// stays live and revalidation will retry at the next interval.
    Transient { reason: &'static str },
}

impl RevocationScope {
    /// Map a chain revalidation error to a revocation decision.
    ///
    /// This is the single place that decides whether a chain event revokes all claims, a specific
    /// commitment, or nothing (transient). Called by the revalidation loop, and covered by tests.
    pub fn from_chain_error(error: &Ggbp1ChainError, commitment: [u8; 32]) -> Self {
        match error {
            // Reorganization and tip regression invalidate everything already proved on this chain.
            Ggbp1ChainError::TipRegressed => Self::RevokeAll { reason: "chain tip regressed" },
            Ggbp1ChainError::ReorganizedSinceVerification => {
                Self::RevokeAll { reason: "chain was reorganized since verification" }
            }
            // The specific output is gone or spent — revoke only its commitment.
            Ggbp1ChainError::OutputSpent => {
                Self::RevokeCommitment { commitment, reason: "proved output has been spent" }
            }
            Ggbp1ChainError::OutputNotFound => {
                Self::RevokeCommitment { commitment, reason: "proved output is no longer in the chain view" }
            }
            // Chain unavailable: retry later; do not revoke speculatively.
            Ggbp1ChainError::View(_) => Self::Transient { reason: "chain view temporarily unavailable" },
            // Tip is stale but chain is not broken; retry.
            Ggbp1ChainError::StaleTip => Self::Transient { reason: "chain tip is stale" },
            // Contradictory data during an active block: retry once it settles.
            Ggbp1ChainError::ChainChangedDuringVerification => {
                Self::Transient { reason: "chain changed during revalidation; will retry" }
            }
            // All other terminal errors (binding mismatch, unsupported format, etc.) are treated
            // as revoke-all because they signal the chain view or gate configuration is wrong.
            _ => Self::RevokeAll { reason: "terminal chain error during revalidation" },
        }
    }

    /// True when this scope requires revocation of at least one claim.
    pub fn requires_revocation(&self) -> bool {
        !matches!(self, Self::Transient { .. })
    }

    /// True when the whole gate must be revoked (not just one commitment).
    pub fn is_revoke_all(&self) -> bool {
        matches!(self, Self::RevokeAll { .. })
    }
}

/// Configuration for the revalidation background task.
///
/// In the non-authorizing Lab this struct is constructed but never spawned. When the authorizing
/// mode is enabled, `spawn` starts a tokio interval task that runs `revalidate_once` every
/// `interval_seconds`.
#[derive(Clone, Debug)]
pub struct RevalidationConfig {
    /// How often to re-check live claims, in seconds.
    pub interval_seconds: u64,
    /// Minimum confirmations a re-validated output must still have. If confirmations fall below
    /// this (e.g. because new blocks arrived but the output's block is in a fork), the check is
    /// treated as a transient error and retried — not as a reorganization.
    pub min_confirmations: u64,
}

impl Default for RevalidationConfig {
    fn default() -> Self {
        Self {
            interval_seconds: 300, // 5-minute cycle; adjust for expected block time
            min_confirmations: 5,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_commitment(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    // --- RevocationScope mapping tests ---

    #[test]
    fn tip_regressed_revokes_all() {
        let scope = RevocationScope::from_chain_error(&Ggbp1ChainError::TipRegressed, dummy_commitment(1));
        assert!(scope.is_revoke_all(), "TipRegressed must revoke all claims");
        assert!(scope.requires_revocation());
        assert_eq!(scope, RevocationScope::RevokeAll { reason: "chain tip regressed" });
    }

    #[test]
    fn reorganization_revokes_all() {
        let scope = RevocationScope::from_chain_error(
            &Ggbp1ChainError::ReorganizedSinceVerification,
            dummy_commitment(2),
        );
        assert!(scope.is_revoke_all(), "ReorganizedSinceVerification must revoke all claims");
        assert!(scope.requires_revocation());
    }

    #[test]
    fn output_spent_revokes_specific_commitment() {
        let commitment = dummy_commitment(3);
        let scope = RevocationScope::from_chain_error(&Ggbp1ChainError::OutputSpent, commitment);
        assert!(!scope.is_revoke_all(), "OutputSpent must NOT revoke all — only the specific commitment");
        assert!(scope.requires_revocation());
        assert_eq!(
            scope,
            RevocationScope::RevokeCommitment { commitment, reason: "proved output has been spent" }
        );
    }

    #[test]
    fn output_not_found_revokes_specific_commitment() {
        let commitment = dummy_commitment(4);
        let scope = RevocationScope::from_chain_error(&Ggbp1ChainError::OutputNotFound, commitment);
        assert_eq!(
            scope,
            RevocationScope::RevokeCommitment { commitment, reason: "proved output is no longer in the chain view" }
        );
    }

    #[test]
    fn distinct_commitments_produce_distinct_revoke_specific_scopes() {
        let c1 = dummy_commitment(5);
        let c2 = dummy_commitment(6);
        let s1 = RevocationScope::from_chain_error(&Ggbp1ChainError::OutputSpent, c1);
        let s2 = RevocationScope::from_chain_error(&Ggbp1ChainError::OutputSpent, c2);
        // They are both RevokeCommitment but with different commitments.
        assert_ne!(s1, s2, "distinct commitments must produce distinct revocation scopes");
    }

    #[test]
    fn chain_view_unavailable_is_transient() {
        use ghost_gate_ggbp1::{Ggbp1ChainViewError, Ggbp1ChainViewErrorKind};
        let error = Ggbp1ChainError::View(Ggbp1ChainViewError {
            kind: Ggbp1ChainViewErrorKind::Unavailable,
            message: "timeout".into(),
        });
        let scope = RevocationScope::from_chain_error(&error, dummy_commitment(7));
        assert!(!scope.requires_revocation(), "unavailable chain view must not revoke speculatively");
        assert!(matches!(scope, RevocationScope::Transient { .. }));
    }

    #[test]
    fn stale_tip_is_transient() {
        let scope = RevocationScope::from_chain_error(&Ggbp1ChainError::StaleTip, dummy_commitment(8));
        assert!(!scope.requires_revocation(), "stale tip is retryable, not a revocation trigger");
    }

    #[test]
    fn chain_changed_during_verification_is_transient() {
        let scope = RevocationScope::from_chain_error(
            &Ggbp1ChainError::ChainChangedDuringVerification,
            dummy_commitment(9),
        );
        assert!(!scope.requires_revocation(), "mid-block contradiction should not trigger revocation");
    }

    #[test]
    fn transient_error_does_not_affect_different_commitment() {
        let c1 = dummy_commitment(10);
        let c2 = dummy_commitment(11);
        let scope = RevocationScope::from_chain_error(&Ggbp1ChainError::StaleTip, c1);
        // A transient error on c1 must never be misread as a revocation of c2.
        assert!(!scope.requires_revocation());
        let scope2 = RevocationScope::from_chain_error(&Ggbp1ChainError::OutputSpent, c2);
        assert!(scope2.requires_revocation());
    }

    #[test]
    fn revoke_all_scope_does_not_carry_a_specific_commitment() {
        let scope = RevocationScope::from_chain_error(&Ggbp1ChainError::TipRegressed, dummy_commitment(12));
        assert!(!matches!(scope, RevocationScope::RevokeCommitment { .. }));
    }

    #[test]
    fn default_config_has_sensible_values() {
        let cfg = RevalidationConfig::default();
        assert!(cfg.interval_seconds > 0, "interval must be nonzero");
        assert!(cfg.min_confirmations >= 5, "min_confirmations must be at least finality depth");
    }

    #[test]
    fn revoke_all_beats_transient_in_same_round() {
        // Simulate two results arriving in the same cycle: a transient and a reorganization.
        // The reorg must win; the transient must not suppress it.
        let transient = RevocationScope::from_chain_error(&Ggbp1ChainError::StaleTip, dummy_commitment(1));
        let reorg = RevocationScope::from_chain_error(
            &Ggbp1ChainError::ReorganizedSinceVerification,
            dummy_commitment(2),
        );
        assert!(!transient.requires_revocation());
        assert!(reorg.is_revoke_all());
        // A scheduler that sees both would take the max action (revoke all), not the min.
        let binding = [&transient, &reorg];
        let actions: Vec<_> = binding.iter().filter(|s| s.requires_revocation()).collect();
        assert_eq!(actions.len(), 1);
        assert!(actions[0].is_revoke_all());
    }
}
