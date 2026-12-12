//! Canonical state IDs and pure transition guards mirroring `spec/tla/Types.tla`.
//!
//! This module lives in the library crate so integration tests (`tests/state_machine_parity.rs`),
//! unit tests, and the binary crate share one compile-time exhaustive state vocabulary.
//! `tests/state_machine_parity.rs` parses `spec/tla/Types.tla` and asserts exact 1:1
//! equality between [`CanonicalState::ALL`] and the TLA+ canonical sets.

use std::sync::OnceLock;

/// Ownership tier of a canonical state, matching `spec/tla/Types.tla`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StateOwnership {
    /// Owned by `siwx-oidc` code and tests (must reach 100% asserted coverage in CI).
    Owned,
    /// Owned by Element Web / Synapse and enforced at the boundary via patches + E2E.
    Observed,
    /// Explicitly out of scope with a signed entry in `spec/tla/accepted_gaps.json`.
    Out,
}

impl StateOwnership {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owned => "OWNED",
            Self::Observed => "OBSERVED",
            Self::Out => "OUT",
        }
    }
}

/// Strength of a `##STATE##` verification marker emitted by tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerMode {
    /// A test actively asserted the invariant or postcondition of this state.
    Asserted,
    /// A test passed through this state without asserting its full invariant.
    Observed,
}

impl MarkerMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asserted => "asserted",
            Self::Observed => "observed",
        }
    }
}

/// Every canonical state modeled in `spec/tla/Types.tla` (53 states: 39 OWNED, 11 OBSERVED, 3 OUT).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CanonicalState {
    // SM1: Auth, wallet, dual-RP passkey, /link/webauthn
    OwnedAuthIdle,
    OwnedAuthWalletSigned,
    OwnedAuthPasskeyStep1,
    OwnedAuthNeedSecondAssertion,
    OwnedAuthNewUserGate,
    OwnedAuthLinkInProgress,
    OwnedAuthLinkDone,
    OwnedAuthLinkRefusedDeadAccount,
    OwnedAuthSessionExpiredRedirect,
    OwnedAuthRefusedDeactivated,
    OwnedAuthRefusedDeletedDevice,
    OwnedAuthUpsertUnavailable,
    OwnedAuthCodeIssued,
    // SM2: MSC4191 / MSC4312 /account
    OwnedAcctReauthGate,
    OwnedAcctSessionActive,
    OwnedAcctResetOpenerNotified,
    OwnedAcctResetManualRetry,
    OwnedAcctResetUnconfirmed,
    OwnedAcctDeactivated,
    OwnedAcctErased,
    // SM7: /account session details, dual-RP passkey re-auth & navigation
    OwnedAcctPasskeyUnifiedStart,
    OwnedAcctPasskeyNeedSecondAssertion,
    OwnedAcctPasskeyLegacyFallback,
    OwnedAcctMenu,
    OwnedAcctProfile,
    OwnedAcctDevicesList,
    OwnedAcctDeviceView,
    OwnedAcctDeviceDeleteConfirm,
    OwnedAcctDeviceDeleted,
    OwnedAcctSignedOut,
    OwnedAcctSessionExpired401,
    // SM4: OAuth code, Lua grant rotation, Synapse device & SS4 flags
    OwnedGrantCodePeekedFault,
    OwnedGrantActive,
    OwnedGrantRotatedReplayable,
    OwnedGrantReuseDetected,
    OwnedGrantRevokedDeviceDeleted,
    OwnedGrantRedisFault503,
    // SM5: RFC 8628 /device authorization & login_hint
    OwnedDeviceCodePendingHint,
    OwnedDeviceCodeWrongAccount,
    // SM3 (OBSERVED): Cross-signing, 4S, backup, tombstone, reset & QR consistency
    ObsCryptoConsistent,
    ObsCryptoFirstDeviceSetup,
    ObsCryptoTombstoneRecovered,
    ObsCryptoIndeterminateUnlockOnly,
    ObsCryptoResetLossPreview,
    ObsCryptoReset401PopupAutoRetry,
    ObsCryptoHalfResetQrBlocked,
    // SM6 (OBSERVED): Client window / modal / popup / busy-overlay exclusivity
    ObsWinSingleModalUnoccluded,
    ObsWinPostDoneNoReprompt,
    ObsWinBusyTimeoutExit,
    ObsWinPopupBlockedInTabExit,
    // OUT: Explicitly accepted gaps
    OutPasskeyLostUnrecoverable,
    OutElementXMobileClient,
    OutBrowserNativeChromeOverlay,
}

impl CanonicalState {
    /// Complete list of all canonical states; pinned 1:1 against `spec/tla/Types.tla`.
    pub const ALL: &'static [Self] = &[
        Self::OwnedAuthIdle,
        Self::OwnedAuthWalletSigned,
        Self::OwnedAuthPasskeyStep1,
        Self::OwnedAuthNeedSecondAssertion,
        Self::OwnedAuthNewUserGate,
        Self::OwnedAuthLinkInProgress,
        Self::OwnedAuthLinkDone,
        Self::OwnedAuthLinkRefusedDeadAccount,
        Self::OwnedAuthSessionExpiredRedirect,
        Self::OwnedAuthRefusedDeactivated,
        Self::OwnedAuthRefusedDeletedDevice,
        Self::OwnedAuthUpsertUnavailable,
        Self::OwnedAuthCodeIssued,
        Self::OwnedAcctReauthGate,
        Self::OwnedAcctSessionActive,
        Self::OwnedAcctResetOpenerNotified,
        Self::OwnedAcctResetManualRetry,
        Self::OwnedAcctResetUnconfirmed,
        Self::OwnedAcctDeactivated,
        Self::OwnedAcctErased,
        Self::OwnedAcctPasskeyUnifiedStart,
        Self::OwnedAcctPasskeyNeedSecondAssertion,
        Self::OwnedAcctPasskeyLegacyFallback,
        Self::OwnedAcctMenu,
        Self::OwnedAcctProfile,
        Self::OwnedAcctDevicesList,
        Self::OwnedAcctDeviceView,
        Self::OwnedAcctDeviceDeleteConfirm,
        Self::OwnedAcctDeviceDeleted,
        Self::OwnedAcctSignedOut,
        Self::OwnedAcctSessionExpired401,
        Self::OwnedGrantCodePeekedFault,
        Self::OwnedGrantActive,
        Self::OwnedGrantRotatedReplayable,
        Self::OwnedGrantReuseDetected,
        Self::OwnedGrantRevokedDeviceDeleted,
        Self::OwnedGrantRedisFault503,
        Self::OwnedDeviceCodePendingHint,
        Self::OwnedDeviceCodeWrongAccount,
        Self::ObsCryptoConsistent,
        Self::ObsCryptoFirstDeviceSetup,
        Self::ObsCryptoTombstoneRecovered,
        Self::ObsCryptoIndeterminateUnlockOnly,
        Self::ObsCryptoResetLossPreview,
        Self::ObsCryptoReset401PopupAutoRetry,
        Self::ObsCryptoHalfResetQrBlocked,
        Self::ObsWinSingleModalUnoccluded,
        Self::ObsWinPostDoneNoReprompt,
        Self::ObsWinBusyTimeoutExit,
        Self::ObsWinPopupBlockedInTabExit,
        Self::OutPasskeyLostUnrecoverable,
        Self::OutElementXMobileClient,
        Self::OutBrowserNativeChromeOverlay,
    ];

    /// Exact string identifier in `spec/tla/Types.tla` and `##STATE##` markers.
    pub const fn id(self) -> &'static str {
        match self {
            Self::OwnedAuthIdle => "OWNED_AUTH_IDLE",
            Self::OwnedAuthWalletSigned => "OWNED_AUTH_WALLET_SIGNED",
            Self::OwnedAuthPasskeyStep1 => "OWNED_AUTH_PASSKEY_STEP1",
            Self::OwnedAuthNeedSecondAssertion => "OWNED_AUTH_NEED_SECOND_ASSERTION",
            Self::OwnedAuthNewUserGate => "OWNED_AUTH_NEW_USER_GATE",
            Self::OwnedAuthLinkInProgress => "OWNED_AUTH_LINK_IN_PROGRESS",
            Self::OwnedAuthLinkDone => "OWNED_AUTH_LINK_DONE",
            Self::OwnedAuthLinkRefusedDeadAccount => "OWNED_AUTH_LINK_REFUSED_DEAD_ACCOUNT",
            Self::OwnedAuthSessionExpiredRedirect => "OWNED_AUTH_SESSION_EXPIRED_REDIRECT",
            Self::OwnedAuthRefusedDeactivated => "OWNED_AUTH_REFUSED_DEACTIVATED",
            Self::OwnedAuthRefusedDeletedDevice => "OWNED_AUTH_REFUSED_DELETED_DEVICE",
            Self::OwnedAuthUpsertUnavailable => "OWNED_AUTH_UPSERT_UNAVAILABLE",
            Self::OwnedAuthCodeIssued => "OWNED_AUTH_CODE_ISSUED",
            Self::OwnedAcctReauthGate => "OWNED_ACCT_REAUTH_GATE",
            Self::OwnedAcctSessionActive => "OWNED_ACCT_SESSION_ACTIVE",
            Self::OwnedAcctResetOpenerNotified => "OWNED_ACCT_RESET_OPENER_NOTIFIED",
            Self::OwnedAcctResetManualRetry => "OWNED_ACCT_RESET_MANUAL_RETRY",
            Self::OwnedAcctResetUnconfirmed => "OWNED_ACCT_RESET_UNCONFIRMED",
            Self::OwnedAcctDeactivated => "OWNED_ACCT_DEACTIVATED",
            Self::OwnedAcctErased => "OWNED_ACCT_ERASED",
            Self::OwnedAcctPasskeyUnifiedStart => "OWNED_ACCT_PASSKEY_UNIFIED_START",
            Self::OwnedAcctPasskeyNeedSecondAssertion => "OWNED_ACCT_PASSKEY_NEED_SECOND_ASSERTION",
            Self::OwnedAcctPasskeyLegacyFallback => "OWNED_ACCT_PASSKEY_LEGACY_FALLBACK",
            Self::OwnedAcctMenu => "OWNED_ACCT_MENU",
            Self::OwnedAcctProfile => "OWNED_ACCT_PROFILE",
            Self::OwnedAcctDevicesList => "OWNED_ACCT_DEVICES_LIST",
            Self::OwnedAcctDeviceView => "OWNED_ACCT_DEVICE_VIEW",
            Self::OwnedAcctDeviceDeleteConfirm => "OWNED_ACCT_DEVICE_DELETE_CONFIRM",
            Self::OwnedAcctDeviceDeleted => "OWNED_ACCT_DEVICE_DELETED",
            Self::OwnedAcctSignedOut => "OWNED_ACCT_SIGNED_OUT",
            Self::OwnedAcctSessionExpired401 => "OWNED_ACCT_SESSION_EXPIRED_401",
            Self::OwnedGrantCodePeekedFault => "OWNED_GRANT_CODE_PEEKED_FAULT",
            Self::OwnedGrantActive => "OWNED_GRANT_ACTIVE",
            Self::OwnedGrantRotatedReplayable => "OWNED_GRANT_ROTATED_REPLAYABLE",
            Self::OwnedGrantReuseDetected => "OWNED_GRANT_REUSE_DETECTED",
            Self::OwnedGrantRevokedDeviceDeleted => "OWNED_GRANT_REVOKED_DEVICE_DELETED",
            Self::OwnedGrantRedisFault503 => "OWNED_GRANT_REDIS_FAULT_503",
            Self::OwnedDeviceCodePendingHint => "OWNED_DEVICE_CODE_PENDING_HINT",
            Self::OwnedDeviceCodeWrongAccount => "OWNED_DEVICE_CODE_WRONG_ACCOUNT",
            Self::ObsCryptoConsistent => "OBS_CRYPTO_CONSISTENT",
            Self::ObsCryptoFirstDeviceSetup => "OBS_CRYPTO_FIRST_DEVICE_SETUP",
            Self::ObsCryptoTombstoneRecovered => "OBS_CRYPTO_TOMBSTONE_RECOVERED",
            Self::ObsCryptoIndeterminateUnlockOnly => "OBS_CRYPTO_INDETERMINATE_UNLOCK_ONLY",
            Self::ObsCryptoResetLossPreview => "OBS_CRYPTO_RESET_LOSS_PREVIEW",
            Self::ObsCryptoReset401PopupAutoRetry => "OBS_CRYPTO_RESET_401_POPUP_AUTO_RETRY",
            Self::ObsCryptoHalfResetQrBlocked => "OBS_CRYPTO_HALF_RESET_QR_BLOCKED",
            Self::ObsWinSingleModalUnoccluded => "OBS_WIN_SINGLE_MODAL_UNOCCLUDED",
            Self::ObsWinPostDoneNoReprompt => "OBS_WIN_POST_DONE_NO_REPROMPT",
            Self::ObsWinBusyTimeoutExit => "OBS_WIN_BUSY_TIMEOUT_EXIT",
            Self::ObsWinPopupBlockedInTabExit => "OBS_WIN_POPUP_BLOCKED_IN_TAB_EXIT",
            Self::OutPasskeyLostUnrecoverable => "OUT_PASSKEY_LOST_UNRECOVERABLE",
            Self::OutElementXMobileClient => "OUT_ELEMENT_X_MOBILE_CLIENT",
            Self::OutBrowserNativeChromeOverlay => "OUT_BROWSER_NATIVE_CHROME_OVERLAY",
        }
    }

    /// Ownership tier matching `OwnedStateIds`, `ObservedStateIds`, `OutStateIds`.
    pub const fn ownership(self) -> StateOwnership {
        match self {
            Self::OwnedAuthIdle
            | Self::OwnedAuthWalletSigned
            | Self::OwnedAuthPasskeyStep1
            | Self::OwnedAuthNeedSecondAssertion
            | Self::OwnedAuthNewUserGate
            | Self::OwnedAuthLinkInProgress
            | Self::OwnedAuthLinkDone
            | Self::OwnedAuthLinkRefusedDeadAccount
            | Self::OwnedAuthSessionExpiredRedirect
            | Self::OwnedAuthRefusedDeactivated
            | Self::OwnedAuthRefusedDeletedDevice
            | Self::OwnedAuthUpsertUnavailable
            | Self::OwnedAuthCodeIssued
            | Self::OwnedAcctReauthGate
            | Self::OwnedAcctSessionActive
            | Self::OwnedAcctResetOpenerNotified
            | Self::OwnedAcctResetManualRetry
            | Self::OwnedAcctResetUnconfirmed
            | Self::OwnedAcctDeactivated
            | Self::OwnedAcctErased
            | Self::OwnedAcctPasskeyUnifiedStart
            | Self::OwnedAcctPasskeyNeedSecondAssertion
            | Self::OwnedAcctPasskeyLegacyFallback
            | Self::OwnedAcctMenu
            | Self::OwnedAcctProfile
            | Self::OwnedAcctDevicesList
            | Self::OwnedAcctDeviceView
            | Self::OwnedAcctDeviceDeleteConfirm
            | Self::OwnedAcctDeviceDeleted
            | Self::OwnedAcctSignedOut
            | Self::OwnedAcctSessionExpired401
            | Self::OwnedGrantCodePeekedFault
            | Self::OwnedGrantActive
            | Self::OwnedGrantRotatedReplayable
            | Self::OwnedGrantReuseDetected
            | Self::OwnedGrantRevokedDeviceDeleted
            | Self::OwnedGrantRedisFault503
            | Self::OwnedDeviceCodePendingHint
            | Self::OwnedDeviceCodeWrongAccount => StateOwnership::Owned,
            Self::ObsCryptoConsistent
            | Self::ObsCryptoFirstDeviceSetup
            | Self::ObsCryptoTombstoneRecovered
            | Self::ObsCryptoIndeterminateUnlockOnly
            | Self::ObsCryptoResetLossPreview
            | Self::ObsCryptoReset401PopupAutoRetry
            | Self::ObsCryptoHalfResetQrBlocked
            | Self::ObsWinSingleModalUnoccluded
            | Self::ObsWinPostDoneNoReprompt
            | Self::ObsWinBusyTimeoutExit
            | Self::ObsWinPopupBlockedInTabExit => StateOwnership::Observed,
            Self::OutPasskeyLostUnrecoverable
            | Self::OutElementXMobileClient
            | Self::OutBrowserNativeChromeOverlay => StateOwnership::Out,
        }
    }
}

fn markers_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        matches!(
            std::env::var("SIWX_EMIT_STATE_MARKERS").ok().as_deref(),
            Some("1" | "true" | "TRUE")
        )
    })
}

/// Format a `##STATE##` ledger marker line (pure, never emits secrets).
pub fn format_state_marker(state: CanonicalState, suite: &str, mode: MarkerMode) -> String {
    format!(
        "##STATE## {{\"state\":\"{}\",\"suite\":\"{}\",\"mode\":\"{}\"}}",
        state.id(),
        suite,
        mode.as_str()
    )
}

/// Emit a `##STATE##` marker to stderr when `SIWX_EMIT_STATE_MARKERS=1`.
/// No-op in production and normal test runs so `LogCapture` stays untouched.
pub fn emit_state_marker(state: CanonicalState, suite: &str, mode: MarkerMode) {
    if markers_enabled() {
        eprintln!("{}", format_state_marker(state, suite, mode));
    }
}

// ---------------------------------------------------------------------------
// Pure Exhaustive Transition Guards (mirroring AuthIdentity.tla)
// ---------------------------------------------------------------------------

/// Account status observed when guarding `/link/webauthn/*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkAccountState {
    Absent,
    Active,
    Deactivated,
    Erased,
    Indeterminate,
}

/// Decision of the `/link/webauthn/*` account-status gate (`NoLinkToDeadAccount`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkGateDecision {
    Allow,
    RefuseDeadAccount,
    ServiceUnavailable,
}

/// Exhaustive guard for `NoLinkToDeadAccount` (`AuthIdentity.tla`).
pub const fn evaluate_link_account_gate(state: LinkAccountState) -> LinkGateDecision {
    match state {
        LinkAccountState::Absent | LinkAccountState::Active => LinkGateDecision::Allow,
        LinkAccountState::Deactivated | LinkAccountState::Erased => {
            LinkGateDecision::RefuseDeadAccount
        }
        LinkAccountState::Indeterminate => LinkGateDecision::ServiceUnavailable,
    }
}

/// Outcome of cross-signing reset readback + opener liveness (`ResetFeedbackHonest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetOutcomeMode {
    ConfirmedLiveOpener,
    ConfirmedNoOpener,
    ReadbackIndeterminate,
}

/// Resulting `/account` UI phase for cross-signing reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountResetUiPhase {
    OpenerNotified,
    ManualRetryRequired,
    ResetUnconfirmed,
}

/// Exhaustive mapping from reset outcome to `/account` UI phase (`AuthIdentity.tla`).
pub const fn evaluate_account_reset_phase(mode: ResetOutcomeMode) -> AccountResetUiPhase {
    match mode {
        ResetOutcomeMode::ConfirmedLiveOpener => AccountResetUiPhase::OpenerNotified,
        ResetOutcomeMode::ConfirmedNoOpener => AccountResetUiPhase::ManualRetryRequired,
        ResetOutcomeMode::ReadbackIndeterminate => AccountResetUiPhase::ResetUnconfirmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_account_gate_is_total_and_refuses_dead_accounts() {
        assert_eq!(
            evaluate_link_account_gate(LinkAccountState::Absent),
            LinkGateDecision::Allow
        );
        assert_eq!(
            evaluate_link_account_gate(LinkAccountState::Active),
            LinkGateDecision::Allow
        );
        assert_eq!(
            evaluate_link_account_gate(LinkAccountState::Deactivated),
            LinkGateDecision::RefuseDeadAccount
        );
        assert_eq!(
            evaluate_link_account_gate(LinkAccountState::Erased),
            LinkGateDecision::RefuseDeadAccount
        );
        assert_eq!(
            evaluate_link_account_gate(LinkAccountState::Indeterminate),
            LinkGateDecision::ServiceUnavailable
        );
    }

    #[test]
    fn account_reset_phase_matches_tla_reset_feedback_honest() {
        assert_eq!(
            evaluate_account_reset_phase(ResetOutcomeMode::ConfirmedLiveOpener),
            AccountResetUiPhase::OpenerNotified
        );
        assert_eq!(
            evaluate_account_reset_phase(ResetOutcomeMode::ConfirmedNoOpener),
            AccountResetUiPhase::ManualRetryRequired
        );
        assert_eq!(
            evaluate_account_reset_phase(ResetOutcomeMode::ReadbackIndeterminate),
            AccountResetUiPhase::ResetUnconfirmed
        );
    }
}
