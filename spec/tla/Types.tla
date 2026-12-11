---- MODULE Types ----
\* Canonical state catalog, pinned external boundary metadata, and shared domains
\* for the siwx-oidc + Synapse MAS + Element Web login, device-linking, reset, and
\* window-overlay state machine.
\*
\* SINGLE SOURCE OF TRUTH: scripts/check-tla-ledger.py parses OwnedStateIds,
\* ObservedStateIds, OutStateIds, and boundary constants directly from this file
\* to verify 1:1 parity with Rust tests, Playwright E2E markers (##STATE##), and
\* docs/state-machine/STATE-LEDGER.md.

EXTENDS Naturals, FiniteSets

\* Pinned external client/server boundary verified by this model.
\* Upgrading Element Web or Synapse beyond these tags triggers re-certification
\* in aqua-ops/maintenance/matrix-upgrades/.
ELEMENT_WEB_TAG == "v1.12.35"
SYNAPSE_TAG == "v1.165.0"

\* ---------------------------------------------------------------------------
\* Canonical State IDs (53 total: 39 OWNED, 11 OBSERVED, 3 OUT)
\* ---------------------------------------------------------------------------

\* @type: Set(Str);
OwnedStateIds == {
    \* SM1: Auth, wallet, dual-RP passkey, /link/webauthn
    "OWNED_AUTH_IDLE",
    "OWNED_AUTH_WALLET_SIGNED",
    "OWNED_AUTH_PASSKEY_STEP1",
    "OWNED_AUTH_NEED_SECOND_ASSERTION",
    "OWNED_AUTH_NEW_USER_GATE",
    "OWNED_AUTH_LINK_IN_PROGRESS",
    "OWNED_AUTH_LINK_DONE",
    "OWNED_AUTH_LINK_REFUSED_DEAD_ACCOUNT",
    "OWNED_AUTH_SESSION_EXPIRED_REDIRECT",
    "OWNED_AUTH_REFUSED_DEACTIVATED",
    "OWNED_AUTH_REFUSED_DELETED_DEVICE",
    "OWNED_AUTH_UPSERT_UNAVAILABLE",
    "OWNED_AUTH_CODE_ISSUED",
    \* SM2: MSC4191 / MSC4312 /account
    "OWNED_ACCT_REAUTH_GATE",
    "OWNED_ACCT_SESSION_ACTIVE",
    "OWNED_ACCT_RESET_OPENER_NOTIFIED",
    "OWNED_ACCT_RESET_MANUAL_RETRY",
    "OWNED_ACCT_RESET_UNCONFIRMED",
    "OWNED_ACCT_DEACTIVATED",
    "OWNED_ACCT_ERASED",
    \* SM7: /account session details, dual-RP passkey re-auth & navigation
    "OWNED_ACCT_PASSKEY_UNIFIED_START",
    "OWNED_ACCT_PASSKEY_NEED_SECOND_ASSERTION",
    "OWNED_ACCT_PASSKEY_LEGACY_FALLBACK",
    "OWNED_ACCT_MENU",
    "OWNED_ACCT_PROFILE",
    "OWNED_ACCT_DEVICES_LIST",
    "OWNED_ACCT_DEVICE_VIEW",
    "OWNED_ACCT_DEVICE_DELETE_CONFIRM",
    "OWNED_ACCT_DEVICE_DELETED",
    "OWNED_ACCT_SIGNED_OUT",
    "OWNED_ACCT_SESSION_EXPIRED_401",
    \* SM4: OAuth code, Lua grant rotation, Synapse device & SS4 flags
    "OWNED_GRANT_CODE_PEEKED_FAULT",
    "OWNED_GRANT_ACTIVE",
    "OWNED_GRANT_ROTATED_REPLAYABLE",
    "OWNED_GRANT_REUSE_DETECTED",
    "OWNED_GRANT_REVOKED_DEVICE_DELETED",
    "OWNED_GRANT_REDIS_FAULT_503",
    \* SM5: RFC 8628 /device authorization & login_hint
    "OWNED_DEVICE_CODE_PENDING_HINT",
    "OWNED_DEVICE_CODE_WRONG_ACCOUNT"
}

\* @type: Set(Str);
ObservedStateIds == {
    \* SM3: Cross-signing, 4S, backup, tombstone, reset & QR consistency
    "OBS_CRYPTO_CONSISTENT",
    "OBS_CRYPTO_FIRST_DEVICE_SETUP",
    "OBS_CRYPTO_TOMBSTONE_RECOVERED",
    "OBS_CRYPTO_INDETERMINATE_UNLOCK_ONLY",
    "OBS_CRYPTO_RESET_LOSS_PREVIEW",
    "OBS_CRYPTO_RESET_401_POPUP_AUTO_RETRY",
    "OBS_CRYPTO_HALF_RESET_QR_BLOCKED",
    \* SM6: Client window / modal / popup / busy-overlay exclusivity
    "OBS_WIN_SINGLE_MODAL_UNOCCLUDED",
    "OBS_WIN_POST_DONE_NO_REPROMPT",
    "OBS_WIN_BUSY_TIMEOUT_EXIT",
    "OBS_WIN_POPUP_BLOCKED_IN_TAB_EXIT"
}

\* @type: Set(Str);
OutStateIds == {
    "OUT_PASSKEY_LOST_UNRECOVERABLE",
    "OUT_ELEMENT_X_MOBILE_CLIENT",
    "OUT_BROWSER_NATIVE_CHROME_OVERLAY"
}

\* @type: Set(Str);
CanonicalStateIds == OwnedStateIds \union ObservedStateIds \union OutStateIds

\* ---------------------------------------------------------------------------
\* Shared Value Domains
\* ---------------------------------------------------------------------------

\* @type: Set(Str);
AccountStates == {"Absent", "Active", "Deactivated", "Erased", "Unrecoverable"}

\* @type: Set(Str);
KeyVersions == {"Absent", "V1", "V2"}

\* @type: Set(Str);
Priv4SValues == {"Absent", "TombstoneEmpty", "V1", "V2"}

\* @type: Set(Str);
BackupValues == {"Absent", "V1", "V2", "Deleted"}

\* @type: Set(Str);
Probe4SValues == {"None", "HasKey", "NotFound", "Tombstone", "Indeterminate"}

\* @type: Set(Str);
ModalKinds == {
    "CompleteSecurity",
    "AccessSecretStorage",
    "ForceRecoveryQuestion",
    "ResetIdentity",
    "Msc4312Card"
}

\* @type: Set(Str);
PopupStates == {"Closed", "OpenAlive", "OpenNoOpener", "BlockedByBrowser"}

\* @type: Set(Str);
OsOverlayStates == {"None", "WebAuthnStep1", "WebAuthnStep2Gesture", "WalletPopup", "ToastWarning"}

====
