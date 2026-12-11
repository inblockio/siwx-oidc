---- MODULE SystemFlow ----
\* End-to-end synchronized composition across the entire login, grant/device,
\* cross-signing/4S/QR reset, and client-window lifecycle.
\*
\* Bridges the five modular specs (AuthIdentity, GrantDevice, CryptoResetQR,
\* ClientWindow, SessionDetails) into one phased journey so TLC exhaustively checks cross-layer
\* coupling, deadlock freedom, and global AlwaysRecoverable liveness in < 10 s.
\*
\* LegacyMode = TRUE reproduces the 2026-12-01 cross-layer half-reset + QR orphan
\* failure and violates CrossLayerConsistency / NoHalfResetSilentSuccess.

EXTENDS Naturals, FiniteSets, Types

CONSTANT
    \* @type: Bool;
    LegacyMode

VARIABLES
    \* @type: Str;
    stage,             \* "Auth" | "Grant" | "Crypto" | "Reset" | "QR" | "Shell" | "AccountManage" | "TerminalClean"
    \* @type: Str;
    accountState,      \* AccountStates
    \* @type: Str;
    deviceState,       \* "None" | "Active" | "Deleted"
    \* @type: Str;
    grantState,        \* "None" | "Active" | "RotatedUnused" | "Revoked"
    \* @type: Str;
    pubXs,             \* KeyVersions
    \* @type: Str;
    priv4S,            \* Priv4SValues
    \* @type: Str;
    modal,             \* "None" | "CompleteSecurity" | "Msc4312Card" | "ForceRecovery" | "StackedConflict"
    \* @type: Str;
    popupState,        \* PopupStates
    \* @type: Str;
    qrOutcome,         \* "None" | "Offered" | "BlockedHalfReset" | "Linked" | "OrphanDevice"
    \* @type: Str;
    lastCanonicalId    \* Tracks exact CanonicalStateIds classification at every step

sysVars == <<stage, accountState, deviceState, grantState, pubXs, priv4S,
             modal, popupState, qrOutcome, lastCanonicalId>>

SysTypeOK ==
    /\ stage \in {"Auth", "Grant", "Crypto", "Reset", "QR", "Shell", "AccountManage", "TerminalClean"}
    /\ accountState \in AccountStates
    /\ deviceState \in {"None", "Active", "Deleted"}
    /\ grantState \in {"None", "Active", "RotatedUnused", "Revoked"}
    /\ pubXs \in KeyVersions
    /\ priv4S \in Priv4SValues
    /\ modal \in {"None", "CompleteSecurity", "Msc4312Card", "ForceRecovery", "StackedConflict"}
    /\ popupState \in PopupStates
    /\ qrOutcome \in {"None", "Offered", "BlockedHalfReset", "Linked", "OrphanDevice"}
    /\ lastCanonicalId \in CanonicalStateIds

SysInit ==
    /\ stage = "Auth"
    /\ accountState \in {"Absent", "Active", "Deactivated", "Erased"}
    /\ deviceState = "None"
    /\ grantState = "None"
    /\ pubXs = IF accountState = "Active" THEN "V1" ELSE "Absent"
    /\ priv4S = IF accountState = "Active" THEN "V1" ELSE "Absent"
    /\ modal = "None"
    /\ popupState = "Closed"
    /\ qrOutcome = "None"
    /\ lastCanonicalId = "OWNED_AUTH_IDLE"

\* ---- Stage 1: Auth -> Grant ----

AuthSucceedsProvisionDevice ==
    /\ stage = "Auth"
    /\ accountState \in {"Absent", "Active"}
    /\ accountState' = "Active"
    /\ deviceState' = "Active"
    /\ grantState' = "Active"
    /\ stage' = "Grant"
    /\ lastCanonicalId' = "OWNED_GRANT_ACTIVE"
    /\ UNCHANGED <<pubXs, priv4S, modal, popupState, qrOutcome>>

AuthRefusedDead ==
    /\ stage = "Auth"
    /\ accountState \in {"Deactivated", "Erased"}
    /\ stage' = "TerminalClean"
    /\ lastCanonicalId' = "OWNED_AUTH_REFUSED_DEACTIVATED"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, priv4S, modal, popupState, qrOutcome>>

AuthExpiredRedirect ==
    /\ stage = "Auth"
    /\ stage' = "TerminalClean"
    /\ lastCanonicalId' = "OWNED_AUTH_SESSION_EXPIRED_REDIRECT"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, priv4S, modal, popupState, qrOutcome>>

AuthPasskeyLostOut ==
    /\ stage = "Auth"
    /\ accountState = "Active"
    /\ accountState' = "Unrecoverable"
    /\ stage' = "TerminalClean"
    /\ lastCanonicalId' = "OUT_PASSKEY_LOST_UNRECOVERABLE"
    /\ UNCHANGED <<deviceState, grantState, pubXs, priv4S, modal, popupState, qrOutcome>>

\* ---- Stage 2: Grant -> Crypto / Shell ----

GrantRotateAndContinue ==
    /\ stage = "Grant"
    /\ grantState = "Active"
    /\ grantState' = "RotatedUnused"
    /\ lastCanonicalId' = "OWNED_GRANT_ROTATED_REPLAYABLE"
    /\ UNCHANGED <<stage, accountState, deviceState, pubXs, priv4S, modal, popupState, qrOutcome>>

EnterCryptoCheck ==
    /\ stage = "Grant"
    /\ grantState \in {"Active", "RotatedUnused"}
    /\ stage' = "Crypto"
    /\ modal' = IF pubXs = "Absent" THEN "ForceRecovery" ELSE "CompleteSecurity"
    /\ lastCanonicalId' = IF pubXs = "Absent"
                          THEN "OBS_CRYPTO_FIRST_DEVICE_SETUP"
                          ELSE "OBS_WIN_SINGLE_MODAL_UNOCCLUDED"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, priv4S, popupState, qrOutcome>>

\* ---- Stage 3: Crypto Verification or Reset ----

FirstDeviceSetupDone ==
    /\ stage = "Crypto"
    /\ pubXs = "Absent"
    /\ pubXs' = "V1"
    /\ priv4S' = "V1"
    /\ modal' = "None"
    /\ stage' = "Shell"
    /\ lastCanonicalId' = "OBS_CRYPTO_CONSISTENT"
    /\ UNCHANGED <<accountState, deviceState, grantState, popupState, qrOutcome>>

VerifyWithRecoveryKey ==
    /\ stage = "Crypto"
    /\ pubXs = "V1"
    /\ priv4S = "V1"
    /\ modal = "CompleteSecurity"
    /\ modal' = "None"
    /\ stage' = "Shell"
    /\ lastCanonicalId' = "OBS_WIN_POST_DONE_NO_REPROMPT"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, priv4S, popupState, qrOutcome>>

\* Trigger cross-signing reset (either from Crypto gate or from Shell Settings)
TriggerCrossSigningReset ==
    /\ stage \in {"Crypto", "Shell"}
    /\ pubXs = "V1"
    /\ priv4S' = "V2"                      \* Local 4S rewritten; Synapse returns 401
    /\ modal' = "Msc4312Card"
    /\ popupState' \in {"OpenAlive", "OpenNoOpener", "BlockedByBrowser"}
    /\ stage' = "Reset"
    /\ lastCanonicalId' = "OBS_CRYPTO_RESET_LOSS_PREVIEW"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, qrOutcome>>

\* PR #133: live opener receives authDone and auto-retries upload -> 200
ResetPopupAutoRetry ==
    /\ stage = "Reset"
    /\ popupState = "OpenAlive"
    /\ pubXs' = "V2"
    /\ modal' = "None"
    /\ popupState' = "Closed"
    /\ stage' = "Shell"
    /\ lastCanonicalId' = "OBS_CRYPTO_RESET_401_POPUP_AUTO_RETRY"
    /\ UNCHANGED <<accountState, deviceState, grantState, priv4S, qrOutcome>>

\* Lost opener or blocked popup: in-tab Msc4312Card Retry completes upload -> 200
ResetManualInTabRetry ==
    /\ stage = "Reset"
    /\ popupState \in {"OpenNoOpener", "BlockedByBrowser"}
    /\ modal = "Msc4312Card"
    /\ pubXs' = "V2"
    /\ modal' = "None"
    /\ popupState' = "Closed"
    /\ stage' = "Shell"
    /\ lastCanonicalId' = "OBS_WIN_POPUP_BLOCKED_IN_TAB_EXIT"
    /\ UNCHANGED <<accountState, deviceState, grantState, priv4S, qrOutcome>>

\* Legacy pre-PR#133 defect: popup closes without authDone and user returns to Shell half-reset!
LegacyHalfResetEscape ==
    /\ LegacyMode
    /\ stage = "Reset"
    /\ pubXs # priv4S
    /\ modal' = "None"
    /\ popupState' = "Closed"
    /\ stage' = "Shell"
    /\ lastCanonicalId' = "OBS_CRYPTO_HALF_RESET_QR_BLOCKED"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, priv4S, qrOutcome>>

\* ---- Stage 4: QR Device Linking & Clean Sign-Out ----

AttemptQrLinkFromShell ==
    /\ stage = "Shell"
    /\ qrOutcome = "None"
    /\ stage' = "QR"
    /\ IF pubXs = priv4S /\ pubXs \in {"V1", "V2"}
       THEN /\ qrOutcome' = "Linked"
            /\ lastCanonicalId' = "OBS_CRYPTO_CONSISTENT"
       ELSE IF LegacyMode
            THEN /\ qrOutcome' = "OrphanDevice"
                 /\ lastCanonicalId' = "OBS_CRYPTO_HALF_RESET_QR_BLOCKED"
            ELSE /\ qrOutcome' = "BlockedHalfReset"
                 /\ lastCanonicalId' = "OBS_CRYPTO_HALF_RESET_QR_BLOCKED"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, priv4S, modal, popupState>>

SignOutCleanly ==
    /\ stage \in {"Shell", "QR"}
    /\ grantState' = "Revoked"
    /\ deviceState' = "Deleted"
    /\ modal' = "None"
    /\ popupState' = "Closed"
    /\ stage' = "TerminalClean"
    /\ lastCanonicalId' = "OWNED_GRANT_REVOKED_DEVICE_DELETED"
    /\ UNCHANGED <<accountState, pubXs, priv4S, qrOutcome>>

\* ---- Stage 5: /account Session Details & Device Revocation (SM7) ----

OpenAccountSessionDetails ==
    /\ stage = "Shell"
    /\ deviceState = "Active"
    /\ accountState = "Active"
    /\ stage' = "AccountManage"
    /\ lastCanonicalId' = "OWNED_ACCT_DEVICE_VIEW"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, priv4S, modal, popupState, qrOutcome>>

AccountReturnToShell ==
    /\ stage = "AccountManage"
    /\ stage' = "Shell"
    /\ lastCanonicalId' = "OWNED_ACCT_MENU"
    /\ UNCHANGED <<accountState, deviceState, grantState, pubXs, priv4S, modal, popupState, qrOutcome>>

AccountDeleteDeviceAndSignOut ==
    /\ stage = "AccountManage"
    /\ grantState' = "Revoked"
    /\ deviceState' = "Deleted"
    /\ modal' = "None"
    /\ popupState' = "Closed"
    /\ stage' = "TerminalClean"
    /\ lastCanonicalId' = "OWNED_ACCT_DEVICE_DELETED"
    /\ UNCHANGED <<accountState, pubXs, priv4S, qrOutcome>>

SysTerminalStutter ==
    /\ stage = "TerminalClean"
    /\ UNCHANGED sysVars

SysNext ==
    \/ AuthSucceedsProvisionDevice
    \/ AuthRefusedDead
    \/ AuthExpiredRedirect
    \/ AuthPasskeyLostOut
    \/ GrantRotateAndContinue
    \/ EnterCryptoCheck
    \/ FirstDeviceSetupDone
    \/ VerifyWithRecoveryKey
    \/ TriggerCrossSigningReset
    \/ ResetPopupAutoRetry
    \/ ResetManualInTabRetry
    \/ LegacyHalfResetEscape
    \/ AttemptQrLinkFromShell
    \/ SignOutCleanly
    \/ OpenAccountSessionDetails
    \/ AccountReturnToShell
    \/ AccountDeleteDeviceAndSignOut
    \/ SysTerminalStutter

\* ---- Global Cross-Layer Safety Invariants ----

\* Every state visited is explicitly classified in Types!CanonicalStateIds
StateClassified == lastCanonicalId \in CanonicalStateIds

\* Never arrive in Shell with half-reset keys (pubXs # priv4S)
CrossLayerShellConsistent ==
    (stage = "Shell") => (pubXs = priv4S /\ pubXs \in {"V1", "V2"} /\ deviceState = "Active")

\* Never produce an orphan QR device
CrossLayerNoOrphanQr ==
    qrOutcome # "OrphanDevice"

\* Never stack modals or lose in-tab exit when popup is blocked
CrossLayerWindowSafe ==
    /\ modal # "StackedConflict"
    /\ (popupState \in {"OpenNoOpener", "BlockedByBrowser"}) => (modal = "Msc4312Card")

SysInvariants ==
    /\ SysTypeOK
    /\ StateClassified
    /\ CrossLayerShellConsistent
    /\ CrossLayerNoOrphanQr
    /\ CrossLayerWindowSafe

\* ---- Global Liveness (Q2 excludes OUT_PASSKEY_LOST_UNRECOVERABLE terminal naturally
\*      because TerminalClean IS an explicit classified terminal) ----

SysSpec ==
    /\ SysInit
    /\ [][SysNext]_sysVars
    /\ WF_sysVars(AuthSucceedsProvisionDevice \/ AuthRefusedDead \/ AuthExpiredRedirect
                  \/ EnterCryptoCheck \/ FirstDeviceSetupDone \/ VerifyWithRecoveryKey
                  \/ ResetPopupAutoRetry \/ ResetManualInTabRetry \/ SignOutCleanly
                  \/ AccountReturnToShell \/ AccountDeleteDeviceAndSignOut)

AlwaysRecoverable ==
    /\ <>(stage \in {"Shell", "TerminalClean"})
    /\ (stage = "AccountManage") ~> (stage \in {"Shell", "TerminalClean"})

====
