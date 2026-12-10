---- MODULE CryptoResetQR ----
\* SM3 + SM5: Cross-signing public keys (Synapse), private 4S account data
\* (including {} TombstoneEmpty), room-key backup, MSC4312 reset popup & PR #133
\* authDone retry, Option A safe-reset guards (quantified loss preview, master
\* consistency check before QR offer, fail-toward-unlock on indeterminate probe),
\* and RFC 8628 / MSC4108 QR device linking.
\*
\* LegacyMode = TRUE reproduces:
\*   1. 2026-12-01 half-reset silent success (no authDone -> Completed with pubXs # priv4S)
\*   2. QR offered in HalfReset state -> AbortedOrphanDevice
\*   3. U3' indeterminate 4S probe triggering destructive reset
\*   4. Silent backup destruction without loss preview

EXTENDS Naturals, FiniteSets, Types

CONSTANT
    \* @type: Bool;
    LegacyMode

VARIABLES
    \* @type: Str;
    pubXs,             \* Synapse published master key: "Absent" | "V1" | "V2"
    \* @type: Str;
    priv4S,            \* Private 4S default_key: "Absent" | "TombstoneEmpty" | "V1" | "V2"
    \* @type: Str;
    backupState,       \* "Absent" | "V1" | "V2" | "Deleted"
    \* @type: Str;
    probe4S,           \* "None" | "HasKey" | "NotFound" | "Tombstone" | "Indeterminate"
    \* @type: Str;
    resetWindow,       \* Synapse allow_cross_signing_reset: "Closed" | "Armed"
    \* @type: Str;
    resetPhase,        \* "Idle" | "LossPreview" | "LocalRewritten" | "Awaiting401Popup"
                       \* | "PopupApproved" | "UploadRetried200" | "Completed"
    \* @type: Str;
    openerState,       \* "NoOpener" | "OpenerAlive" | "OpenerLost"
    \* @type: Str;
    qrState,           \* "Idle" | "Offered" | "BlockedUnverified" | "BlockedHalfReset"
                       \* | "Linked" | "AbortedOrphanDevice"
    \* @type: Bool;
    lossPreviewShown

cryptoVars == <<pubXs, priv4S, backupState, probe4S, resetWindow,
                resetPhase, openerState, qrState, lossPreviewShown>>

ResetPhases == {
    "Idle", "LossPreview", "LocalRewritten", "Awaiting401Popup",
    "PopupApproved", "UploadRetried200", "Completed"
}

QrStates == {
    "Idle", "Offered", "BlockedUnverified", "BlockedHalfReset",
    "Linked", "AbortedOrphanDevice"
}

CryptoTypeOK ==
    /\ pubXs \in KeyVersions
    /\ priv4S \in Priv4SValues
    /\ backupState \in BackupValues
    /\ probe4S \in Probe4SValues
    /\ resetWindow \in {"Closed", "Armed"}
    /\ resetPhase \in ResetPhases
    /\ openerState \in {"NoOpener", "OpenerAlive", "OpenerLost"}
    /\ qrState \in QrStates
    /\ lossPreviewShown \in BOOLEAN

CryptoInit ==
    /\ pubXs = "V1"
    /\ priv4S \in {"V1", "TombstoneEmpty"}
    /\ backupState = IF priv4S = "V1" THEN "V1" ELSE "Absent"
    /\ probe4S = "None"
    /\ resetWindow = "Closed"
    /\ resetPhase = "Idle"
    /\ openerState = "NoOpener"
    /\ qrState = "Idle"
    /\ lossPreviewShown = FALSE

\* ---- 4S Probing (Tombstone {} vs Indeterminate error U3') ----

Probe4SDefinite ==
    /\ resetPhase = "Idle"
    /\ probe4S = "None"
    /\ probe4S' = IF priv4S \in {"V1", "V2"} THEN "HasKey"
                  ELSE IF priv4S = "TombstoneEmpty"
                       THEN IF LegacyMode THEN "HasKey" ELSE "Tombstone"
                       ELSE "NotFound"
    /\ UNCHANGED <<pubXs, priv4S, backupState, resetWindow,
                   resetPhase, openerState, qrState, lossPreviewShown>>

Probe4SIndeterminate ==
    /\ resetPhase = "Idle"
    /\ probe4S = "None"
    /\ probe4S' = "Indeterminate"
    /\ UNCHANGED <<pubXs, priv4S, backupState, resetWindow,
                   resetPhase, openerState, qrState, lossPreviewShown>>

\* Post-tombstone recovery setup mints real V2 4S without losing consistency
RecoverFromTombstone ==
    /\ priv4S = "TombstoneEmpty"
    /\ probe4S = "Tombstone"
    /\ resetPhase = "Idle"
    /\ priv4S' = pubXs
    /\ backupState' = pubXs
    /\ probe4S' = "HasKey"
    /\ UNCHANGED <<pubXs, resetWindow, resetPhase, openerState, qrState, lossPreviewShown>>

\* ---- Cross-Signing Reset Flow (Option A: quantified loss preview + PR #133 authDone) ----

StartResetWithPreview ==
    /\ resetPhase = "Idle"
    /\ pubXs = "V1"
    /\ (LegacyMode \/ probe4S # "Indeterminate")
    /\ resetPhase' = "LossPreview"
    /\ lossPreviewShown' = TRUE
    /\ UNCHANGED <<pubXs, priv4S, backupState, probe4S, resetWindow, openerState, qrState>>

\* Legacy bug: destructive reset without loss preview (e.g. U3' indeterminate forceReset)
LegacyBlindReset ==
    /\ LegacyMode
    /\ resetPhase = "Idle"
    /\ probe4S = "Indeterminate"
    /\ resetPhase' = "LocalRewritten"
    /\ priv4S' = "V2"
    /\ backupState' = "Deleted"
    /\ UNCHANGED <<pubXs, probe4S, resetWindow, openerState, qrState, lossPreviewShown>>

ConfirmResetRewriteLocal ==
    /\ resetPhase = "LossPreview"
    /\ lossPreviewShown = TRUE
    /\ resetPhase' = "LocalRewritten"
    /\ priv4S' = "V2"
    /\ backupState' = "Deleted"
    \* Hardened Patch #3: mutating local 4S invalidates any previously rendered QR offer
    /\ qrState' = IF ~LegacyMode /\ qrState = "Offered" THEN "BlockedHalfReset" ELSE qrState
    /\ UNCHANGED <<pubXs, probe4S, resetWindow, openerState, lossPreviewShown>>

\* Synapse refuses POST /keys/device_signing/upload with 401 when resetWindow = "Closed"
Upload401OpenPopup ==
    /\ resetPhase = "LocalRewritten"
    /\ resetWindow = "Closed"
    /\ resetPhase' = "Awaiting401Popup"
    /\ openerState' \in {"OpenerAlive", "OpenerLost"}
    /\ UNCHANGED <<pubXs, priv4S, backupState, probe4S, resetWindow, qrState, lossPreviewShown>>

\* User approves reset in /account popup; Synapse arms resetWindow
PopupApproveReset ==
    /\ resetPhase = "Awaiting401Popup"
    /\ resetWindow' = "Armed"
    /\ resetPhase' = "PopupApproved"
    /\ UNCHANGED <<pubXs, priv4S, backupState, probe4S, openerState, qrState, lossPreviewShown>>

\* PR #133: live opener receives authDone and auto-retries; lost opener requires explicit Retry
UploadRetry200 ==
    /\ resetPhase = "PopupApproved"
    /\ resetWindow = "Armed"
    /\ pubXs' = priv4S
    /\ backupState' = priv4S
    /\ resetWindow' = "Closed"
    /\ resetPhase' = "UploadRetried200"
    /\ UNCHANGED <<priv4S, probe4S, openerState, qrState, lossPreviewShown>>

FinishResetConsistent ==
    /\ resetPhase = "UploadRetried200"
    /\ pubXs = priv4S
    /\ resetPhase' = "Completed"
    \* Completing reset refreshes any previously blocked QR view (mirrors SessionManagerTab re-probe)
    /\ qrState' = IF qrState \in {"BlockedUnverified", "BlockedHalfReset"} THEN "Idle" ELSE qrState
    /\ UNCHANGED <<pubXs, priv4S, backupState, probe4S, resetWindow, openerState, lossPreviewShown>>

\* Legacy pre-PR#133 bug: popup closed claiming "Encryption keys reset" without authDone or retry!
LegacySilentHalfResetSuccess ==
    /\ LegacyMode
    /\ resetPhase = "PopupApproved"
    /\ pubXs # priv4S
    /\ resetPhase' = "Completed"
    /\ UNCHANGED <<pubXs, priv4S, backupState, probe4S, resetWindow, openerState, qrState, lossPreviewShown>>

\* ---- QR Device Linking Gate (Patch #3 Option A: master-key consistency check) ----

EvaluateQrOffer ==
    /\ qrState = "Idle"
    /\ IF pubXs = priv4S /\ pubXs \in {"V1", "V2"}
       THEN qrState' = "Offered"
       ELSE IF pubXs # priv4S /\ priv4S \in {"V1", "V2"}
            \* Half-reset state! Legacy Element saw isCrossSigningReady()=true and offered QR!
            THEN qrState' = IF LegacyMode THEN "Offered" ELSE "BlockedHalfReset"
            ELSE qrState' = "BlockedUnverified"
    /\ UNCHANGED <<pubXs, priv4S, backupState, probe4S, resetWindow,
                   resetPhase, openerState, lossPreviewShown>>

QrLinkAttempt ==
    /\ qrState = "Offered"
    /\ IF pubXs = priv4S /\ pubXs \in {"V1", "V2"}
       THEN qrState' = "Linked"
       ELSE qrState' = "AbortedOrphanDevice"   \* 2026-12-01 exportSecretsBundle() throw!
    /\ UNCHANGED <<pubXs, priv4S, backupState, probe4S, resetWindow,
                   resetPhase, openerState, lossPreviewShown>>

\* Recovery from BlockedHalfReset: user clicks "Finish identity reset"
RecoverFromBlockedHalfReset ==
    /\ qrState = "BlockedHalfReset"
    /\ resetPhase \in {"LocalRewritten", "Awaiting401Popup", "PopupApproved"}
    /\ qrState' = "Idle"
    /\ UNCHANGED <<pubXs, priv4S, backupState, probe4S, resetWindow,
                   resetPhase, openerState, lossPreviewShown>>

CryptoConsistent ==
    /\ pubXs = priv4S
    /\ pubXs \in {"V1", "V2"}
    /\ resetPhase \in {"Idle", "Completed"}

CryptoTerminalStutter ==
    /\ (CryptoConsistent /\ qrState \in {"Idle", "Offered", "Linked"})
       \/ (probe4S = "Indeterminate" /\ resetPhase = "Idle")
    /\ UNCHANGED cryptoVars

CryptoNext ==
    \/ Probe4SDefinite
    \/ Probe4SIndeterminate
    \/ RecoverFromTombstone
    \/ StartResetWithPreview
    \/ LegacyBlindReset
    \/ ConfirmResetRewriteLocal
    \/ Upload401OpenPopup
    \/ PopupApproveReset
    \/ UploadRetry200
    \/ FinishResetConsistent
    \/ LegacySilentHalfResetSuccess
    \/ EvaluateQrOffer
    \/ QrLinkAttempt
    \/ RecoverFromBlockedHalfReset
    \/ CryptoTerminalStutter

\* ---- Option A Safe-Reset Safety Invariants ----

NoHalfResetSilentSuccess ==
    (resetPhase = "Completed") => (pubXs = priv4S /\ pubXs \in {"V1", "V2"})

NoQrOfferedWhenHalfReset ==
    (qrState = "Offered") => (pubXs = priv4S /\ pubXs \in {"V1", "V2"})

NoDestructiveOnIndeterminate ==
    (probe4S = "Indeterminate") => (resetPhase = "Idle" /\ backupState # "Deleted")

TombstoneNeverCountsAs4S ==
    (priv4S = "TombstoneEmpty") => (probe4S # "HasKey")

NoSilentBackupDestruction ==
    (backupState = "Deleted") => lossPreviewShown

NoOrphanQrDevice ==
    qrState # "AbortedOrphanDevice"

CryptoInvariants ==
    /\ CryptoTypeOK
    /\ NoHalfResetSilentSuccess
    /\ NoQrOfferedWhenHalfReset
    /\ NoDestructiveOnIndeterminate
    /\ TombstoneNeverCountsAs4S
    /\ NoSilentBackupDestruction
    /\ NoOrphanQrDevice

\* ---- Liveness ----
CryptoSpec ==
    /\ CryptoInit
    /\ [][CryptoNext]_cryptoVars
    /\ WF_cryptoVars(Probe4SDefinite)
    /\ WF_cryptoVars(RecoverFromTombstone)
    /\ WF_cryptoVars(Upload401OpenPopup)
    /\ WF_cryptoVars(PopupApproveReset)
    /\ WF_cryptoVars(UploadRetry200)
    /\ WF_cryptoVars(FinishResetConsistent)
    /\ WF_cryptoVars(RecoverFromBlockedHalfReset)

\* Every started reset eventually finishes with public and private keys consistent
ResetAlwaysConverges ==
    (resetPhase = "LocalRewritten") ~> (resetPhase = "Completed" /\ pubXs = priv4S)

====
