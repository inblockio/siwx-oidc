---- MODULE SessionDetails ----
\* SM7: OWNED /account session details, dual-RP passkey re-auth, Safari
\* user-activation gesture gating, signalUnknownCredential RP-host guard,
\* pushState/popstate history navigation, 401 in-place re-auth preservation,
\* and current/other device deletion with strict teardown & valid acct_session.
\*
\* LegacyMode = TRUE reproduces 5bb8957:
\*   1. Default passkey re-auth in TwoRp mode forces ceremonyRp = "Legacy"
\*      instead of "Unified", locking out UnifiedOnly passkeys
\*      (violates UnifiedKeyReachableInTwoRp).
\*   2. Unguarded signalUnknownCredential can prune unified RP credentials
\*      (violates NoSignalUnknownOnUnifiedRp).

EXTENDS Naturals, Sequences, FiniteSets, Types

CONSTANT
    \* @type: Bool;
    LegacyMode

MAX_HISTORY == 3

VARIABLES
    \* @type: Str;
    rpConfig,                \* "SingleRp" | "TwoRp"
    \* @type: Str;
    userKeyRp,               \* "LegacyOnly" | "UnifiedOnly" | "Both"
    \* @type: Str;
    ceremonyRp,              \* "None" | "Unified" | "Legacy"
    \* @type: Str;
    ceremonyMode,            \* "None" | "Default" | "LegacyFallback"
    \* @type: Str;
    reauthPhase,             \* "Idle" | "Step1Pending" | "NeedSecondAssertion" | "Authed" | "Failed"
    \* @type: Bool;
    gestureParked,           \* Safari user-activation gate for step 2
    \* @type: Bool;
    prunedUnifiedRp,         \* Whether signalUnknownCredential pruned a unified RP key
    \* @type: Bool;
    secondAssertionBypassed, \* Whether second assertion fired without fresh user click
    \* @type: Str;
    acctView,                \* Current /account UI view
    \* @type: Str;
    pendingView,             \* Target /account view preserved across ReauthGate / 401
    \* @type: Seq(Str);
    historyStack,            \* Bounded browser pushState/popstate stack (depth 0..3)
    \* @type: Bool;
    acctSessionValid,        \* Server acct_session cookie + CSRF validity
    \* @type: Bool;
    currentDevAlive,         \* Current Matrix device alive in Synapse
    \* @type: Bool;
    otherDevAlive,           \* Secondary Matrix device alive in Synapse
    \* @type: Bool;
    deletedDevMarked,        \* SS4 deleted-device marker written on device_delete
    \* @type: Bool;
    deleteConfirmed,         \* Explicit inline confirmation gate passed
    \* @type: Str;
    targetDev,               \* "None" | "Current" | "Other"
    \* @type: Str;
    tabMode,                 \* "OpenerElement" | "Standalone"
    \* @type: Int;
    expireBudget             \* Bounds 401 session expiry injections to 0..1

sessVars == <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
              gestureParked, prunedUnifiedRp, secondAssertionBypassed,
              acctView, pendingView, historyStack, acctSessionValid,
              currentDevAlive, otherDevAlive, deletedDevMarked,
              deleteConfirmed, targetDev, tabMode, expireBudget>>

HistoryViews == {"Menu", "Profile", "DevicesList", "DeviceView"}

PendingViews == {"Menu", "Profile", "DevicesList", "DeviceView", "CrossSigningReset"}

AcctViews == {
    "Menu",
    "ReauthGate",
    "Profile",
    "DevicesList",
    "DeviceView",
    "DeviceDeleteConfirm",
    "DeviceDeleted",
    "CrossSigningReset",
    "SignedOut",
    "SessionExpired401"
}

PushHistory(stack, view) ==
    IF view \in HistoryViews
    THEN IF Len(stack) < MAX_HISTORY
         THEN Append(stack, view)
         ELSE Append(Tail(stack), view)
    ELSE stack

KeyMatchesCeremony(rpCfg, keyRp, cerRp) ==
    \/ (rpCfg = "TwoRp" /\ cerRp = "Unified" /\ keyRp \in {"UnifiedOnly", "Both"})
    \/ (rpCfg = "TwoRp" /\ cerRp = "Legacy" /\ keyRp \in {"LegacyOnly", "Both"})
    \/ (rpCfg = "SingleRp" /\ cerRp = "Legacy" /\ keyRp \in {"LegacyOnly", "Both"})

SessionTypeOK ==
    /\ rpConfig \in {"SingleRp", "TwoRp"}
    /\ userKeyRp \in {"LegacyOnly", "UnifiedOnly", "Both"}
    /\ ceremonyRp \in {"None", "Unified", "Legacy"}
    /\ ceremonyMode \in {"None", "Default", "LegacyFallback"}
    /\ reauthPhase \in {"Idle", "Step1Pending", "NeedSecondAssertion", "Authed", "Failed"}
    /\ gestureParked \in BOOLEAN
    /\ prunedUnifiedRp \in BOOLEAN
    /\ secondAssertionBypassed \in BOOLEAN
    /\ acctView \in AcctViews
    /\ pendingView \in PendingViews
    /\ Len(historyStack) <= MAX_HISTORY
    /\ \A i \in 1..Len(historyStack): historyStack[i] \in HistoryViews
    /\ acctSessionValid \in BOOLEAN
    /\ currentDevAlive \in BOOLEAN
    /\ otherDevAlive \in BOOLEAN
    /\ deletedDevMarked \in BOOLEAN
    /\ deleteConfirmed \in BOOLEAN
    /\ targetDev \in {"None", "Current", "Other"}
    /\ tabMode \in {"OpenerElement", "Standalone"}
    /\ expireBudget \in 0..1

SessionInit ==
    /\ rpConfig \in {"SingleRp", "TwoRp"}
    /\ userKeyRp \in {"LegacyOnly", "UnifiedOnly", "Both"}
    /\ ceremonyRp = "None"
    /\ ceremonyMode = "None"
    /\ reauthPhase = "Idle"
    /\ gestureParked = FALSE
    /\ prunedUnifiedRp = FALSE
    /\ secondAssertionBypassed = FALSE
    /\ acctView = "ReauthGate"
    /\ pendingView = "Menu"
    /\ historyStack = <<>>
    /\ acctSessionValid = FALSE
    /\ currentDevAlive = TRUE
    /\ otherDevAlive = TRUE
    /\ deletedDevMarked = FALSE
    /\ deleteConfirmed = FALSE
    /\ targetDev = "None"
    /\ tabMode \in {"OpenerElement", "Standalone"}
    /\ expireBudget = 1

\* ---- Re-authentication at ReauthGate (Dual-RP Passkey + Wallet) ----

PasskeyStartDefault ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase \in {"Idle", "Failed"}
    /\ ceremonyMode' = "Default"
    /\ ceremonyRp' = IF rpConfig = "TwoRp"
                     THEN IF LegacyMode THEN "Legacy" ELSE "Unified"
                     ELSE "Legacy"
    /\ reauthPhase' = "Step1Pending"
    /\ gestureParked' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, secondAssertionBypassed,
                   acctView, pendingView, historyStack, acctSessionValid,
                   currentDevAlive, otherDevAlive, deletedDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

\* Explicit user escape hatch ("legacy: true") in TwoRp mode
PasskeyStartLegacyFallback ==
    /\ acctView = "ReauthGate"
    /\ rpConfig = "TwoRp"
    /\ reauthPhase \in {"Idle", "Failed"}
    /\ ceremonyMode' = "LegacyFallback"
    /\ ceremonyRp' = "Legacy"
    /\ reauthPhase' = "Step1Pending"
    /\ gestureParked' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, secondAssertionBypassed,
                   acctView, pendingView, historyStack, acctSessionValid,
                   currentDevAlive, otherDevAlive, deletedDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

PasskeyStep1DirectSucceed ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "Step1Pending"
    /\ KeyMatchesCeremony(rpConfig, userKeyRp, ceremonyRp)
    /\ reauthPhase' = "Authed"
    /\ acctSessionValid' = TRUE
    /\ gestureParked' = FALSE
    /\ acctView' = pendingView
    /\ pendingView' = "Menu"
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, prunedUnifiedRp,
                   secondAssertionBypassed, historyStack,
                   currentDevAlive, otherDevAlive, deletedDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

\* TwoRp unified RP first assertion requires a fresh user gesture on Safari
PasskeyStep1NeedSecondAssertion ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "Step1Pending"
    /\ rpConfig = "TwoRp"
    /\ ceremonyRp = "Unified"
    /\ KeyMatchesCeremony(rpConfig, userKeyRp, ceremonyRp)
    /\ reauthPhase' = "NeedSecondAssertion"
    /\ gestureParked' = TRUE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, prunedUnifiedRp,
                   secondAssertionBypassed, acctView, pendingView, historyStack,
                   acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, deleteConfirmed, targetDev, tabMode, expireBudget>>

\* signalUnknownCredential is ONLY permitted when ceremonyRp = "Legacy" (host RP)
PasskeyStep1MismatchOrUnknown ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "Step1Pending"
    /\ ~KeyMatchesCeremony(rpConfig, userKeyRp, ceremonyRp)
    /\ reauthPhase' = "Failed"
    /\ gestureParked' = FALSE
    /\ prunedUnifiedRp' = IF LegacyMode /\ rpConfig = "TwoRp"
                          THEN TRUE
                          ELSE prunedUnifiedRp
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode,
                   secondAssertionBypassed, acctView, pendingView, historyStack,
                   acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, deleteConfirmed, targetDev, tabMode, expireBudget>>

\* Explicit user click unparks gestureParked before second WebAuthn assertion fires
UserClickSecondAssertion ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "NeedSecondAssertion"
    /\ gestureParked = TRUE
    /\ gestureParked' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   prunedUnifiedRp, secondAssertionBypassed, acctView, pendingView,
                   historyStack, acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, deleteConfirmed, targetDev, tabMode, expireBudget>>

PasskeyFinishSecondAssertion ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "NeedSecondAssertion"
    /\ gestureParked = FALSE
    /\ reauthPhase' = "Authed"
    /\ acctSessionValid' = TRUE
    /\ acctView' = pendingView
    /\ pendingView' = "Menu"
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, gestureParked,
                   prunedUnifiedRp, secondAssertionBypassed, historyStack,
                   currentDevAlive, otherDevAlive, deletedDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

PasskeyCancelSecondAssertion ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "NeedSecondAssertion"
    /\ reauthPhase' = "Failed"
    /\ gestureParked' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, prunedUnifiedRp,
                   secondAssertionBypassed, acctView, pendingView, historyStack,
                   acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, deleteConfirmed, targetDev, tabMode, expireBudget>>

WalletReauthSucceed ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase \in {"Idle", "Failed", "NeedSecondAssertion"}
    /\ reauthPhase' = "Authed"
    /\ acctSessionValid' = TRUE
    /\ gestureParked' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ acctView' = pendingView
    /\ pendingView' = "Menu"
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, secondAssertionBypassed,
                   historyStack, currentDevAlive, otherDevAlive,
                   deletedDevMarked, deleteConfirmed, targetDev, tabMode, expireBudget>>

\* ---- Authenticated /account Navigation & pushState / popstate ----

NavigateToProfile ==
    /\ acctSessionValid = TRUE
    /\ acctView \in {"Menu", "DevicesList", "DeviceView", "CrossSigningReset"}
    /\ acctView' = "Profile"
    /\ historyStack' = IF acctView = "DeviceView"
                       THEN <<"Menu">>
                       ELSE PushHistory(historyStack, acctView)
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, tabMode, expireBudget>>

NavigateToDevicesList ==
    /\ acctSessionValid = TRUE
    /\ acctView \in {"Menu", "Profile", "DeviceView", "CrossSigningReset"}
    /\ acctView' = "DevicesList"
    /\ historyStack' = IF acctView = "DeviceView"
                       THEN <<"Menu">>
                       ELSE PushHistory(historyStack, acctView)
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, tabMode, expireBudget>>

OpenDeviceView ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DevicesList"
    /\ \E d \in {"Current", "Other"}:
        /\ IF d = "Current" THEN currentDevAlive ELSE otherDevAlive
        /\ targetDev' = d
    /\ acctView' = "DeviceView"
    /\ historyStack' = PushHistory(historyStack, "DevicesList")
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, tabMode, expireBudget>>

NavigateToCrossSigningReset ==
    /\ acctSessionValid = TRUE
    /\ acctView = "Menu"
    /\ acctView' = "CrossSigningReset"
    /\ historyStack' = PushHistory(historyStack, "Menu")
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, tabMode, expireBudget>>

NavigateToMenu ==
    /\ acctSessionValid = TRUE
    /\ acctView \in {"Profile", "DevicesList", "DeviceView", "DeviceDeleted", "CrossSigningReset"}
    /\ acctView' = "Menu"
    /\ historyStack' = <<>>
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, tabMode, expireBudget>>

PopHistory ==
    /\ acctSessionValid = TRUE
    /\ Len(historyStack) > 0
    /\ acctView \in {"Profile", "DevicesList", "DeviceView", "CrossSigningReset"}
    /\ LET prev == historyStack[Len(historyStack)] IN
       /\ acctView' = prev
       /\ historyStack' = SubSeq(historyStack, 1, Len(historyStack) - 1)
       /\ targetDev' = "None"
       /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, tabMode, expireBudget>>

\* ---- Device Delete Confirmation & Strict Teardown ----

EnterDeviceDeleteConfirm ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DeviceView"
    /\ targetDev \in {"Current", "Other"}
    /\ IF targetDev = "Current" THEN currentDevAlive ELSE otherDevAlive
    /\ acctView' = "DeviceDeleteConfirm"
    /\ deleteConfirmed' = TRUE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, historyStack, acctSessionValid, currentDevAlive,
                   otherDevAlive, deletedDevMarked, targetDev, tabMode, expireBudget>>

CancelDeviceDelete ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DeviceDeleteConfirm"
    /\ acctView' = "DeviceView"
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, historyStack, acctSessionValid, currentDevAlive,
                   otherDevAlive, deletedDevMarked, targetDev, tabMode, expireBudget>>

\* Deleting Current or Other device deletes Synapse device, writes deletedDevMarked,
\* and leaves /account's own acct_session valid until TTL / explicit SignOut.
ExecuteDeviceDelete ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DeviceDeleteConfirm"
    /\ deleteConfirmed = TRUE
    /\ targetDev \in {"Current", "Other"}
    /\ currentDevAlive' = IF targetDev = "Current" THEN FALSE ELSE currentDevAlive
    /\ otherDevAlive' = IF targetDev = "Other" THEN FALSE ELSE otherDevAlive
    /\ deletedDevMarked' = TRUE
    /\ acctView' = "DeviceDeleted"
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, historyStack, acctSessionValid,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

NavigateToDevicesListFromDeleted ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DeviceDeleted"
    /\ acctView' = "DevicesList"
    /\ historyStack' = <<"Menu">>
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, acctSessionValid, currentDevAlive, otherDevAlive,
                   deletedDevMarked, tabMode, expireBudget>>

\* ---- 401 Session Expiry Preservation & Explicit Sign-Out ----

AcctSessionExpire ==
    /\ acctSessionValid = TRUE
    /\ expireBudget > 0
    /\ acctView \in {"Menu", "Profile", "DevicesList", "DeviceView",
                     "DeviceDeleteConfirm", "DeviceDeleted", "CrossSigningReset"}
    /\ expireBudget' = expireBudget - 1
    /\ pendingView' = IF acctView = "DeviceDeleteConfirm" THEN "DeviceView"
                      ELSE IF acctView = "DeviceDeleted" THEN "DevicesList"
                      ELSE acctView
    /\ targetDev' = IF acctView = "DeviceDeleted" THEN "None" ELSE targetDev
    /\ acctSessionValid' = FALSE
    /\ reauthPhase' = "Idle"
    /\ gestureParked' = FALSE
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ acctView' = "SessionExpired401"
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, secondAssertionBypassed,
                   historyStack, currentDevAlive, otherDevAlive,
                   deletedDevMarked, tabMode>>

RecoverFromSessionExpired401 ==
    /\ acctView = "SessionExpired401"
    /\ acctView' = "ReauthGate"
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, prunedUnifiedRp, secondAssertionBypassed,
                   pendingView, historyStack, acctSessionValid, currentDevAlive,
                   otherDevAlive, deletedDevMarked, deleteConfirmed, targetDev,
                   tabMode, expireBudget>>

SignOut ==
    /\ acctSessionValid = TRUE
    /\ acctView \in {"Menu", "Profile", "DevicesList", "DeviceView",
                     "DeviceDeleted", "CrossSigningReset"}
    /\ acctSessionValid' = FALSE
    /\ reauthPhase' = "Idle"
    /\ gestureParked' = FALSE
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ historyStack' = <<>>
    /\ pendingView' = "Menu"
    /\ targetDev' = "None"
    /\ acctView' = "SignedOut"
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, secondAssertionBypassed,
                   currentDevAlive, otherDevAlive, deletedDevMarked,
                   tabMode, expireBudget>>

SessionTerminalStutter ==
    /\ acctView = "SignedOut"
    /\ UNCHANGED sessVars

SessionNext ==
    \/ PasskeyStartDefault
    \/ PasskeyStartLegacyFallback
    \/ PasskeyStep1DirectSucceed
    \/ PasskeyStep1NeedSecondAssertion
    \/ PasskeyStep1MismatchOrUnknown
    \/ UserClickSecondAssertion
    \/ PasskeyFinishSecondAssertion
    \/ PasskeyCancelSecondAssertion
    \/ WalletReauthSucceed
    \/ NavigateToProfile
    \/ NavigateToDevicesList
    \/ OpenDeviceView
    \/ NavigateToCrossSigningReset
    \/ NavigateToMenu
    \/ PopHistory
    \/ EnterDeviceDeleteConfirm
    \/ CancelDeviceDelete
    \/ ExecuteDeviceDelete
    \/ NavigateToDevicesListFromDeleted
    \/ AcctSessionExpire
    \/ RecoverFromSessionExpired401
    \/ SignOut
    \/ SessionTerminalStutter

\* ---- Safety Invariants ----

UnifiedKeyReachableInTwoRp ==
    (rpConfig = "TwoRp" /\ ceremonyMode = "Default") => (ceremonyRp = "Unified")

NoSignalUnknownOnUnifiedRp ==
    ~prunedUnifiedRp

SecondAssertionRequiresUserGesture ==
    /\ ~secondAssertionBypassed
    /\ (reauthPhase = "Authed") => ~gestureParked

NoUnauthenticatedAcctMutation ==
    /\ (acctView \in {"Profile", "DevicesList", "DeviceView",
                      "DeviceDeleteConfirm", "DeviceDeleted", "CrossSigningReset"})
       => acctSessionValid
    /\ (acctView = "DeviceDeleted") => deleteConfirmed

NoGhostDeviceAfterAcctDelete ==
    (acctView = "DeviceDeleted") =>
        /\ deletedDevMarked
        /\ (targetDev = "Current") => ~currentDevAlive
        /\ (targetDev = "Other") => ~otherDevAlive

NavigationNeverStrands ==
    /\ (acctView \in {"DeviceView", "DeviceDeleteConfirm"}) => (targetDev \in {"Current", "Other"})
    /\ (pendingView = "DeviceView") => (targetDev \in {"Current", "Other"})
    /\ Len(historyStack) <= MAX_HISTORY
    /\ tabMode \in {"OpenerElement", "Standalone"}

SessionInvariants ==
    /\ SessionTypeOK
    /\ UnifiedKeyReachableInTwoRp
    /\ NoSignalUnknownOnUnifiedRp
    /\ SecondAssertionRequiresUserGesture
    /\ NoUnauthenticatedAcctMutation
    /\ NoGhostDeviceAfterAcctDelete
    /\ NavigationNeverStrands

\* ---- Non-trivial Liveness ----

SessionSpec ==
    /\ SessionInit
    /\ [][SessionNext]_sessVars
    /\ WF_sessVars(UserClickSecondAssertion)
    /\ WF_sessVars(PasskeyFinishSecondAssertion)
    /\ WF_sessVars(RecoverFromSessionExpired401)
    /\ WF_sessVars(ExecuteDeviceDelete)
    /\ WF_sessVars(NavigateToDevicesListFromDeleted)
    /\ WF_sessVars(NavigateToMenu)

SecondAssertionResolves ==
    (reauthPhase = "NeedSecondAssertion") ~> (reauthPhase \in {"Authed", "Failed"})

SessionExpiredRecoverable ==
    (acctView = "SessionExpired401") ~> (acctView = "ReauthGate")

DeviceDeleteConfirmResolves ==
    (acctView = "DeviceDeleteConfirm") ~>
        (acctView \in {"DeviceDeleted", "DeviceView", "DevicesList", "ReauthGate", "SessionExpired401"})

DeviceDeletedResolves ==
    (acctView = "DeviceDeleted") ~>
        (acctView \in {"DevicesList", "Menu", "SignedOut", "ReauthGate"})

SessionDetailsNoPermanentWedge ==
    []<>(acctView \in {"Menu", "DevicesList", "DeviceView", "ReauthGate", "SignedOut"})

SessionLiveness ==
    /\ SecondAssertionResolves
    /\ SessionExpiredRecoverable
    /\ DeviceDeleteConfirmResolves
    /\ DeviceDeletedResolves
    /\ SessionDetailsNoPermanentWedge

\* Reachability negation helper (checked via scratch config; never enabled in MC_SessionDetails.cfg)
NotTwoRpUnifiedAuthedDeviceView ==
    ~(rpConfig = "TwoRp" /\ userKeyRp = "UnifiedOnly" /\ ceremonyRp = "Unified" /\ reauthPhase = "Authed" /\ acctView = "DeviceView")

====
