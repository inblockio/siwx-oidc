---- MODULE SessionDetails ----
\* SM7: OWNED /account session details, dual-RP passkey re-auth, Safari
\* user-activation gesture gating, signalUnknownCredential RP-host guard,
\* pushState/popstate history navigation, 401 in-place re-auth preservation,
\* and current/other device deletion with strict teardown & valid acct_session.
\*
\* LegacyMode = TRUE reproduces 5bb8957:
\*   Default passkey re-auth in TwoRp mode forces ceremonyRp = "Legacy"
\*   instead of "Unified", locking out UnifiedOnly passkeys
\*   (violates UnifiedKeyReachableInTwoRp).
\*
\* SignalGuardEnabled = FALSE disables the client hostname guard
\*   (`rp_id === window.location.hostname`), allowing signalUnknownCredential
\*   to prune Unified RP keys on any unknown-credential error during a Unified
\*   ceremony (violates NoSignalUnknownOnUnifiedRp).

EXTENDS Naturals, Sequences, FiniteSets, Types

CONSTANTS
    \* @type: Bool;
    LegacyMode,
    \* @type: Bool;
    SignalGuardEnabled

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
    secondAssertionClicked,  \* Explicit user click unparking step 2
    \* @type: Bool;
    usedSecondAssertion,     \* TRUE iff Authed arrived via 2-tap NeedSecondAssertion
    \* @type: Bool;
    prunedUnifiedRp,         \* Whether signalUnknownCredential pruned a unified RP key
    \* @type: Str;
    acctView,                \* Current /account UI view
    \* @type: Str;
    pendingView,             \* Target /account view preserved across ReauthGate / 401
    \* @type: Seq(<<Str, Str>>);
    historyStack,            \* Bounded browser pushState/popstate stack of <<view, targetDev>> (0..3)
    \* @type: Bool;
    acctSessionValid,        \* Server acct_session cookie + CSRF validity
    \* @type: Bool;
    currentDevAlive,         \* Current Matrix device alive in Synapse
    \* @type: Bool;
    otherDevAlive,           \* Secondary Matrix device alive in Synapse
    \* @type: Bool;
    currentDevMarked,        \* SS4 deleted-device marker written for Current
    \* @type: Bool;
    otherDevMarked,          \* SS4 deleted-device marker written for Other
    \* @type: Bool;
    deleteConfirmed,         \* Explicit inline confirmation gate passed on ExecuteDeviceDelete
    \* @type: Str;
    targetDev,               \* "None" | "Current" | "Other"
    \* @type: Str;
    tabMode,                 \* "OpenerElement" | "Standalone"
    \* @type: Int;
    expireBudget             \* Bounds 401 session expiry injections to 0..1

sessVars == <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
              gestureParked, secondAssertionClicked, usedSecondAssertion,
              prunedUnifiedRp, acctView, pendingView, historyStack,
              acctSessionValid, currentDevAlive, otherDevAlive,
              currentDevMarked, otherDevMarked, deleteConfirmed,
              targetDev, tabMode, expireBudget>>

DeviceAlive(d) ==
    \/ (d = "Current" /\ currentDevAlive)
    \/ (d = "Other" /\ otherDevAlive)

HistoryViews == {"Menu", "Profile", "DevicesList", "DeviceView"}

HistoryEntries ==
    ({"Menu", "Profile", "DevicesList"} \X {"None"})
    \union ({"DeviceView"} \X {"Current", "Other"})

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

HistoryContainsDeviceView(stack) ==
    \E i \in 1..Len(stack): stack[i][1] = "DeviceView"

PushHistory(stack, view, dev) ==
    LET entry == <<view, IF view = "DeviceView" THEN dev ELSE "None">> IN
    IF view \in HistoryViews
    THEN IF Len(stack) > 0 /\ stack[Len(stack)] = entry
         THEN stack
         ELSE IF Len(stack) < MAX_HISTORY
              THEN Append(stack, entry)
              ELSE Append(Tail(stack), entry)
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
    /\ secondAssertionClicked \in BOOLEAN
    /\ usedSecondAssertion \in BOOLEAN
    /\ prunedUnifiedRp \in BOOLEAN
    /\ acctView \in AcctViews
    /\ pendingView \in PendingViews
    /\ Len(historyStack) <= MAX_HISTORY
    /\ \A i \in 1..Len(historyStack): historyStack[i] \in HistoryEntries
    /\ acctSessionValid \in BOOLEAN
    /\ currentDevAlive \in BOOLEAN
    /\ otherDevAlive \in BOOLEAN
    /\ currentDevMarked \in BOOLEAN
    /\ otherDevMarked \in BOOLEAN
    /\ deleteConfirmed \in BOOLEAN
    /\ targetDev \in {"None", "Current", "Other"}
    /\ tabMode \in {"OpenerElement", "Standalone"}
    /\ expireBudget \in 0..1

SessionInit ==
    /\ rpConfig \in {"SingleRp", "TwoRp"}
    /\ userKeyRp \in {"LegacyOnly", "UnifiedOnly", "Both"}
    /\ ~(rpConfig = "SingleRp" /\ userKeyRp = "Both")
    /\ ceremonyRp = "None"
    /\ ceremonyMode = "None"
    /\ reauthPhase = "Idle"
    /\ gestureParked = FALSE
    /\ secondAssertionClicked = FALSE
    /\ usedSecondAssertion = FALSE
    /\ prunedUnifiedRp = FALSE
    /\ acctView = "ReauthGate"
    /\ tabMode \in {"OpenerElement", "Standalone"}
    /\ \/ /\ pendingView = "Menu"
          /\ targetDev = "None"
       \/ /\ tabMode = "OpenerElement"
          /\ pendingView = "DeviceView"
          /\ targetDev = "Current"
    /\ historyStack = <<>>
    /\ acctSessionValid = FALSE
    /\ currentDevAlive = TRUE
    /\ otherDevAlive = TRUE
    /\ currentDevMarked = FALSE
    /\ otherDevMarked = FALSE
    /\ deleteConfirmed = FALSE
    /\ expireBudget = 1

\* ---- Re-authentication at ReauthGate (Dual-RP Passkey + Wallet) ----

PasskeyStartDefault ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase \in {"Idle", "Failed", "NeedSecondAssertion"}
    /\ ceremonyMode' = "Default"
    /\ ceremonyRp' = IF rpConfig = "TwoRp"
                     THEN IF LegacyMode THEN "Legacy" ELSE "Unified"
                     ELSE "Legacy"
    /\ reauthPhase' = "Step1Pending"
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, acctView, pendingView,
                   historyStack, acctSessionValid, currentDevAlive, otherDevAlive,
                   currentDevMarked, otherDevMarked, deleteConfirmed, targetDev,
                   tabMode, expireBudget>>

\* Explicit user escape hatch ("legacy: true") in TwoRp mode
PasskeyStartLegacyFallback ==
    /\ acctView = "ReauthGate"
    /\ rpConfig = "TwoRp"
    /\ reauthPhase \in {"Idle", "Failed", "NeedSecondAssertion"}
    /\ ceremonyMode' = "LegacyFallback"
    /\ ceremonyRp' = "Legacy"
    /\ reauthPhase' = "Step1Pending"
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, acctView, pendingView,
                   historyStack, acctSessionValid, currentDevAlive, otherDevAlive,
                   currentDevMarked, otherDevMarked, deleteConfirmed, targetDev,
                   tabMode, expireBudget>>

PasskeyStep1DirectSucceed ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "Step1Pending"
    /\ KeyMatchesCeremony(rpConfig, userKeyRp, ceremonyRp)
    /\ reauthPhase' = "Authed"
    /\ acctSessionValid' = TRUE
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ acctView' = pendingView
    /\ pendingView' = "Menu"
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, prunedUnifiedRp,
                   historyStack, currentDevAlive, otherDevAlive,
                   currentDevMarked, otherDevMarked, deleteConfirmed, targetDev,
                   tabMode, expireBudget>>

\* TwoRp unified RP first assertion requires a fresh user gesture on Safari
PasskeyStep1NeedSecondAssertion ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "Step1Pending"
    /\ rpConfig = "TwoRp"
    /\ ceremonyRp = "Unified"
    /\ KeyMatchesCeremony(rpConfig, userKeyRp, ceremonyRp)
    /\ reauthPhase' = "NeedSecondAssertion"
    /\ gestureParked' = TRUE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = TRUE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, prunedUnifiedRp,
                   acctView, pendingView, historyStack, acctSessionValid,
                   currentDevAlive, otherDevAlive, currentDevMarked, otherDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

\* An unknown-credential / mismatch error can happen on any Step1Pending ceremony
\* (including a Unified ceremony with userKeyRp \in {"UnifiedOnly", "Both"} when a
\* stale/unregistered credential is presented). signalUnknownCredential is ONLY
\* permitted when ceremonyRp = "Legacy" (host RP); calling it when
\* ceremonyRp = "Unified" without SignalGuardEnabled prunes Unified RP keys.
PasskeyStep1MismatchOrUnknown ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "Step1Pending"
    /\ reauthPhase' = "Failed"
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ prunedUnifiedRp' = IF ceremonyRp = "Unified" /\ ~SignalGuardEnabled
                          THEN TRUE
                          ELSE prunedUnifiedRp
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode,
                   acctView, pendingView, historyStack, acctSessionValid,
                   currentDevAlive, otherDevAlive, currentDevMarked, otherDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

\* Explicit user click unparks gestureParked before second WebAuthn assertion fires
UserClickSecondAssertion ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "NeedSecondAssertion"
    /\ gestureParked = TRUE
    /\ secondAssertionClicked = FALSE
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = TRUE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   usedSecondAssertion, prunedUnifiedRp, acctView, pendingView,
                   historyStack, acctSessionValid, currentDevAlive, otherDevAlive,
                   currentDevMarked, otherDevMarked, deleteConfirmed, targetDev,
                   tabMode, expireBudget>>

PasskeyFinishSecondAssertion ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "NeedSecondAssertion"
    /\ gestureParked = FALSE
    /\ secondAssertionClicked = TRUE
    /\ reauthPhase' = "Authed"
    /\ acctSessionValid' = TRUE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = TRUE
    /\ acctView' = pendingView
    /\ pendingView' = "Menu"
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, gestureParked,
                   prunedUnifiedRp, historyStack, currentDevAlive, otherDevAlive,
                   currentDevMarked, otherDevMarked, deleteConfirmed, targetDev,
                   tabMode, expireBudget>>

PasskeyCancelSecondAssertion ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase = "NeedSecondAssertion"
    /\ reauthPhase' = "Failed"
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, prunedUnifiedRp,
                   acctView, pendingView, historyStack, acctSessionValid,
                   currentDevAlive, otherDevAlive, currentDevMarked, otherDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

\* Switching to wallet explicitly cancels any parked passkey step before succeeding
WalletReauthSucceed ==
    /\ acctView = "ReauthGate"
    /\ reauthPhase \in {"Idle", "Failed", "NeedSecondAssertion"}
    /\ reauthPhase' = "Authed"
    /\ acctSessionValid' = TRUE
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ acctView' = pendingView
    /\ pendingView' = "Menu"
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, historyStack,
                   currentDevAlive, otherDevAlive, currentDevMarked, otherDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

\* ---- Authenticated /account Navigation & pushState / popstate ----

NavigateToProfile ==
    /\ acctSessionValid = TRUE
    /\ acctView = "Menu"
    /\ acctView' = "Profile"
    /\ historyStack' = PushHistory(historyStack, acctView, targetDev)
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, reauthPhase,
                   gestureParked, secondAssertionClicked,
                   prunedUnifiedRp, pendingView, acctSessionValid, currentDevAlive,
                   otherDevAlive, currentDevMarked, otherDevMarked, tabMode, expireBudget>>

NavigateToDevicesList ==
    /\ acctSessionValid = TRUE
    /\ acctView \in {"Menu", "DeviceView"}
    /\ acctView' = "DevicesList"
    /\ historyStack' = IF acctView = "DeviceView" /\ HistoryContainsDeviceView(historyStack)
                       THEN << <<"Menu", "None">> >>
                       ELSE PushHistory(historyStack, acctView, targetDev)
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, reauthPhase,
                   gestureParked, secondAssertionClicked,
                   prunedUnifiedRp, pendingView, acctSessionValid, currentDevAlive,
                   otherDevAlive, currentDevMarked, otherDevMarked, tabMode, expireBudget>>

OpenDeviceView ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DevicesList"
    /\ \E d \in {"Current", "Other"}:
        /\ DeviceAlive(d)
        /\ targetDev' = d
    /\ acctView' = "DeviceView"
    /\ historyStack' = PushHistory(historyStack, "DevicesList", "None")
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, reauthPhase,
                   gestureParked, secondAssertionClicked,
                   prunedUnifiedRp, pendingView, acctSessionValid, currentDevAlive,
                   otherDevAlive, currentDevMarked, otherDevMarked, tabMode, expireBudget>>

NavigateToCrossSigningReset ==
    /\ acctSessionValid = TRUE
    /\ acctView = "Menu"
    /\ acctView' = "CrossSigningReset"
    /\ historyStack' = PushHistory(historyStack, "Menu", "None")
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, reauthPhase,
                   gestureParked, secondAssertionClicked,
                   prunedUnifiedRp, pendingView, acctSessionValid, currentDevAlive,
                   otherDevAlive, currentDevMarked, otherDevMarked, tabMode, expireBudget>>

NavigateToMenu ==
    /\ acctSessionValid = TRUE
    /\ acctView \in {"Profile", "DevicesList", "DeviceView", "DeviceDeleted", "CrossSigningReset"}
    /\ acctView' = "Menu"
    /\ historyStack' = <<>>
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, reauthPhase,
                   gestureParked, secondAssertionClicked,
                   prunedUnifiedRp, pendingView, acctSessionValid, currentDevAlive,
                   otherDevAlive, currentDevMarked, otherDevMarked, tabMode, expireBudget>>

\* OpenerElement mode allows closing the /account popup/tab back to Element
ReturnToOpener ==
    /\ tabMode = "OpenerElement"
    /\ acctSessionValid = TRUE
    /\ acctView \in {"Menu", "Profile", "DevicesList", "DeviceView",
                     "DeviceDeleted", "CrossSigningReset"}
    /\ acctSessionValid' = FALSE
    /\ reauthPhase' = "Idle"
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ historyStack' = <<>>
    /\ pendingView' = "Menu"
    /\ targetDev' = "None"
    /\ acctView' = "SignedOut"
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, currentDevAlive, otherDevAlive,
                   currentDevMarked, otherDevMarked, tabMode, expireBudget>>

PopHistory ==
    /\ Len(historyStack) > 0
    /\ acctView \in {"Profile", "DevicesList", "DeviceView",
                     "DeviceDeleteConfirm", "DeviceDeleted",
                     "CrossSigningReset", "SessionExpired401"}
    /\ (acctView = "SessionExpired401") \/ (acctSessionValid = TRUE)
    /\ LET top == historyStack[Len(historyStack)]
           prevView == top[1]
           prevDev == top[2]
           resolvedView == IF prevView = "DeviceView" /\ ~DeviceAlive(prevDev)
                           THEN "DevicesList"
                           ELSE prevView
           resolvedDev == IF resolvedView = "DeviceView" THEN prevDev ELSE "None"
       IN
       /\ historyStack' = SubSeq(historyStack, 1, Len(historyStack) - 1)
       /\ deleteConfirmed' = FALSE
       /\ IF acctView = "SessionExpired401"
          THEN /\ acctView' = "ReauthGate"
               /\ pendingView' = resolvedView
               /\ targetDev' = resolvedDev
               /\ UNCHANGED <<ceremonyRp, ceremonyMode, usedSecondAssertion>>
          ELSE /\ acctView' = resolvedView
               /\ pendingView' = pendingView
               /\ targetDev' = resolvedDev
               /\ ceremonyRp' = "None"
               /\ ceremonyMode' = "None"
               /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, reauthPhase,
                   gestureParked, secondAssertionClicked,
                   prunedUnifiedRp, acctSessionValid, currentDevAlive, otherDevAlive,
                   currentDevMarked, otherDevMarked, tabMode, expireBudget>>

\* ---- Device Delete Confirmation & Strict Teardown ----

EnterDeviceDeleteConfirm ==
    /\ acctSessionValid = TRUE
    /\ \/ /\ acctView = "DeviceView"
          /\ targetDev \in {"Current", "Other"}
          /\ DeviceAlive(targetDev)
          /\ targetDev' = targetDev
       \/ /\ acctView = "DevicesList"
          /\ \E d \in {"Current", "Other"}:
              /\ DeviceAlive(d)
              /\ targetDev' = d
    /\ acctView' = "DeviceDeleteConfirm"
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ usedSecondAssertion' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, reauthPhase,
                   gestureParked, secondAssertionClicked,
                   prunedUnifiedRp, pendingView, historyStack, acctSessionValid,
                   currentDevAlive, otherDevAlive, currentDevMarked, otherDevMarked,
                   tabMode, expireBudget>>

CancelDeviceDelete ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DeviceDeleteConfirm"
    /\ acctView' = "DeviceView"
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, secondAssertionClicked, usedSecondAssertion,
                   prunedUnifiedRp, pendingView, historyStack, acctSessionValid,
                   currentDevAlive, otherDevAlive, currentDevMarked, otherDevMarked,
                   targetDev, tabMode, expireBudget>>

\* Deleting Current or Other device deletes Synapse device, writes per-device
\* SS4 marker, and leaves /account's own acct_session valid until TTL / SignOut.
ExecuteDeviceDelete ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DeviceDeleteConfirm"
    /\ targetDev \in {"Current", "Other"}
    /\ DeviceAlive(targetDev)
    /\ currentDevAlive' = IF targetDev = "Current" THEN FALSE ELSE currentDevAlive
    /\ otherDevAlive' = IF targetDev = "Other" THEN FALSE ELSE otherDevAlive
    /\ currentDevMarked' = IF targetDev = "Current" THEN TRUE ELSE currentDevMarked
    /\ otherDevMarked' = IF targetDev = "Other" THEN TRUE ELSE otherDevMarked
    /\ deleteConfirmed' = TRUE
    /\ acctView' = "DeviceDeleted"
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, secondAssertionClicked, usedSecondAssertion,
                   prunedUnifiedRp, pendingView, historyStack, acctSessionValid,
                   targetDev, tabMode, expireBudget>>

NavigateToDevicesListFromDeleted ==
    /\ acctSessionValid = TRUE
    /\ acctView = "DeviceDeleted"
    /\ acctView' = "DevicesList"
    /\ historyStack' = << <<"Menu", "None">> >>
    /\ targetDev' = "None"
    /\ deleteConfirmed' = FALSE
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, secondAssertionClicked, usedSecondAssertion,
                   prunedUnifiedRp, pendingView, acctSessionValid, currentDevAlive,
                   otherDevAlive, currentDevMarked, otherDevMarked, tabMode, expireBudget>>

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
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ acctView' = "SessionExpired401"
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, historyStack,
                   currentDevAlive, otherDevAlive, currentDevMarked, otherDevMarked,
                   tabMode>>

RecoverFromSessionExpired401 ==
    /\ acctView = "SessionExpired401"
    /\ acctView' = "ReauthGate"
    /\ UNCHANGED <<rpConfig, userKeyRp, ceremonyRp, ceremonyMode, reauthPhase,
                   gestureParked, secondAssertionClicked, usedSecondAssertion,
                   prunedUnifiedRp, pendingView, historyStack, acctSessionValid,
                   currentDevAlive, otherDevAlive, currentDevMarked, otherDevMarked,
                   deleteConfirmed, targetDev, tabMode, expireBudget>>

SignOut ==
    /\ acctSessionValid = TRUE
    /\ acctView \in {"Menu", "Profile", "DevicesList", "DeviceView",
                     "DeviceDeleteConfirm", "DeviceDeleted", "CrossSigningReset"}
    /\ acctSessionValid' = FALSE
    /\ reauthPhase' = "Idle"
    /\ gestureParked' = FALSE
    /\ secondAssertionClicked' = FALSE
    /\ usedSecondAssertion' = FALSE
    /\ deleteConfirmed' = FALSE
    /\ ceremonyRp' = "None"
    /\ ceremonyMode' = "None"
    /\ historyStack' = <<>>
    /\ pendingView' = "Menu"
    /\ targetDev' = "None"
    /\ acctView' = "SignedOut"
    /\ UNCHANGED <<rpConfig, userKeyRp, prunedUnifiedRp, currentDevAlive, otherDevAlive,
                   currentDevMarked, otherDevMarked, tabMode, expireBudget>>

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
    \/ ReturnToOpener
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
    /\ (reauthPhase = "Authed") => (~gestureParked /\ ~secondAssertionClicked)
    /\ (reauthPhase = "NeedSecondAssertion") => (gestureParked \/ secondAssertionClicked)
    /\ secondAssertionClicked => (reauthPhase = "NeedSecondAssertion" /\ ~gestureParked)

NoUnauthenticatedAcctMutation ==
    /\ (acctView \in {"Profile", "DevicesList", "DeviceView",
                      "DeviceDeleteConfirm", "DeviceDeleted", "CrossSigningReset"})
       => acctSessionValid
    /\ (acctView = "DeviceDeleted") <=> deleteConfirmed

NoGhostDeviceAfterAcctDelete ==
    /\ (acctView = "DeviceDeleted") =>
        /\ (targetDev = "Current") => (~currentDevAlive /\ currentDevMarked)
        /\ (targetDev = "Other") => (~otherDevAlive /\ otherDevMarked)
    /\ (~currentDevAlive) => currentDevMarked
    /\ (~otherDevAlive) => otherDevMarked

NavigationNeverStrands ==
    /\ (acctView \in {"DeviceView", "DeviceDeleteConfirm"}) =>
        (targetDev \in {"Current", "Other"} /\ DeviceAlive(targetDev))
    /\ (pendingView = "DeviceView") =>
        (targetDev \in {"Current", "Other"} /\ DeviceAlive(targetDev))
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

\* ---- Action-Level Guard & Non-trivial Liveness ----

SecondAssertionFinishGuard ==
    [][PasskeyFinishSecondAssertion => (gestureParked = FALSE /\ secondAssertionClicked = TRUE)]_sessVars

WalletCancelsParkedGesture ==
    [][WalletReauthSucceed => (gestureParked' = FALSE /\ secondAssertionClicked' = FALSE)]_sessVars

SessionSpec ==
    /\ SessionInit
    /\ [][SessionNext]_sessVars
    /\ WF_sessVars(PasskeyStep1DirectSucceed \/ PasskeyStep1NeedSecondAssertion \/ PasskeyStep1MismatchOrUnknown)
    /\ SF_sessVars(UserClickSecondAssertion)
    /\ SF_sessVars(PasskeyFinishSecondAssertion)
    /\ WF_sessVars(RecoverFromSessionExpired401)
    /\ WF_sessVars(CancelDeviceDelete \/ ExecuteDeviceDelete)
    /\ WF_sessVars(NavigateToDevicesListFromDeleted)
    /\ WF_sessVars(NavigateToMenu)

Step1PendingResolves ==
    (reauthPhase = "Step1Pending") ~> (reauthPhase \in {"NeedSecondAssertion", "Authed", "Failed"})

SecondAssertionResolves ==
    (reauthPhase = "NeedSecondAssertion") ~> (reauthPhase \in {"Authed", "Failed"})

SessionExpiredRecoverable ==
    (acctView = "SessionExpired401") ~> (acctView = "ReauthGate")

DeviceDeleteConfirmResolves ==
    (acctView = "DeviceDeleteConfirm") ~>
        (acctView \in {"DeviceDeleted", "DeviceView", "DevicesList", "Menu", "Profile",
                      "ReauthGate", "SessionExpired401", "SignedOut"})

DeviceDeletedResolves ==
    (acctView = "DeviceDeleted") ~>
        (acctView \in {"DevicesList", "DeviceView", "Menu", "Profile", "SignedOut", "ReauthGate"})

SessionDetailsNoPermanentWedge ==
    /\ Step1PendingResolves
    /\ SecondAssertionResolves
    /\ SessionExpiredRecoverable
    /\ DeviceDeleteConfirmResolves
    /\ DeviceDeletedResolves

SessionLiveness ==
    /\ SessionDetailsNoPermanentWedge
    /\ SecondAssertionFinishGuard
    /\ WalletCancelsParkedGesture

\* Reachability negation helpers (verified via Reach_* configs; never enabled in MC_SessionDetails.cfg)
NotTwoRpUnified1TapAuthed ==
    ~(rpConfig = "TwoRp" /\ userKeyRp = "UnifiedOnly" /\ ceremonyRp = "Unified"
      /\ reauthPhase = "Authed" /\ ~usedSecondAssertion /\ acctView = "DeviceView")

NotTwoRpUnified2TapAuthed ==
    ~(rpConfig = "TwoRp" /\ userKeyRp = "UnifiedOnly" /\ ceremonyRp = "Unified"
      /\ reauthPhase = "Authed" /\ usedSecondAssertion /\ acctView = "DeviceView")

====
