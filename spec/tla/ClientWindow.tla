---- MODULE ClientWindow ----
\* SM6: Client window, modal stack, popup/opener, OS overlay, multi-tab race,
\* and SetupEncryptionStore Phase.Busy exclusivity across all 6 documented
\* window-covering failure classes.
\*
\* LegacyMode = TRUE reproduces:
\*   1. Stacked Element Web modals (CompleteSecurity + ForceRecoveryQuestion -> occlusion)
\*   2. Repeated post-Done "Confirm your digital identity" dialog (aqua-ops#326)
\*   3. Buttonless Phase.Busy wedge after 10s poll expires (Patch #2 current tail)

EXTENDS Naturals, FiniteSets, Types

CONSTANT
    \* @type: Bool;
    LegacyMode

MAX_BUSY_TICKS == 3

VARIABLES
    \* @type: Set(Str);
    activeModals,       \* Subset of ModalKinds currently mounted in the DOM
    \* @type: Bool;
    verifyDoneCommitted,\* User clicked Done on "Device verified"
    \* @type: Str;
    popupWindow,        \* PopupStates
    \* @type: Str;
    osOverlay,          \* OsOverlayStates
    \* @type: Str;
    secondTab,          \* "None" | "ConcurrentAuth" | "Reconciled"
    \* @type: Str;
    busyPhase,          \* "Idle" | "BusyPolling" | "Done" | "ErrorWithExit"
    \* @type: Int;
    busyTicks,          \* 0..MAX_BUSY_TICKS
    \* @type: Bool;
    topControlOccluded  \* Mirrors elementFromPoint hit-test failure

winVars == <<activeModals, verifyDoneCommitted, popupWindow, osOverlay,
             secondTab, busyPhase, busyTicks, topControlOccluded>>

WindowTypeOK ==
    /\ activeModals \subseteq ModalKinds
    /\ verifyDoneCommitted \in BOOLEAN
    /\ popupWindow \in PopupStates
    /\ osOverlay \in OsOverlayStates
    /\ secondTab \in {"None", "ConcurrentAuth", "Reconciled"}
    /\ busyPhase \in {"Idle", "BusyPolling", "Done", "ErrorWithExit"}
    /\ busyTicks \in 0..MAX_BUSY_TICKS
    /\ topControlOccluded \in BOOLEAN

WindowInit ==
    /\ activeModals = {}
    /\ verifyDoneCommitted = FALSE
    /\ popupWindow = "Closed"
    /\ osOverlay = "None"
    /\ secondTab = "None"
    /\ busyPhase = "Idle"
    /\ busyTicks = 0
    /\ topControlOccluded = FALSE

\* ---- Class 1: Element Web Modal Stack (I-W1 SingleModalMutex) ----

OpenModal ==
    \E m \in ModalKinds:
        /\ ~(m = "CompleteSecurity" /\ verifyDoneCommitted /\ ~LegacyMode)
        \* Hardened Patch #1 mutex (caught by TLC!): never preempt Msc4312Card while an
        \* /account popup is live/blocked/opener-lost, or the user loses their in-tab Retry exit.
        /\ ~(~LegacyMode /\ popupWindow # "Closed" /\ "Msc4312Card" \in activeModals /\ m # "Msc4312Card")
        /\ IF LegacyMode
           THEN \* Legacy: opens modal on top of an already-open modal -> stacks & occludes!
                /\ activeModals' = activeModals \union {m}
                /\ topControlOccluded' = (Cardinality(activeModals \union {m}) > 1)
           ELSE \* Hardened Patch #1 mutex: replaces/closes prior modal before mounting next
                /\ activeModals' = {m}
                /\ topControlOccluded' = FALSE
        /\ UNCHANGED <<verifyDoneCommitted, popupWindow, osOverlay, secondTab, busyPhase, busyTicks>>

CloseModal ==
    /\ activeModals # {}
    /\ popupWindow = "Closed"
    /\ activeModals' = {}
    /\ topControlOccluded' = FALSE
    /\ UNCHANGED <<verifyDoneCommitted, popupWindow, osOverlay, secondTab, busyPhase, busyTicks>>

\* ---- Class 2: Repeated post-Done verification dialog (aqua-ops#326) ----

CommitVerifyDone ==
    /\ "CompleteSecurity" \in activeModals
    /\ activeModals' = activeModals \ {"CompleteSecurity"}
    /\ verifyDoneCommitted' = TRUE
    /\ topControlOccluded' = (Cardinality(activeModals \ {"CompleteSecurity"}) > 1)
    /\ UNCHANGED <<popupWindow, osOverlay, secondTab, busyPhase, busyTicks>>

\* ---- Class 3: /account popup <-> Element opener split (I-W4 PopupOpenerTotality) ----

OpenAccountPopup ==
    /\ "Msc4312Card" \in activeModals
    /\ popupWindow = "Closed"
    /\ popupWindow' \in {"OpenAlive", "OpenNoOpener", "BlockedByBrowser"}
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, osOverlay, secondTab, busyPhase, busyTicks, topControlOccluded>>

CloseAccountPopup ==
    /\ popupWindow \in {"OpenAlive", "OpenNoOpener", "BlockedByBrowser"}
    /\ popupWindow' = "Closed"
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, osOverlay, secondTab, busyPhase, busyTicks, topControlOccluded>>

\* ---- Class 4: Native OS / Wallet / Toast overlays (Safari step-2 gesture) ----

StartOsOverlay ==
    /\ osOverlay = "None"
    /\ osOverlay' \in {"WebAuthnStep1", "WalletPopup", "ToastWarning"}
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, secondTab, busyPhase, busyTicks, topControlOccluded>>

WebAuthnParkStep2Gesture ==
    /\ osOverlay = "WebAuthnStep1"
    /\ osOverlay' = "WebAuthnStep2Gesture"
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, secondTab, busyPhase, busyTicks, topControlOccluded>>

FinishOsOverlay ==
    /\ osOverlay # "None"
    /\ osOverlay' = "None"
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, secondTab, busyPhase, busyTicks, topControlOccluded>>

\* ---- Class 5: Multi-tab concurrent auth / ceremony race (Z9/N1) ----

StartSecondTab ==
    /\ secondTab = "None"
    /\ secondTab' = "ConcurrentAuth"
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, osOverlay, busyPhase, busyTicks, topControlOccluded>>

ReconcileSecondTab ==
    /\ secondTab = "ConcurrentAuth"
    /\ secondTab' = "Reconciled"
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, osOverlay, busyPhase, busyTicks, topControlOccluded>>

\* ---- Class 6: Zero-control Phase.Busy wedge (I-W3 NoWedgedBusy) ----

EnterBusyPolling ==
    /\ busyPhase = "Idle"
    /\ busyPhase' = "BusyPolling"
    /\ busyTicks' = 0
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, osOverlay, secondTab, topControlOccluded>>

BusyPollSucceeds ==
    /\ busyPhase = "BusyPolling"
    /\ busyPhase' = "Done"
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, osOverlay, secondTab, busyTicks, topControlOccluded>>

BusyPollTick ==
    /\ busyPhase = "BusyPolling"
    /\ busyTicks < MAX_BUSY_TICKS
    /\ LET nextTick == busyTicks + 1 IN
       /\ busyTicks' = nextTick
       /\ busyPhase' = IF nextTick = MAX_BUSY_TICKS /\ ~LegacyMode
                       THEN "ErrorWithExit"   \* Hardened Patch #2: bounded timeout -> explicit retry/reload exit!
                       ELSE "BusyPolling"     \* Legacy Patch #2: stays in buttonless Busy forever!
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, osOverlay, secondTab, topControlOccluded>>

RecoverFromBusyError ==
    /\ busyPhase = "ErrorWithExit"
    /\ busyPhase' = "Idle"
    /\ busyTicks' = 0
    /\ UNCHANGED <<activeModals, verifyDoneCommitted, popupWindow, osOverlay, secondTab, topControlOccluded>>

WindowClean ==
    /\ activeModals = {}
    /\ popupWindow = "Closed"
    /\ osOverlay = "None"
    /\ busyPhase \in {"Idle", "Done"}

WindowTerminalStutter ==
    /\ WindowClean
    /\ UNCHANGED winVars

WindowNext ==
    \/ OpenModal
    \/ CloseModal
    \/ CommitVerifyDone
    \/ OpenAccountPopup
    \/ CloseAccountPopup
    \/ StartOsOverlay
    \/ WebAuthnParkStep2Gesture
    \/ FinishOsOverlay
    \/ StartSecondTab
    \/ ReconcileSecondTab
    \/ EnterBusyPolling
    \/ BusyPollSucceeds
    \/ BusyPollTick
    \/ RecoverFromBusyError
    \/ WindowTerminalStutter

\* ---- Window & Overlay Safety Invariants ----

\* I-W1: Never two blocking Element modals stacked simultaneously
SingleModalMutex ==
    Cardinality(activeModals) <= 1

\* Closes aqua-ops#326: never re-show CompleteSecurity after user clicked Done
NoRepeatedDialogAfterDone ==
    verifyDoneCommitted => ("CompleteSecurity" \notin activeModals)

\* I-W2: Primary exit control is never occluded by another modal/backdrop
TopControlUnoccluded ==
    ~topControlOccluded

\* I-W3: Bounded Busy polling always exits cleanly when ticks exhaust
NoWedgedBusy ==
    (busyTicks = MAX_BUSY_TICKS) => (busyPhase # "BusyPolling")

\* I-W4: If popup loses opener or is blocked, Element keeps Msc4312Card in-tab Retry exit
PopupOpenerTotality ==
    (popupWindow \in {"OpenNoOpener", "BlockedByBrowser"}) => ("Msc4312Card" \in activeModals)

WindowInvariants ==
    /\ WindowTypeOK
    /\ SingleModalMutex
    /\ NoRepeatedDialogAfterDone
    /\ TopControlUnoccluded
    /\ NoWedgedBusy
    /\ PopupOpenerTotality

\* ---- Liveness ----
WindowSpec ==
    /\ WindowInit
    /\ [][WindowNext]_winVars
    /\ WF_winVars(CloseModal)
    /\ WF_winVars(CloseAccountPopup)
    /\ WF_winVars(FinishOsOverlay)
    /\ WF_winVars(ReconcileSecondTab)
    /\ WF_winVars(BusyPollTick)
    /\ WF_winVars(RecoverFromBusyError)

\* Any busy overlay or popup always resolves back to an actionable state
WindowAlwaysUnblocks ==
    /\ (busyPhase = "BusyPolling") ~> (busyPhase \in {"Done", "ErrorWithExit", "Idle"})
    /\ (popupWindow # "Closed") ~> (popupWindow = "Closed")

====
