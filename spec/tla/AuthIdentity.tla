---- MODULE AuthIdentity ----
\* SM1 + SM2: OWNED siwx-oidc authentication ceremony, dual-RP passkeys,
\* wallet-to-passkey linking (/link/webauthn), session expiry redirect (PR #71),
\* and MSC4191/MSC4312 /account management (incl. PR #133 opener notification).
\*
\* LegacyMode = TRUE reproduces the 2026-08-02 dead-account passkey-link bug
\* (linking allowed when account is Deactivated or Erased) and violates
\* NoLinkToDeadAccount.

EXTENDS Naturals, FiniteSets, Types

CONSTANT
    \* @type: Bool;
    LegacyMode

VARIABLES
    \* @type: Str;
    accountState,      \* \in AccountStates
    \* @type: Str;
    authUi,            \* Login UI discriminated union (mirrors js/ui reducer)
    \* @type: Str;
    acctUi,            \* /account UI discriminated union (mirrors src/account.rs)
    \* @type: Bool;
    acctAuthed,        \* Valid re-auth or live acct_session + CSRF
    \* @type: Bool;
    linkedWhileDead,   \* Whether /link/webauthn/finish ever wrote a link for a dead account
    \* @type: Str;
    openerMode,        \* "None" | "Live" | "Lost"
    \* @type: Str;
    resetReadback      \* "None" | "Confirmed" | "Indeterminate"

authVars == <<accountState, authUi, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

AuthUiStates == {
    "Idle",
    "WalletSigned",
    "PasskeyStep1",
    "NeedSecondAssertion",
    "NewUserGate",
    "LinkInProgress",
    "LinkDone",
    "LinkRefusedDeadAccount",
    "SessionExpiredRedirect",
    "RefusedDeactivated",
    "RefusedDeletedDevice",
    "UpsertUnavailable",
    "CodeIssued"
}

AcctUiStates == {
    "AcctIdle",
    "AcctReauthGate",
    "AcctSessionActive",
    "AcctResetOpenerNotified",
    "AcctResetManualRetry",
    "AcctResetUnconfirmed",
    "AcctDeactivated",
    "AcctErased"
}

AuthTypeOK ==
    /\ accountState \in AccountStates
    /\ authUi \in AuthUiStates
    /\ acctUi \in AcctUiStates
    /\ acctAuthed \in BOOLEAN
    /\ linkedWhileDead \in BOOLEAN
    /\ openerMode \in {"None", "Live", "Lost"}
    /\ resetReadback \in {"None", "Confirmed", "Indeterminate"}

AuthInit ==
    /\ accountState \in {"Absent", "Active", "Deactivated", "Erased"}
    /\ authUi = "Idle"
    /\ acctUi = "AcctIdle"
    /\ acctAuthed = FALSE
    /\ linkedWhileDead = FALSE
    /\ openerMode = "None"
    /\ resetReadback = "None"

\* ---- SM1: Login & Passkey Ceremonies ----

WalletSign ==
    /\ authUi = "Idle"
    /\ authUi' = "WalletSigned"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

PasskeyStart ==
    /\ authUi = "Idle"
    /\ authUi' = "PasskeyStep1"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

\* PR #48: Unified RP first assertion needs a fresh user gesture on Safari
PasskeyNeedsSecondAssertion ==
    /\ authUi = "PasskeyStep1"
    /\ authUi' = "NeedSecondAssertion"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

\* User clicks Continue for second assertion, or first assertion resolves directly
PasskeyFinishToNewUserGate ==
    /\ authUi \in {"PasskeyStep1", "NeedSecondAssertion"}
    /\ accountState = "Absent"
    /\ authUi' = "NewUserGate"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

PasskeyFinishExistingSignIn ==
    /\ authUi \in {"PasskeyStep1", "NeedSecondAssertion"}
    /\ accountState = "Active"
    /\ authUi' = "CodeIssued"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

PasskeyFinishRefusedDead ==
    /\ authUi \in {"PasskeyStep1", "NeedSecondAssertion"}
    /\ accountState \in {"Deactivated", "Erased"}
    /\ authUi' = "RefusedDeactivated"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

NewUserGateConfirm ==
    /\ authUi = "NewUserGate"
    /\ accountState = "Absent"
    /\ accountState' = "Active"
    /\ authUi' = "CodeIssued"
    /\ UNCHANGED <<acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

NewUserGateCancel ==
    /\ authUi = "NewUserGate"
    /\ authUi' = "Idle"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

\* /link/webauthn/start + finish: closes 2026-08-02 dead-account linking bug when LegacyMode = FALSE
LinkStartAllowed ==
    /\ authUi = "WalletSigned"
    /\ (LegacyMode \/ accountState \in {"Absent", "Active"})
    /\ authUi' = "LinkInProgress"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

LinkStartRefusedDead ==
    /\ authUi = "WalletSigned"
    /\ ~LegacyMode
    /\ accountState \in {"Deactivated", "Erased", "Unrecoverable"}
    /\ authUi' = "LinkRefusedDeadAccount"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

LinkFinish ==
    /\ authUi = "LinkInProgress"
    /\ IF ~LegacyMode /\ accountState \in {"Deactivated", "Erased", "Unrecoverable"}
       THEN /\ authUi' = "LinkRefusedDeadAccount"
            /\ UNCHANGED linkedWhileDead
       ELSE /\ authUi' = "LinkDone"
            /\ linkedWhileDead' = (linkedWhileDead \/ accountState \in {"Deactivated", "Erased", "Unrecoverable"})
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, openerMode, resetReadback>>

\* Wallet / linked sign-in proceeds to /sign_in
SignInCompleteActive ==
    /\ authUi \in {"WalletSigned", "LinkDone"}
    /\ accountState \in {"Absent", "Active"}
    /\ accountState' = "Active"
    /\ authUi' = "CodeIssued"
    /\ UNCHANGED <<acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

SignInRefusedDead ==
    /\ authUi \in {"WalletSigned", "LinkDone"}
    /\ accountState \in {"Deactivated", "Erased"}
    /\ authUi' = "RefusedDeactivated"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

SignInRefusedDeletedDevice ==
    /\ authUi \in {"WalletSigned", "LinkDone", "PasskeyStep1", "NeedSecondAssertion"}
    /\ accountState = "Active"
    /\ authUi' = "RefusedDeletedDevice"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

SignInUpsertUnavailable ==
    /\ authUi \in {"WalletSigned", "LinkDone", "PasskeyStep1"}
    /\ accountState = "Active"
    /\ authUi' = "UpsertUnavailable"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

\* PR #71: 300s login session timeout cleanly redirects back to client
SessionTimeoutRedirect ==
    /\ authUi \in {"Idle", "WalletSigned", "PasskeyStep1", "NeedSecondAssertion", "NewUserGate", "LinkInProgress"}
    /\ authUi' = "SessionExpiredRedirect"
    /\ UNCHANGED <<accountState, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

\* Q2 explicit out-of-scope terminal: standalone passkey lost with no wallet
StandalonePasskeyLost ==
    /\ accountState = "Active"
    /\ authUi = "Idle"
    /\ acctUi = "AcctIdle"
    /\ accountState' = "Unrecoverable"
    /\ UNCHANGED <<authUi, acctUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

\* ---- SM2: MSC4191 / MSC4312 /account ----

AcctOpen ==
    /\ acctUi = "AcctIdle"
    /\ acctUi' = "AcctReauthGate"
    /\ openerMode' \in {"None", "Live", "Lost"}
    /\ UNCHANGED <<accountState, authUi, acctAuthed, linkedWhileDead, resetReadback>>

AcctReauthSucceed ==
    /\ acctUi = "AcctReauthGate"
    /\ accountState \in {"Active", "Deactivated"}
    /\ acctAuthed' = TRUE
    /\ acctUi' = "AcctSessionActive"
    /\ UNCHANGED <<accountState, authUi, linkedWhileDead, openerMode, resetReadback>>

AcctApproveCrossSigningReset ==
    /\ acctUi = "AcctSessionActive"
    /\ acctAuthed = TRUE
    /\ accountState = "Active"
    /\ \E rb \in {"Confirmed", "Indeterminate"}:
        /\ resetReadback' = rb
        /\ acctUi' = IF rb = "Indeterminate"
                     THEN "AcctResetUnconfirmed"
                     ELSE IF openerMode = "Live"
                          THEN "AcctResetOpenerNotified"
                          ELSE "AcctResetManualRetry"
    /\ UNCHANGED <<accountState, authUi, acctAuthed, linkedWhileDead, openerMode>>

AcctDeactivate ==
    /\ acctUi = "AcctSessionActive"
    /\ acctAuthed = TRUE
    /\ accountState = "Active"
    /\ accountState' = "Deactivated"
    /\ acctUi' = "AcctDeactivated"
    /\ UNCHANGED <<authUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

AcctReactivate ==
    /\ acctUi = "AcctSessionActive"
    /\ acctAuthed = TRUE
    /\ accountState = "Deactivated"
    /\ accountState' = "Active"
    /\ acctUi' = "AcctSessionActive"
    /\ UNCHANGED <<authUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

AcctErase ==
    /\ acctUi = "AcctSessionActive"
    /\ acctAuthed = TRUE
    /\ accountState \in {"Active", "Deactivated"}
    /\ accountState' = "Erased"
    /\ acctUi' = "AcctErased"
    /\ UNCHANGED <<authUi, acctAuthed, linkedWhileDead, openerMode, resetReadback>>

\* Clean terminal stuttering (allows deadlock checking to catch genuine wedges)
AuthTerminal ==
    /\ authUi \in {"CodeIssued", "SessionExpiredRedirect", "RefusedDeactivated",
                   "RefusedDeletedDevice", "UpsertUnavailable", "LinkRefusedDeadAccount"}
       \/ accountState = "Unrecoverable"
       \/ acctUi \in {"AcctResetOpenerNotified", "AcctResetManualRetry",
                      "AcctResetUnconfirmed", "AcctDeactivated", "AcctErased"}

AuthTerminalStutter ==
    /\ AuthTerminal
    /\ UNCHANGED authVars

AuthNext ==
    \/ WalletSign
    \/ PasskeyStart
    \/ PasskeyNeedsSecondAssertion
    \/ PasskeyFinishToNewUserGate
    \/ PasskeyFinishExistingSignIn
    \/ PasskeyFinishRefusedDead
    \/ NewUserGateConfirm
    \/ NewUserGateCancel
    \/ LinkStartAllowed
    \/ LinkStartRefusedDead
    \/ LinkFinish
    \/ SignInCompleteActive
    \/ SignInRefusedDead
    \/ SignInRefusedDeletedDevice
    \/ SignInUpsertUnavailable
    \/ SessionTimeoutRedirect
    \/ StandalonePasskeyLost
    \/ AcctOpen
    \/ AcctReauthSucceed
    \/ AcctApproveCrossSigningReset
    \/ AcctDeactivate
    \/ AcctReactivate
    \/ AcctErase
    \/ AuthTerminalStutter

\* ---- Safety Invariants ----

\* Closes 2026-08-02 dead-account passkey-link bug
NoLinkToDeadAccount ==
    ~linkedWhileDead

\* Erased accounts never reactivate (temporal action check via state invariant + transition guard)
NoReactivateFromErased ==
    (acctUi = "AcctErased") => (accountState = "Erased")

\* No account mutation without re-authentication
NoUnauthenticatedAccountMutation ==
    (acctUi \in {"AcctResetOpenerNotified", "AcctResetManualRetry",
                 "AcctResetUnconfirmed", "AcctDeactivated", "AcctErased"}) => acctAuthed

\* Every approved confirmed reset either notifies live opener or instructs manual Retry
ResetFeedbackHonest ==
    /\ (acctUi = "AcctResetOpenerNotified") => (openerMode = "Live" /\ resetReadback = "Confirmed")
    /\ (acctUi = "AcctResetManualRetry") => (openerMode # "Live" /\ resetReadback = "Confirmed")
    /\ (acctUi = "AcctResetUnconfirmed") => (resetReadback = "Indeterminate")

AuthInvariants ==
    /\ AuthTypeOK
    /\ NoLinkToDeadAccount
    /\ NoReactivateFromErased
    /\ NoUnauthenticatedAccountMutation
    /\ ResetFeedbackHonest

\* ---- Liveness ----
\* Under weak fairness of terminal-reaching steps, every login ceremony that starts
\* eventually reaches a clean exit (code, clean error redirect, or explicit out-of-scope terminal).
AuthSpec ==
    /\ AuthInit
    /\ [][AuthNext]_authVars
    /\ WF_authVars(WalletSign)
    /\ WF_authVars(PasskeyStart)
    /\ WF_authVars(PasskeyFinishToNewUserGate)
    /\ WF_authVars(PasskeyFinishExistingSignIn)
    /\ WF_authVars(PasskeyFinishRefusedDead)
    /\ WF_authVars(NewUserGateConfirm)
    /\ WF_authVars(LinkFinish)
    /\ WF_authVars(SignInCompleteActive)
    /\ WF_authVars(SignInRefusedDead)
    /\ WF_authVars(LinkStartRefusedDead)
    /\ WF_authVars(SessionTimeoutRedirect)

AuthAlwaysReachesExit == <>(AuthTerminal)

====
