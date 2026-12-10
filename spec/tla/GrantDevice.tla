---- MODULE GrantDevice ----
\* SM4: OWNED siwx-oidc OAuth authorization-code peek/consume (PR #126),
\* Lua grant rotation & sealed lost-response replay (src/db/grant.rs),
\* reuse detection, Redis 503 fail-closed vs tombstone (I8),
\* and Synapse device lifecycle under SS4 flags 1 + 2 (PR #58).
\*
\* LegacyMode = TRUE reproduces OS.live-nodev (warn-only upsert_device leaving
\* an active Matrix grant with DevNone) and violates NoGrantWithoutDevice.

EXTENDS Naturals, FiniteSets, Types

CONSTANT
    \* @type: Bool;
    LegacyMode

VARIABLES
    \* @type: Str;
    codeState,         \* "None" | "Pending" | "PeekFault" | "Consumed" | "Expired"
    \* @type: Str;
    grantState,        \* "None" | "Active" | "RotatedUnused" | "RotatedUsed" | "ReuseDetected" | "Revoked" | "Expired"
    \* @type: Str;
    deviceState,       \* "None" | "Active" | "Deleted"
    \* @type: Bool;
    flag1RevokeDeletes,\* SIWXOIDC_REVOKE_DELETES_DEVICE
    \* @type: Bool;
    flag2RefuseDeleted,\* SIWXOIDC_REFUSE_DELETED_DEVICE_IDS
    \* @type: Bool;
    redisHealthy,      \* Models transient Redis outages -> 503 fail-closed
    \* @type: Int;
    faultBudget,       \* Bounds transient Redis outage injections so liveness is meaningful
    \* @type: Bool;
    lastHttp503,       \* Last operation returned 503 without mutating state
    \* @type: Bool;
    replayedLostResp,  \* Observed a lost-response RT replay that preserved the grant
    \* @type: Bool;
    refusedDeletedDev  \* Observed invalid_scope refusal of a deleted device id

grantVars == <<codeState, grantState, deviceState, flag1RevokeDeletes, flag2RefuseDeleted,
               redisHealthy, faultBudget, lastHttp503, replayedLostResp, refusedDeletedDev>>

GrantTypeOK ==
    /\ codeState \in {"None", "Pending", "PeekFault", "Consumed", "Expired"}
    /\ grantState \in {"None", "Active", "RotatedUnused", "RotatedUsed",
                       "ReuseDetected", "Revoked", "Expired"}
    /\ deviceState \in {"None", "Active", "Deleted"}
    /\ flag1RevokeDeletes \in BOOLEAN
    /\ flag2RefuseDeleted \in BOOLEAN
    /\ redisHealthy \in BOOLEAN
    /\ faultBudget \in 0..1
    /\ lastHttp503 \in BOOLEAN
    /\ replayedLostResp \in BOOLEAN
    /\ refusedDeletedDev \in BOOLEAN

GrantInit ==
    /\ codeState = "None"
    /\ grantState = "None"
    /\ deviceState = "None"
    /\ flag1RevokeDeletes = TRUE
    /\ flag2RefuseDeleted = TRUE
    /\ redisHealthy = TRUE
    /\ faultBudget = 1
    /\ lastHttp503 = FALSE
    /\ replayedLostResp = FALSE
    /\ refusedDeletedDev = FALSE

\* ---- Sign-in & Device Upsert ----

SignInUpsertOk ==
    /\ codeState = "None"
    /\ grantState = "None"
    /\ deviceState = "None"
    /\ redisHealthy = TRUE
    /\ codeState' = "Pending"
    /\ deviceState' = "Active"
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<grantState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

\* Legacy warn-only upsert failure creates OS.live-nodev; non-legacy aborts before issuing code
SignInUpsertFails ==
    /\ codeState = "None"
    /\ grantState = "None"
    /\ deviceState = "None"
    /\ redisHealthy = TRUE
    /\ IF LegacyMode
       THEN /\ codeState' = "Pending"     \* BUG: code issued with deviceState = "None"
            /\ lastHttp503' = FALSE
       ELSE /\ codeState' = "None"        \* Clean abort (temporarily_unavailable)
            /\ lastHttp503' = TRUE
    /\ UNCHANGED <<grantState, deviceState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

\* SS4 Flag 2: re-proposing a deleted device id is refused with invalid_scope
SignInRefuseDeletedDevice ==
    /\ deviceState = "Deleted"
    /\ flag2RefuseDeleted = TRUE
    /\ grantState \in {"None", "Revoked", "Expired"}
    /\ refusedDeletedDev' = TRUE
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<codeState, grantState, deviceState, flag1RevokeDeletes,
                   flag2RefuseDeleted, redisHealthy, faultBudget, replayedLostResp>>

\* ---- Code Exchange (PR #126 peek_code before consume) ----

CodePeekTransientFault ==
    /\ codeState = "Pending"
    /\ redisHealthy = FALSE
    /\ codeState' = "PeekFault"
    /\ lastHttp503' = TRUE
    /\ UNCHANGED <<grantState, deviceState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

CodeExchangeSucceeds ==
    /\ codeState \in {"Pending", "PeekFault"}
    /\ redisHealthy = TRUE
    /\ grantState = "None"
    /\ codeState' = "Consumed"
    /\ grantState' = "Active"
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<deviceState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

CodeExpires ==
    /\ codeState \in {"Pending", "PeekFault"}
    /\ grantState = "None"
    /\ codeState' = "Expired"
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<grantState, deviceState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

\* ---- Lua Grant Rotation, Sealed Replay, Reuse & Faults ----

RotateRefreshToken ==
    /\ grantState \in {"Active", "RotatedUsed"}
    /\ redisHealthy = TRUE
    /\ grantState' = "RotatedUnused"
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<codeState, deviceState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

\* Lost-response recovery: presenting previous_rt while successor_used = 0 opens sealed pair
ReplayPreviousWhileUnused ==
    /\ grantState = "RotatedUnused"
    /\ redisHealthy = TRUE
    /\ replayedLostResp' = TRUE
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<codeState, grantState, deviceState, flag1RevokeDeletes,
                   flag2RefuseDeleted, redisHealthy, faultBudget, refusedDeletedDev>>

\* First use of new access token marks successor_used = 1 atomically
SuccessorAccessTokenUsed ==
    /\ grantState = "RotatedUnused"
    /\ redisHealthy = TRUE
    /\ grantState' = "RotatedUsed"
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<codeState, deviceState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

\* Presenting previous_rt AFTER successor_used = 1 -> ReuseDetected
ReusePreviousAfterUse ==
    /\ grantState = "RotatedUsed"
    /\ redisHealthy = TRUE
    /\ grantState' = "ReuseDetected"
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<codeState, deviceState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

\* Revocation (/oauth2/revoke or explicit logout): under Flag 1, deletes Synapse device too
RevokeGrant ==
    /\ grantState \in {"Active", "RotatedUnused", "RotatedUsed", "ReuseDetected"}
    /\ redisHealthy = TRUE
    /\ grantState' = "Revoked"
    /\ deviceState' = IF flag1RevokeDeletes /\ deviceState = "Active"
                      THEN "Deleted"
                      ELSE deviceState
    /\ lastHttp503' = FALSE
    /\ UNCHANGED <<codeState, flag1RevokeDeletes, flag2RefuseDeleted,
                   redisHealthy, faultBudget, replayedLostResp, refusedDeletedDev>>

\* Redis outage returns 503 without mutating grant/device/tombstone (I8)
RedisOutage ==
    /\ redisHealthy = TRUE
    /\ faultBudget > 0
    /\ redisHealthy' = FALSE
    /\ faultBudget' = faultBudget - 1
    /\ lastHttp503' = TRUE
    /\ UNCHANGED <<codeState, grantState, deviceState, flag1RevokeDeletes,
                   flag2RefuseDeleted, replayedLostResp, refusedDeletedDev>>

RedisRecover ==
    /\ redisHealthy = FALSE
    /\ redisHealthy' = TRUE
    /\ UNCHANGED <<codeState, grantState, deviceState, flag1RevokeDeletes,
                   flag2RefuseDeleted, faultBudget, lastHttp503, replayedLostResp, refusedDeletedDev>>

GrantTerminal ==
    \/ grantState \in {"Revoked", "Expired"}
    \/ codeState = "Expired"

GrantTerminalStutter ==
    /\ GrantTerminal
    /\ UNCHANGED grantVars

GrantNext ==
    \/ SignInUpsertOk
    \/ SignInUpsertFails
    \/ SignInRefuseDeletedDevice
    \/ CodePeekTransientFault
    \/ CodeExchangeSucceeds
    \/ CodeExpires
    \/ RotateRefreshToken
    \/ ReplayPreviousWhileUnused
    \/ SuccessorAccessTokenUsed
    \/ ReusePreviousAfterUse
    \/ RevokeGrant
    \/ RedisOutage
    \/ RedisRecover
    \/ GrantTerminalStutter

\* ---- Safety Invariants ----

\* Closes OS.live-nodev (N10): an active Matrix grant always has an active Synapse device
NoGrantWithoutDevice ==
    (grantState \in {"Active", "RotatedUnused", "RotatedUsed"}) => (deviceState = "Active")

\* SS4 Flag 1: once a grant is revoked with Flag 1 enabled, no active ghost device remains
NoGhostDeviceAfterRevoke ==
    (flag1RevokeDeletes /\ grantState = "Revoked") => (deviceState # "Active")

\* PR #126: a code that experienced a peek fault is not consumed while Redis is down
PeekFaultNeverConsumes ==
    (codeState = "PeekFault") => (grantState = "None")

\* Lost-response replay never revokes a live grant
LostResponseNeverRevokes ==
    (grantState = "RotatedUnused") => (deviceState = "Active" \/ LegacyMode)

GrantInvariants ==
    /\ GrantTypeOK
    /\ NoGrantWithoutDevice
    /\ NoGhostDeviceAfterRevoke
    /\ PeekFaultNeverConsumes
    /\ LostResponseNeverRevokes

\* ---- Liveness ----
GrantSpec ==
    /\ GrantInit
    /\ [][GrantNext]_grantVars
    /\ WF_grantVars(RedisRecover)
    /\ WF_grantVars(SignInUpsertOk)
    /\ WF_grantVars(CodeExchangeSucceeds)
    /\ WF_grantVars(RevokeGrant)

GrantAlwaysCleanlyTerminates == <>(GrantTerminal)

====
