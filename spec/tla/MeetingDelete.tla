--------------------------- MODULE MeetingDelete ---------------------------
(* Deleting one meeting room: the request, the worker, Synapse's delete    *)
(* task, and everything that can happen in between. See README.md.         *)
EXTENDS Naturals, TLC

CONSTANTS
    MaxFail,          \* outages, failed tasks and lost answers, together
    MaxCrash,         \* crashes of the service
    Rule3,            \* TRUE: somebody is in, so leave and do not purge
    Rule4,            \* TRUE: empty for less than 60 seconds, so wait
    OnlyIfAbsent,     \* TRUE: a job is written only over none or REFUSED
    RefuseAfterAsked, \* FALSE: nobody judges once leave_asked is written
    DropUnfinished,   \* FALSE: the time limit only removes finished jobs
    Workers,          \* the service's workers
    Handlers          \* {1, 2}: the page may send the request twice

People   == {"host", "second", "other"}
NoJob    == [st |-> "none", asked |-> FALSE, empty |-> "no", ourPurge |-> "no"]

VARIABLES
    joined, marker, exists,        \* the room
    task, down, fails,             \* Synapse
    job, h, w, lease, crashes,     \* the service
    cameBack, reopened,
    \* history, used only by the properties
    promised, called, badCall, badPurge, sawDone, live

room  == <<joined, marker, exists, cameBack, reopened>>
syn   == <<task, down, fails>>
hist  == <<promised, called, badCall, badPurge, sawDone, live>>
vars  == <<room, syn, job, h, w, lease, crashes, hist>>

Init ==
    /\ joined = {"host", "second"} /\ marker = "ended" /\ exists = TRUE
    /\ task = "none" /\ down = FALSE /\ fails = 0
    /\ job = NoJob /\ h = [x \in Handlers |-> "start"]
    /\ w = [x \in Workers |-> "idle"] /\ lease = 0 /\ crashes = 0
    /\ cameBack = FALSE /\ reopened = FALSE
    /\ promised = FALSE /\ called = FALSE /\ badCall = FALSE
    /\ badPurge = FALSE /\ sawDone = FALSE /\ live = 0

Judge == ~down /\ exists /\ marker = "ended"

Finish(st) ==   \* a job reaches ERASED or REFUSED
    /\ job' = [job EXCEPT !.st = st]
    /\ live' = IF job.st \in {"ASKED", "CLOSING"} THEN live - 1 ELSE live

WriteAsked ==   \* leave_asked, only while the job is still ASKED
    /\ job' = [job EXCEPT !.st = "CLOSING", !.asked = TRUE]
    /\ promised' = TRUE

Refusable == {"ASKED"} \cup (IF RefuseAfterAsked THEN {"CLOSING"} ELSE {})

(* One call to Synapse. It may be refused (down, or a task is running),     *)
(* accepted, or accepted with the answer lost, so the task id is unknown.  *)
Call(kind) ==
    /\ called' = TRUE
    /\ badCall' = (badCall \/ ~job.asked)
    /\ IF down \/ task # "none"
       THEN UNCHANGED <<task, fails, job>>
       ELSE /\ task' = IF kind = "leave" THEN "leave" ELSE "purge"
            /\ \/ /\ UNCHANGED fails
                  /\ job' = IF kind = "purge"
                            THEN [job EXCEPT !.ourPurge = "pending"] ELSE job
               \/ /\ fails < MaxFail /\ fails' = fails + 1
                  /\ job' = IF kind = "purge"
                            THEN [job EXCEPT !.ourPurge = "no"] ELSE job
    /\ UNCHANGED down

---------------------------------------------------------------------------
(* The request handler *)
Goto(x, pc) == h' = [h EXCEPT ![x] = pc]

HJudge(x) ==    \* a "no" leaves no job and changes nothing
    /\ h[x] = "start" /\ ~down /\ (x = 1 \/ h[1] # "start")   \* 2 is the repeat
    /\ Goto(x, IF Judge THEN "write" ELSE "done")
    /\ UNCHANGED <<room, syn, job, w, lease, crashes, hist>>

HWrite(x) ==
    /\ h[x] = "write"
    /\ IF ~OnlyIfAbsent \/ job.st \in {"none", "REFUSED"}
       THEN /\ job' = [NoJob EXCEPT !.st = "ASKED"]
            /\ live' = live + 1 /\ called' = FALSE
            /\ Goto(x, "judge2")
       ELSE /\ Goto(x, "done") /\ UNCHANGED <<job, live, called>>
    /\ UNCHANGED <<room, syn, w, lease, crashes, promised, badCall,
                   badPurge, sawDone>>

HJudge2(x) ==
    /\ h[x] = "judge2" /\ ~down
    /\ Goto(x, IF Judge THEN "yes" ELSE "no")
    /\ UNCHANGED <<room, syn, job, w, lease, crashes, hist>>

HRefuse(x) ==
    /\ h[x] = "no" /\ Goto(x, "done")
    /\ IF job.st \in Refusable
       THEN Finish("REFUSED") ELSE UNCHANGED <<job, live>>
    /\ UNCHANGED <<room, syn, w, lease, crashes, promised, called, badCall,
                   badPurge, sawDone>>

HMark(x) ==     \* written before the first call
    /\ h[x] = "yes"
    /\ IF job.st = "ASKED"
       THEN WriteAsked /\ Goto(x, "call")
       ELSE Goto(x, "done") /\ UNCHANGED <<job, promised>>
    /\ UNCHANGED <<room, syn, w, lease, crashes, called, badCall, badPurge,
                   sawDone, live>>

HCall(x) ==
    /\ h[x] = "call" /\ Goto(x, "done") /\ Call("leave")
    /\ UNCHANGED <<room, w, lease, crashes, promised, badPurge, sawDone, live>>

---------------------------------------------------------------------------
(* The worker: one step reads, the next one acts on what was read *)
Empty == IF joined # {} THEN "no"
         ELSE IF job.empty = "no" THEN "short" ELSE job.empty

Decide ==   \* the five rules, in order
    IF task # "none" THEN "wait"                                    \* 1
    ELSE IF ~exists THEN
        IF job.ourPurge = "complete" THEN "erase" ELSE "again"      \* 2
    ELSE IF Rule3 /\ joined # {} THEN "leave"                       \* 3
    ELSE IF joined = {} /\ Empty = "short" THEN
        IF Rule4 THEN "wait" ELSE "purgeEarly"                      \* 4
    ELSE IF joined = {} THEN "purge" ELSE "purgeOccupied"           \* 5

WRead(x) ==
    /\ w[x] = "idle" /\ lease \in {0, x} /\ ~down
    /\ \/ /\ job.st \in Refusable /\ ~(job.st = "CLOSING" /\ Judge)
          /\ w' = [w EXCEPT ![x] = IF Judge THEN "jyes" ELSE "jno"]
          /\ UNCHANGED job
       \/ /\ job.st = "CLOSING"
          /\ job' = IF exists THEN [job EXCEPT !.empty = Empty] ELSE job
          /\ w' = [w EXCEPT ![x] = IF Decide = "wait" THEN "idle" ELSE Decide]
          /\ job' # job \/ Decide # "wait"
    /\ lease' = x
    /\ UNCHANGED <<room, syn, h, crashes, hist>>

WDone(x) == w' = [w EXCEPT ![x] = "idle"] /\ lease' = IF lease = x THEN 0 ELSE lease

WAct(x) ==
    /\ WDone(x)
    /\ \/ /\ w[x] = "jyes"
          /\ IF job.st = "ASKED" THEN WriteAsked ELSE UNCHANGED <<job, promised>>
          /\ UNCHANGED <<syn, called, badCall, badPurge, sawDone, live>>
       \/ /\ w[x] = "jno"
          /\ IF job.st \in Refusable
             THEN Finish("REFUSED") ELSE UNCHANGED <<job, live>>
          /\ UNCHANGED <<syn, promised, called, badCall, badPurge, sawDone>>
       \/ /\ w[x] = "leave" /\ Call("leave")
          /\ UNCHANGED <<promised, badPurge, sawDone, live>>
       \/ /\ w[x] \in {"again", "purge", "purgeOccupied", "purgeEarly"} /\ Call("purge")
          /\ badPurge' = (badPurge \/ w[x] \in {"purgeOccupied", "purgeEarly"})
          /\ UNCHANGED <<promised, sawDone, live>>
       \/ /\ w[x] = "erase"
          /\ IF job.st = "CLOSING"
             THEN Finish("ERASED") /\ sawDone' = TRUE
             ELSE UNCHANGED <<job, live, sawDone>>
          /\ UNCHANGED <<syn, promised, called, badCall, badPurge>>
    /\ UNCHANGED <<room, h, crashes>>

---------------------------------------------------------------------------
(* Time *)
LeaseExpires ==
    /\ lease # 0 /\ lease' = 0
    /\ UNCHANGED <<room, syn, job, h, w, crashes, hist>>

SixtySeconds ==
    /\ job.empty = "short" /\ job' = [job EXCEPT !.empty = "long"]
    /\ UNCHANGED <<room, syn, h, w, lease, crashes, hist>>

TimeLimit ==    \* days later: no request and no worker is still in the middle
    /\ job.st \in {"ERASED", "REFUSED"}
                  \cup (IF DropUnfinished THEN {"ASKED", "CLOSING"} ELSE {})
    /\ \A x \in Workers : w[x] = "idle"
    /\ \A x \in Handlers : h[x] \in {"start", "done"}
    /\ job' = NoJob
    /\ live' = IF job.st \in {"ASKED", "CLOSING"} THEN live - 1 ELSE live
    /\ UNCHANGED <<room, syn, h, w, lease, crashes, promised, called, badCall,
                   badPurge, sawDone>>

(* Synapse *)
LeaveTask ==
    /\ ~down /\ task = "leave" /\ joined' = {} /\ task' = "none"
    /\ UNCHANGED <<marker, exists, cameBack, reopened, down, fails, job, h, w,
                   lease, crashes, hist>>

PurgeLeaves ==  \* a purge first removes everybody ...
    /\ ~down /\ task = "purge" /\ joined' = {} /\ task' = "erasing"
    /\ UNCHANGED <<marker, exists, cameBack, reopened, down, fails, job, h, w,
                   lease, crashes, hist>>

PurgeErases ==  \* ... and only then erases
    /\ ~down /\ task = "erasing" /\ task' = "none"
    /\ exists' = FALSE /\ joined' = {}
    /\ job' = IF job.ourPurge = "pending"
              THEN [job EXCEPT !.ourPurge = "complete"] ELSE job
    /\ UNCHANGED <<marker, cameBack, reopened, down, fails, h, w, lease,
                   crashes, hist>>

TaskFails ==
    /\ task # "none" /\ fails < MaxFail /\ fails' = fails + 1 /\ task' = "none"
    /\ job' = IF task # "leave" /\ job.ourPurge = "pending"
              THEN [job EXCEPT !.ourPurge = "no"] ELSE job
    /\ UNCHANGED <<room, down, h, w, lease, crashes, hist>>

GoesDown ==
    /\ ~down /\ fails < MaxFail /\ fails' = fails + 1 /\ down' = TRUE
    /\ UNCHANGED <<room, task, job, h, w, lease, crashes, hist>>

ComesBack ==
    /\ down /\ down' = FALSE
    /\ UNCHANGED <<room, task, fails, job, h, w, lease, crashes, hist>>

(* People and crashes *)
Reopen ==       \* the second host opens the meeting again
    /\ ~reopened /\ exists /\ "second" \in joined /\ marker = "ended"
    /\ marker' = "open" /\ reopened' = TRUE
    /\ UNCHANGED <<joined, exists, cameBack, syn, job, h, w, lease, crashes, hist>>

SomebodyJoins == \* once: an old invitation is accepted
    /\ ~cameBack /\ exists /\ joined' = joined \cup {"other"} /\ cameBack' = TRUE
    /\ UNCHANGED <<marker, exists, reopened, syn, job, h, w, lease, crashes, hist>>

Crash ==        \* between any two steps; the lease stays until it expires
    /\ crashes < MaxCrash /\ crashes' = crashes + 1
    /\ \/ \E x \in Handlers : h[x] \notin {"start", "done"} /\ Goto(x, "done")
                              /\ UNCHANGED w
       \/ \E x \in Workers : w[x] # "idle" /\ w' = [w EXCEPT ![x] = "idle"]
                             /\ UNCHANGED h
    /\ UNCHANGED <<room, syn, job, lease, hist>>

Handler(x) == HJudge(x) \/ HWrite(x) \/ HJudge2(x) \/ HRefuse(x) \/ HMark(x)
              \/ HCall(x)

Next ==
    \/ \E x \in Handlers : Handler(x)
    \/ \E x \in Workers : WRead(x) \/ WAct(x)
    \/ LeaseExpires \/ SixtySeconds \/ TimeLimit
    \/ LeaveTask \/ PurgeLeaves \/ PurgeErases \/ TaskFails
    \/ GoesDown \/ ComesBack \/ Reopen \/ SomebodyJoins \/ Crash

Fairness ==
    /\ \A x \in Workers : WF_vars(WRead(x)) /\ WF_vars(WAct(x))
    /\ WF_vars(LeaseExpires) /\ WF_vars(SixtySeconds) /\ WF_vars(ComesBack)
    /\ WF_vars(LeaveTask) /\ WF_vars(PurgeLeaves) /\ WF_vars(PurgeErases)

Spec == Init /\ [][Next]_vars /\ Fairness

---------------------------------------------------------------------------
SameWorkers == Permutations(Workers)   \* safety only, unsound for liveness

TypeOK ==
    /\ joined \subseteq People /\ marker \in {"ended", "open"}
    /\ task \in {"none", "leave", "purge", "erasing"} /\ lease \in {0} \cup Workers
    /\ job.st \in {"none", "ASKED", "CLOSING", "ERASED", "REFUSED"}
    /\ job.empty \in {"no", "short", "long"}
    /\ job.ourPurge \in {"no", "pending", "complete"}

NoUnjudgedCall     == ~badCall                                        \* 1
NoPurgeWhileIn     == ~badPurge     \* 2: nor within the 60 seconds after
RefusedNeverCalled == job.st = "REFUSED" => ~called                   \* 3
OneLiveJob         == live <= 1                                       \* 4
ErasedIsErased     == job.st = "ERASED" => ~exists /\ sawDone         \* 5
PromiseKept        == promised /\ exists => job.st = "CLOSING" /\ job.asked

AskedToCloseEndsErased == job.asked ~> job.st = "ERASED"
AskedEndsDecided       == job.st = "ASKED" ~> job.st \in {"ERASED", "REFUSED"}
=============================================================================
