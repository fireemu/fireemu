---------------------- MODULE FunctionsOutboxLifecycle ----------------------
EXTENDS Naturals, FiniteSets

(* Formal TLA+ specification of Milestone 7 Cloud Functions Outbox, Worker Epoch, & TestWorld Quiescence:
 * 1. Explicit two-phase atomic source write + outbox staging (`BeginStageSourceWrite`, `AbortStagedSourceWrite`,
 *    `CommitStagedSourceWrite`):
 *    - Staging reserves Outbox capacity (`stagedWrite \in {"NoRetry", "WithRetry"}`) BEFORE any B+Tree store
 *      mutation commits (`storeVer` and `evState` remain untouched while staged).
 *    - Aborting a staged transaction (`429`, OOM, or downstream batch validation failure) leaves `storeVer`,
 *      `nextEvId`, and `evState` completely unchanged.
 *    - Committing a staged transaction atomically transitions BOTH `storeVer` and the `"Pending"` outbox event
 *      in a single step so `:awaitIdle` never observes a gap between a committed write and its trigger.
 * 2. `INV-EVENT-001` Event delivery, worker crash recovery, & retry state machine:
 *    - `Pending -> Leased -> Running -> Succeeded | RetryWaiting | DeadLettered | DiscardedStaleEpoch`.
 *    - `WorkerCrash` transitions in-flight `"Leased"` / `"Running"` events of the current epoch to
 *      `"RetryWaiting"` (when retry budget & clock headroom remain) or `"DeadLettered"`, while clearing
 *      `workerEpoch`, `activeHttp`, and `activeBlocking`.
 *    - Terminal states (`"Succeeded"`, `"DeadLettered"`, `"DiscardedStaleEpoch"`) NEVER regress within
 *      the same `evId`.
 *    - `RetryWaiting` events wait until `clock >= evDueAt` before transitioning back to `"Pending"`.
 * 3. `TestWorld` Quiescence (`:awaitIdle`), Snapshot Capture Gate (`409` vs `allowNonQuiescent`), & Epoch Reset:
 *    - `IsQuiescentRunnable`: zero `"Pending"`, `"Leased"`, `"Running"` events, `activeHttp = 0`, `activeBlocking = 0`,
 *      and `stagedWrite = "None"`.
 *    - `IsQuiescentAll`: `IsQuiescentRunnable` AND zero `"RetryWaiting"` events.
 *    - `TakeSnapshot(allowNonQuiescent)` succeeds only when `IsQuiescentAll \/ allowNonQuiescent`.
 *    - `RestoreSnapshot` / `ResetSession` increments `epoch`, terminates the old worker (`workerEpoch' = 0`),
 *      aborts any staged transaction, clears `activeHttp` & `activeBlocking`, and marks non-terminal events
 *      `DiscardedStaleEpoch`. Late completions from a retired worker (`StaleWorkerLateResult`) NEVER mutate live state.
 *)

Slots == {1}
MaxAttempts == 2
MaxClock == 2
MaxEpoch == 2
MaxEvId == 2

States == {"None", "Pending", "Leased", "Running", "RetryWaiting", "Succeeded", "DeadLettered", "DiscardedStaleEpoch"}
TerminalStates == {"Succeeded", "DeadLettered", "DiscardedStaleEpoch"}
StagedModes == {"None", "NoRetry", "WithRetry"}

VARIABLES
  epoch,                    \* 1..MaxEpoch (runtime epoch, bumped on `:restore` and `/reset`)
  workerEpoch,              \* 0..MaxEpoch (`0` = killed/cold-starting, `epoch` = ready after `hello`)
  clock,                    \* 0..MaxClock (`VirtualClock` logical instant)
  bgEnabled,                \* BOOLEAN (`disableBackgroundTriggers` / `enableBackgroundTriggers`)
  stagedWrite,              \* StagedModes (two-phase Outbox reservation prior to B+Tree commit)
  activeHttp,               \* 0..1 (in-flight `onRequest` / `onCall` HTTP invocation)
  activeBlocking,           \* 0..1 (in-flight synchronous Blocking Auth invocation; fails closed if `workerEpoch = 0`)
  storeVer,                 \* 0..MaxEvId (committed source store mutation count)
  nextEvId,                 \* 1..(MaxEvId + 1) (strictly monotonic event ID across all epochs)
  evId,                     \* [Slots -> 0..MaxEvId]
  evEpoch,                  \* [Slots -> 0..MaxEpoch]
  evState,                  \* [Slots -> States]
  evAttempts,               \* [Slots -> 0..MaxAttempts]
  evRetry,                  \* [Slots -> BOOLEAN]
  evDueAt,                  \* [Slots -> 0..MaxClock]
  snapValid,                \* BOOLEAN
  snapClock,                \* 0..MaxClock
  snapStoreVer,             \* 0..MaxEvId
  snapQuiescentAtCapture,   \* BOOLEAN (`IsQuiescentAll` at capture instant)
  snapAllowNonQuiescentUsed \* BOOLEAN (`allowNonQuiescent` flag passed at capture instant)

vars == <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
          evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
          snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

IsQuiescentRunnable ==
  /\ stagedWrite = "None"
  /\ activeHttp = 0
  /\ activeBlocking = 0
  /\ \A s \in Slots : evState[s] \notin {"Pending", "Leased", "Running"}

IsQuiescentAll ==
  /\ IsQuiescentRunnable
  /\ \A s \in Slots : evState[s] /= "RetryWaiting"

TypeOK ==
  /\ epoch \in 1..MaxEpoch
  /\ workerEpoch \in 0..MaxEpoch
  /\ clock \in 0..MaxClock
  /\ bgEnabled \in BOOLEAN
  /\ stagedWrite \in StagedModes
  /\ activeHttp \in 0..1
  /\ activeBlocking \in 0..1
  /\ storeVer \in 0..MaxEvId
  /\ nextEvId \in 1..(MaxEvId + 1)
  /\ evId \in [Slots -> 0..MaxEvId]
  /\ evEpoch \in [Slots -> 0..MaxEpoch]
  /\ evState \in [Slots -> States]
  /\ evAttempts \in [Slots -> 0..MaxAttempts]
  /\ evRetry \in [Slots -> BOOLEAN]
  /\ evDueAt \in [Slots -> 0..MaxClock]
  /\ snapValid \in BOOLEAN
  /\ snapClock \in 0..MaxClock
  /\ snapStoreVer \in 0..MaxEvId
  /\ snapQuiescentAtCapture \in BOOLEAN
  /\ snapAllowNonQuiescentUsed \in BOOLEAN

Init ==
  /\ epoch = 1
  /\ workerEpoch = 1
  /\ clock = 0
  /\ bgEnabled = TRUE
  /\ stagedWrite = "None"
  /\ activeHttp = 0
  /\ activeBlocking = 0
  /\ storeVer = 0
  /\ nextEvId = 1
  /\ evId = [s \in Slots |-> 0]
  /\ evEpoch = [s \in Slots |-> 0]
  /\ evState = [s \in Slots |-> "None"]
  /\ evAttempts = [s \in Slots |-> 0]
  /\ evRetry = [s \in Slots |-> FALSE]
  /\ evDueAt = [s \in Slots |-> 0]
  /\ snapValid = FALSE
  /\ snapClock = 0
  /\ snapStoreVer = 0
  /\ snapQuiescentAtCapture = FALSE
  /\ snapAllowNonQuiescentUsed = FALSE

WorkerHelloReady ==
  /\ workerEpoch = 0
  /\ workerEpoch' = epoch
  /\ UNCHANGED <<epoch, clock, bgEnabled, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

ToggleBackgroundTriggers(en) ==
  /\ stagedWrite = "None"
  /\ bgEnabled' = en
  /\ UNCHANGED <<epoch, workerEpoch, clock, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

StartHttpInvocation ==
  /\ workerEpoch = epoch
  /\ activeHttp = 0
  /\ activeHttp' = 1
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

FinishHttpInvocation ==
  /\ activeHttp = 1
  /\ activeHttp' = 0
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

StartBlockingAuth ==
  /\ workerEpoch = epoch
  /\ activeBlocking = 0
  /\ activeBlocking' = 1
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

FinishBlockingAuth ==
  /\ activeBlocking = 1
  /\ activeBlocking' = 0
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

(* Fail-closed Blocking Auth when worker is down (`workerEpoch = 0`): rejects with `503` without mutating `storeVer`. *)
FailClosedBlockingAuthWhenWorkerDown ==
  /\ workerEpoch = 0
  /\ UNCHANGED vars

(* Phase 1 of two-phase atomic staging: reserves Outbox capacity without committing `storeVer` or publishing `"Pending"`. *)
BeginStageSourceWrite(s, retryFlag) ==
  /\ bgEnabled = TRUE
  /\ stagedWrite = "None"
  /\ storeVer < MaxEvId
  /\ nextEvId <= MaxEvId
  /\ evState[s] \in ({"None"} \cup TerminalStates)
  /\ stagedWrite' = IF retryFlag THEN "WithRetry" ELSE "NoRetry"
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

(* Phase 2a (Abort): capacity overflow / OOM / downstream validation failure rolls back staging cleanly (`storeVer` unchanged). *)
AbortStagedSourceWrite ==
  /\ stagedWrite /= "None"
  /\ stagedWrite' = "None"
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

(* Phase 2b (Commit): atomically commits `storeVer` AND publishes `"Pending"` event into Outbox in one transition. *)
CommitStagedSourceWrite(s) ==
  /\ bgEnabled = TRUE
  /\ stagedWrite /= "None"
  /\ storeVer < MaxEvId
  /\ nextEvId <= MaxEvId
  /\ evState[s] \in ({"None"} \cup TerminalStates)
  /\ LET retryFlag == (stagedWrite = "WithRetry") IN
       /\ stagedWrite' = "None"
       /\ storeVer' = storeVer + 1
       /\ evId' = [evId EXCEPT ![s] = nextEvId]
       /\ nextEvId' = nextEvId + 1
       /\ evEpoch' = [evEpoch EXCEPT ![s] = epoch]
       /\ evState' = [evState EXCEPT ![s] = "Pending"]
       /\ evAttempts' = [evAttempts EXCEPT ![s] = 0]
       /\ evRetry' = [evRetry EXCEPT ![s] = retryFlag]
       /\ evDueAt' = [evDueAt EXCEPT ![s] = clock]
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, activeHttp, activeBlocking,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

(* When Outbox capacity is exhausted, Phase 1 admission fails (`429`) without staging or committing `storeVer`! *)
RejectSourceWriteWhenOutboxFull ==
  /\ bgEnabled = TRUE
  /\ stagedWrite = "None"
  /\ \A s \in Slots : evState[s] \notin ({"None"} \cup TerminalStates)
  /\ UNCHANGED vars

CommitSourceWriteTriggersDisabled ==
  /\ bgEnabled = FALSE
  /\ stagedWrite = "None"
  /\ storeVer < MaxEvId
  /\ storeVer' = storeVer + 1
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, activeBlocking, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

LeaseEvent(s) ==
  /\ workerEpoch = epoch
  /\ evState[s] = "Pending"
  /\ evEpoch[s] = epoch
  /\ evAttempts[s] < MaxAttempts
  /\ evState' = [evState EXCEPT ![s] = "Leased"]
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

StartRunningEvent(s) ==
  /\ workerEpoch = epoch
  /\ evState[s] = "Leased"
  /\ evEpoch[s] = epoch
  /\ evAttempts[s] < MaxAttempts
  /\ evState' = [evState EXCEPT ![s] = "Running"]
  /\ evAttempts' = [evAttempts EXCEPT ![s] = evAttempts[s] + 1]
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

WorkerCompleteOk(s) ==
  /\ workerEpoch = epoch
  /\ evState[s] = "Running"
  /\ evEpoch[s] = epoch
  /\ evState' = [evState EXCEPT ![s] = "Succeeded"]
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

WorkerCompleteFail(s) ==
  /\ workerEpoch = epoch
  /\ evState[s] = "Running"
  /\ evEpoch[s] = epoch
  /\ IF evRetry[s] /\ evAttempts[s] < MaxAttempts /\ clock < MaxClock
       THEN /\ evState' = [evState EXCEPT ![s] = "RetryWaiting"]
            /\ evDueAt' = [evDueAt EXCEPT ![s] = clock + 1]
       ELSE /\ evState' = [evState EXCEPT ![s] = "DeadLettered"]
            /\ UNCHANGED evDueAt
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evAttempts, evRetry,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

(* Unexpected worker crash/timeout: terminates worker (`workerEpoch' = 0`), aborts in-flight HTTP & Blocking calls,
 * and transitions any `"Leased"` or `"Running"` event of `epoch` to `"RetryWaiting"` or `"DeadLettered"`. *)
WorkerCrash ==
  /\ workerEpoch = epoch
  /\ workerEpoch' = 0
  /\ activeHttp' = 0
  /\ activeBlocking' = 0
  /\ evAttempts' = [s \in Slots |->
       IF evState[s] = "Leased" /\ evEpoch[s] = epoch /\ evAttempts[s] < MaxAttempts
         THEN evAttempts[s] + 1
         ELSE evAttempts[s]]
  /\ evState' = [s \in Slots |->
       IF evState[s] \in {"Leased", "Running"} /\ evEpoch[s] = epoch THEN
         LET att == IF evState[s] = "Leased" /\ evAttempts[s] < MaxAttempts
                      THEN evAttempts[s] + 1
                      ELSE evAttempts[s]
         IN IF evRetry[s] /\ att < MaxAttempts /\ clock < MaxClock
              THEN "RetryWaiting"
              ELSE "DeadLettered"
       ELSE evState[s]]
  /\ evDueAt' = [s \in Slots |->
       IF evState[s] \in {"Leased", "Running"} /\ evEpoch[s] = epoch THEN
         LET att == IF evState[s] = "Leased" /\ evAttempts[s] < MaxAttempts
                      THEN evAttempts[s] + 1
                      ELSE evAttempts[s]
         IN IF evRetry[s] /\ att < MaxAttempts /\ clock < MaxClock
              THEN clock + 1
              ELSE evDueAt[s]
       ELSE evDueAt[s]]
  /\ UNCHANGED <<epoch, clock, bgEnabled, stagedWrite, storeVer, nextEvId,
                 evId, evEpoch, evRetry,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

(* Late IPC frame arriving from a retired worker of an older epoch: strictly ignored! *)
StaleWorkerLateResult(s, oldEp) ==
  /\ oldEp < epoch
  /\ UNCHANGED vars

AdvanceClock ==
  /\ stagedWrite = "None"
  /\ clock < MaxClock
  /\ LET nextClk == clock + 1 IN
       /\ clock' = nextClk
       /\ evState' = [s \in Slots |->
            IF evState[s] = "RetryWaiting" /\ evEpoch[s] = epoch /\ evDueAt[s] <= nextClk
              THEN "Pending"
              ELSE evState[s]]
  /\ UNCHANGED <<epoch, workerEpoch, bgEnabled, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

(* Snapshot capture enforces quiescence (`409` otherwise) unless `allowNonQuiescent = TRUE`. *)
TakeSnapshot(allowNonQuiescent) ==
  /\ stagedWrite = "None"
  /\ (IsQuiescentAll \/ allowNonQuiescent)
  /\ snapValid' = TRUE
  /\ snapClock' = clock
  /\ snapStoreVer' = storeVer
  /\ snapQuiescentAtCapture' = IsQuiescentAll
  /\ snapAllowNonQuiescentUsed' = allowNonQuiescent
  /\ UNCHANGED <<epoch, workerEpoch, clock, bgEnabled, stagedWrite, activeHttp, activeBlocking, storeVer, nextEvId,
                 evId, evEpoch, evState, evAttempts, evRetry, evDueAt>>

(* `:restore` or `/reset`: bumps `epoch`, kills worker (`workerEpoch' = 0`), aborts staging, cancels `activeHttp` & `activeBlocking`,
 * and discards any non-terminal events belonging to the retired epoch (`DiscardedStaleEpoch`). *)
RestoreSnapshot ==
  /\ snapValid = TRUE
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ workerEpoch' = 0
  /\ stagedWrite' = "None"
  /\ activeHttp' = 0
  /\ activeBlocking' = 0
  /\ clock' = snapClock
  /\ storeVer' = snapStoreVer
  /\ evState' = [s \in Slots |->
       IF evState[s] \in {"Pending", "Leased", "Running", "RetryWaiting"}
         THEN "DiscardedStaleEpoch"
         ELSE evState[s]]
  /\ UNCHANGED <<bgEnabled, nextEvId, evId, evEpoch, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

ResetSession ==
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ workerEpoch' = 0
  /\ stagedWrite' = "None"
  /\ activeHttp' = 0
  /\ activeBlocking' = 0
  /\ storeVer' = 0
  /\ evState' = [s \in Slots |->
       IF evState[s] \in {"Pending", "Leased", "Running", "RetryWaiting"}
         THEN "DiscardedStaleEpoch"
         ELSE evState[s]]
  /\ UNCHANGED <<clock, bgEnabled, nextEvId, evId, evEpoch, evAttempts, evRetry, evDueAt,
                 snapValid, snapClock, snapStoreVer, snapQuiescentAtCapture, snapAllowNonQuiescentUsed>>

Idle == UNCHANGED vars

Next ==
  \/ WorkerHelloReady
  \/ \E en \in BOOLEAN : ToggleBackgroundTriggers(en)
  \/ StartHttpInvocation
  \/ FinishHttpInvocation
  \/ StartBlockingAuth
  \/ FinishBlockingAuth
  \/ FailClosedBlockingAuthWhenWorkerDown
  \/ \E s \in Slots, r \in BOOLEAN : BeginStageSourceWrite(s, r)
  \/ AbortStagedSourceWrite
  \/ \E s \in Slots : CommitStagedSourceWrite(s)
  \/ RejectSourceWriteWhenOutboxFull
  \/ CommitSourceWriteTriggersDisabled
  \/ \E s \in Slots : LeaseEvent(s)
  \/ \E s \in Slots : StartRunningEvent(s)
  \/ \E s \in Slots : WorkerCompleteOk(s)
  \/ \E s \in Slots : WorkerCompleteFail(s)
  \/ WorkerCrash
  \/ \E s \in Slots, ep \in 1..MaxEpoch : StaleWorkerLateResult(s, ep)
  \/ AdvanceClock
  \/ \E allow \in BOOLEAN : TakeSnapshot(allow)
  \/ RestoreSnapshot
  \/ ResetSession
  \/ Idle

Spec == Init /\ [][Next]_vars

(* Safety Invariants *)

ActiveEventsMatchCurrentEpoch ==
  /\ workerEpoch <= epoch
  /\ (stagedWrite /= "None" => bgEnabled = TRUE)
  /\ ((activeHttp > 0 \/ activeBlocking > 0) => workerEpoch = epoch)
  /\ \A s \in Slots :
       /\ (evState[s] = "None" => (evId[s] = 0 /\ evAttempts[s] = 0))
       /\ (evState[s] \in {"Pending", "Leased", "Running", "RetryWaiting"} =>
             (evEpoch[s] = epoch /\ evId[s] >= 1 /\ evId[s] < nextEvId))
       /\ (evState[s] = "Running" => (evAttempts[s] >= 1 /\ evAttempts[s] <= MaxAttempts))
       /\ (evState[s] = "DiscardedStaleEpoch" => evEpoch[s] < epoch)
       /\ (evState[s] = "Succeeded" => (evAttempts[s] >= 1 /\ evAttempts[s] <= MaxAttempts))
       /\ ((~evRetry[s] /\ evState[s] = "DeadLettered") => evAttempts[s] = 1)

QuiescencePredicateSound ==
  /\ (IsQuiescentAll => IsQuiescentRunnable)
  /\ (IsQuiescentRunnable <=>
        (stagedWrite = "None" /\ activeHttp = 0 /\ activeBlocking = 0 /\
         \A s \in Slots : evState[s] \notin {"Pending", "Leased", "Running"}))

SnapshotTakenOnlyWhenPermitted ==
  snapValid => (snapQuiescentAtCapture \/ snapAllowNonQuiescentUsed)

(* Temporal Property (`INV-EVENT-001` & Two-Phase Atomic Store/Outbox Coupling):
 * - `epoch` and `nextEvId` are monotonically non-decreasing across all steps.
 * - Within the same `epoch` while `bgEnabled /\ bgEnabled'`, `storeVer` increments if and only if a new `"Pending"`
 *   event is atomically published into `Slots` (never half-committed on stage or abort!).
 * - For the same event (`evId'[s] = evId[s]`), a terminal state NEVER regresses to any other state!
 * - When a slot is reused for a new event (`evId'[s] /= evId[s]`), the previous state was `"None"` or terminal,
 *   and `evId'[s] > evId[s]`. *)
StepMonotonic ==
  /\ epoch' >= epoch
  /\ nextEvId' >= nextEvId
  /\ ((epoch' = epoch /\ bgEnabled /\ bgEnabled') =>
        ((storeVer' = storeVer + 1) <=>
           (\E s \in Slots : evId'[s] > evId[s] /\ evState'[s] = "Pending")))
  /\ \A s \in Slots :
       IF evId'[s] = evId[s] THEN
         (evState[s] \in TerminalStates => evState'[s] = evState[s])
       ELSE
         /\ evState[s] \in ({"None"} \cup TerminalStates)
         /\ evId'[s] > evId[s]
         /\ evState'[s] = "Pending"

TerminalEventsNeverRegressAndEpochMonotonic == [][StepMonotonic]_vars
=============================================================================
