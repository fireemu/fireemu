---------------------- MODULE FirestoreZeroCountClock ----------------------
EXTENDS Naturals

CONSTANT LegacyZeroObservation

Modes == {"zeroLatest", "ordinaryLatest", "explain", "selected"}

VARIABLES mode, allowed, priorFloor, selectedObserves, readFloor, reply, commit, stage
vars == <<mode, allowed, priorFloor, selectedObserves, readFloor, reply, commit, stage>>

Init ==
  /\ mode \in Modes
  /\ allowed \in BOOLEAN
  /\ priorFloor \in BOOLEAN
  /\ selectedObserves \in BOOLEAN
  /\ readFloor = priorFloor
  /\ reply = "none"
  /\ commit = 0
  /\ stage = "beforeRead"

UsesExistingClock ==
  \/ mode \in {"ordinaryLatest", "explain"}
  \/ mode = "selected" /\ selectedObserves
  \/ mode = "zeroLatest" /\ LegacyZeroObservation

Read ==
  /\ stage = "beforeRead"
  /\ readFloor' = (readFloor \/ UsesExistingClock)
  /\ reply' = IF ~allowed THEN "denied" ELSE IF mode = "zeroLatest" THEN "epochMinusMicrosecond" ELSE "regular"
  /\ stage' = "beforeWrite"
  /\ UNCHANGED <<mode, allowed, priorFloor, selectedObserves, commit>>

Write ==
  /\ stage = "beforeWrite"
  \* Commit 0 is the frozen clock instant, and commit 1 is one microsecond later.
  /\ commit' = IF readFloor THEN 1 ELSE 0
  /\ stage' = "done"
  /\ UNCHANGED <<mode, allowed, priorFloor, selectedObserves, readFloor, reply>>

Done == stage = "done" /\ UNCHANGED vars
Next == Read \/ Write \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Read) /\ WF_vars(Write)

ZeroPreservesReadFloor ==
  mode = "zeroLatest" => readFloor = priorFloor

ZeroPreservesNextCommit ==
  mode = "zeroLatest" /\ stage = "done" => commit = (IF priorFloor THEN 1 ELSE 0)

OtherReadsKeepExistingFloor ==
  mode # "zeroLatest" /\ stage # "beforeRead" =>
    readFloor = (priorFloor \/ mode \in {"ordinaryLatest", "explain"} \/ selectedObserves)

DenialsRemainDenials ==
  stage # "beforeRead" /\ ~allowed => reply = "denied"

Completes == <>(stage = "done")
=============================================================================
