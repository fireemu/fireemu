-------------------- MODULE FirestoreOrdinaryCountClock --------------------
EXTENDS Naturals

CONSTANTS LegacyCountObservation, LegacyQueryObservation, LegacyCollectionIdsObservation

Kinds == {"count", "zeroCount", "restQuery", "collectionIds", "grpcQuery", "get", "explicit", "explain", "transaction", "sum"}

VARIABLES kind, allowed, initialCommit, initialFloor, floor, reply, commit1, commit2, seen, step
vars == <<kind, allowed, initialCommit, initialFloor, floor, reply, commit1, commit2, seen, step>>

\* Times are past (0), the frozen instant (1), and successive microseconds (2 and 3).
Frozen == 1

Init ==
  /\ kind \in Kinds
  /\ allowed \in BOOLEAN
  /\ initialCommit \in 0..1
  /\ initialFloor \in 0..1
  /\ floor = initialFloor
  /\ reply = "none"
  /\ commit1 = 0
  /\ commit2 = 0
  /\ seen = FALSE
  /\ step = 0

ObservesFloor ==
  \/ kind \in {"grpcQuery", "explain", "transaction", "sum"}
  \/ kind = "count" /\ LegacyCountObservation
  \/ kind = "restQuery" /\ LegacyQueryObservation
  \/ kind = "collectionIds" /\ LegacyCollectionIdsObservation

Read ==
  /\ step = 0
  /\ floor' = IF ObservesFloor THEN Frozen ELSE floor
  /\ reply' = IF ~allowed THEN "denied" ELSE IF kind = "zeroCount" THEN "preEpoch" ELSE "regular"
  /\ step' = 1
  /\ UNCHANGED <<kind, allowed, initialCommit, initialFloor, commit1, commit2, seen>>

FirstWrite ==
  /\ step = 1
  /\ commit1' = IF initialCommit = Frozen \/ floor = Frozen THEN Frozen + 1 ELSE Frozen
  /\ step' = 2
  /\ UNCHANGED <<kind, allowed, initialCommit, initialFloor, floor, reply, commit2, seen>>

SecondWrite ==
  /\ step = 2
  /\ commit2' = commit1 + 1
  /\ step' = 3
  /\ UNCHANGED <<kind, allowed, initialCommit, initialFloor, floor, reply, commit1, seen>>

Replay ==
  /\ step = 3
  /\ seen' = (commit1 <= Frozen)
  /\ step' = 4
  /\ UNCHANGED <<kind, allowed, initialCommit, initialFloor, floor, reply, commit1, commit2>>

Done == step = 4 /\ UNCHANGED vars
Next == Read \/ FirstWrite \/ SecondWrite \/ Replay \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Read) /\ WF_vars(FirstWrite) /\ WF_vars(SecondWrite) /\ WF_vars(Replay)

CountDoesNotAdvanceFloor ==
  kind = "count" => floor = initialFloor

QueryDoesNotAdvanceFloor ==
  kind = "restQuery" => floor = initialFloor

CollectionIdsDoesNotAdvanceFloor ==
  kind = "collectionIds" => floor = initialFloor

ExistingFloorPersists ==
  floor >= initialFloor

SnapshotShowsFirstWrite ==
  kind \in {"count", "restQuery", "collectionIds"} /\ step = 4 => seen = (initialCommit < Frozen /\ initialFloor < Frozen)

WritesAreOrdered ==
  step >= 3 => commit2 > commit1 /\ commit1 > initialCommit

OtherLatestReadsKeepFloor ==
  step >= 1 /\ kind \in {"grpcQuery", "explain", "transaction", "sum"} => floor = Frozen

AdmissionIsUnchanged ==
  step >= 1 /\ ~allowed => reply = "denied"

Completes == <>(step = 4)
==============================================================================
