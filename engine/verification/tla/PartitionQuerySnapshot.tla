-------------------------- MODULE PartitionQuerySnapshot --------------------------
EXTENDS Naturals

CONSTANTS BindCommit, ObserveRead
VARIABLES step, selector, commit, floor, token, resumed
vars == <<step, selector, commit, floor, token, resumed>>

Clock == 2
InitialCommit == 1

Init ==
  /\ step = 0
  /\ selector \in {"latest", "future"}
  /\ commit = InitialCommit
  /\ floor = 0
  /\ token = 0
  /\ resumed = 0

FirstPage ==
  /\ step = 0
  /\ token' = IF BindCommit THEN commit ELSE Clock
  /\ floor' = IF ObserveRead /\ selector = "latest" THEN Clock ELSE floor
  /\ step' = 1
  /\ UNCHANGED <<selector, commit, resumed>>

CommitAtSameInstant ==
  /\ step = 1
  /\ commit' = IF floor = Clock THEN Clock + 1 ELSE Clock
  /\ step' = 2
  /\ UNCHANGED <<selector, floor, token, resumed>>

Resume ==
  /\ step = 2
  /\ resumed' = IF commit <= token THEN commit ELSE InitialCommit
  /\ step' = 3
  /\ UNCHANGED <<selector, commit, floor, token>>

Done == step = 3 /\ UNCHANGED vars
Next == FirstPage \/ CommitAtSameInstant \/ Resume \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(FirstPage) /\ WF_vars(CommitAtSameInstant) /\ WF_vars(Resume)

StableContinuation == step = 3 => resumed = InitialCommit
ClockUnchanged == floor = 0 /\ (step >= 2 => commit = Clock)
Completes == <>(step = 3)
====================================================================================
