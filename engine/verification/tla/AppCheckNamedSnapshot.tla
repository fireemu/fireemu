------------------------- MODULE AppCheckNamedSnapshot -------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES captured, before, allowed, treesOK, scoped, foreign, epoch, tree, phase
vars == <<captured, before, allowed, treesOK, scoped, foreign, epoch, tree, phase>>

Init ==
  /\ captured \in 0..2
  /\ before \in 0..2
  /\ allowed \in BOOLEAN
  /\ treesOK \in BOOLEAN
  /\ scoped = before
  /\ foreign = 3
  /\ epoch = 0
  /\ tree = "live"
  /\ phase = "start"

Prepare ==
  /\ phase = "start"
  /\ phase' = IF allowed THEN "staged" ELSE "failed"
  /\ scoped' = IF Fault = "early" THEN captured ELSE scoped
  /\ UNCHANGED <<captured, before, allowed, treesOK, foreign, epoch, tree>>

Commit ==
  /\ phase = "staged"
  /\ phase' = IF treesOK THEN "committed" ELSE "failed"
  /\ scoped' = IF treesOK THEN captured ELSE scoped
  /\ foreign' = IF treesOK /\ Fault = "foreign" THEN captured ELSE foreign
  /\ epoch' = IF treesOK THEN 1 ELSE 0
  /\ tree' = IF treesOK THEN "captured" ELSE tree
  /\ UNCHANGED <<captured, before, allowed, treesOK>>

Done == phase \in {"committed", "failed"} /\ UNCHANGED vars
Next == Prepare \/ Commit \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Prepare) /\ WF_vars(Commit)

AtomicPublication ==
  IF phase = "committed"
  THEN scoped = captured /\ tree = "captured" /\ epoch = 1
  ELSE scoped = before /\ tree = "live" /\ epoch = 0

OtherScopeUnchanged == foreign = 3
Completes == <>(phase \in {"committed", "failed"})
=============================================================================
