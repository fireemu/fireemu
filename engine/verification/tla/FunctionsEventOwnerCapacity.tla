-------------------- MODULE FunctionsEventOwnerCapacity --------------------
EXTENDS Naturals
CONSTANTS IgnoreLate, ChargeOther
VARIABLES late, same, other
vars == <<late, same, other>>
One(b) == IF b THEN 1 ELSE 0
Occupied == One(late) + One(same = "running") + One(other = "running")
Init == /\ late = TRUE
        /\ same = "pending"
        /\ other = "pending"
StartSame ==
  /\ same = "pending"
  /\ Occupied < 2
  /\ (~late \/ IgnoreLate)
  /\ same' = "running"
  /\ UNCHANGED <<late, other>>
StartOther ==
  /\ other = "pending"
  /\ Occupied < 2
  /\ (~late \/ ~ChargeOther)
  /\ other' = "running"
  /\ UNCHANGED <<late, same>>
Release ==
  /\ late
  /\ late' = FALSE
  /\ UNCHANGED <<same, other>>
FinishSame ==
  /\ same = "running"
  /\ same' = "done"
  /\ UNCHANGED <<late, other>>
FinishOther ==
  /\ other = "running"
  /\ other' = "done"
  /\ UNCHANGED <<late, same>>
Next == StartSame \/ StartOther \/ Release \/ FinishSame \/ FinishOther \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
LocalCapacity == ~(late /\ same = "running")
OtherUsesSpare == (other = "pending" /\ Occupied < 2) => ENABLED StartOther
GlobalCapacity == Occupied <= 2
=============================================================================
