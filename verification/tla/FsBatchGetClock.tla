-------------------------- MODULE FsBatchGetClock --------------------------
EXTENDS Integers, Naturals
VARIABLES now, commit, reserved, read, phase
vars == <<now, commit, reserved, read, phase>>
Init == /\ now = 0 /\ commit = -1 /\ reserved = -1 /\ read = -1 /\ phase = "initial"
BatchGet == /\ phase = "initial" /\ read' = (IF commit > now THEN commit ELSE now)
  /\ phase' = "read" /\ UNCHANGED <<now, commit, reserved>>
Advance == /\ now < 2 /\ now' = now + 1 /\ UNCHANGED <<commit, reserved, read, phase>>
Write == /\ phase = "read" /\ commit' = (IF commit >= now THEN commit + 1 ELSE now)
  /\ phase' = "written" /\ UNCHANGED <<now, reserved, read>>
Next == BatchGet \/ Advance \/ Write \/ (phase = "written" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
NoReadReservation == reserved = -1
InitialWriteAtClock == (phase = "written" /\ now = 0) => commit = 0
ReadWasVisible == read >= -1 /\ (phase # "initial" => read >= 0)
=============================================================================
