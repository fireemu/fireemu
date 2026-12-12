------------------------ MODULE ListenCoalescing ------------------------
EXTENDS Naturals, Sequences

CONSTANTS Forget, Mix, Revive
VARIABLES latest, active, first, dirty, delivered, closed
vars == <<latest, active, first, dirty, delivered, closed>>
Init ==
  /\ latest = 0 /\ active = 0 /\ first = 0 /\ dirty = FALSE
  /\ delivered = <<>> /\ closed = FALSE

Commit ==
  /\ ~closed /\ latest < 4
  /\ latest' = latest + 1
  /\ active' = IF active = 0 \/ Mix THEN latest' ELSE active
  /\ first' = IF active = 0 THEN latest' ELSE first
  /\ dirty' = (active # 0 /\ ~Forget)
  /\ UNCHANGED <<delivered, closed>>

Drain ==
  /\ ~closed /\ active # 0
  /\ delivered' = Append(delivered, active)
  /\ active' = IF dirty THEN latest ELSE 0
  /\ first' = active'
  /\ dirty' = FALSE
  /\ UNCHANGED <<latest, closed>>

Close ==
  /\ ~closed /\ closed' = TRUE
  /\ active' = IF Revive /\ dirty THEN latest ELSE 0
  /\ first' = active' /\ dirty' = FALSE
  /\ UNCHANGED <<latest, delivered>>

Next == Commit \/ Drain \/ Close \/ (closed /\ UNCHANGED vars)
Snapshot == first = active
FinalValue == ~closed /\ latest > 0 /\ active = 0 =>
              Len(delivered) > 0 /\ delivered[Len(delivered)] = latest
Cancelled == closed => active = 0 /\ ~dirty
Ordered == \A i, j \in DOMAIN delivered : i < j => delivered[i] < delivered[j]
=========================================================================
