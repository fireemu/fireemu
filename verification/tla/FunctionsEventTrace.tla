------------------------- MODULE FunctionsEventTrace -------------------------
EXTENDS Naturals, Sequences
CONSTANT Mode
VARIABLES strict, second, remote, phase, queued, frames
vars == <<strict, second, remote, phase, queued, frames>>

Event == [id |-> "event", data |-> "object", trace |-> 0, parent |-> 0]
Enabled == strict /\ second /\ ~remote

Init ==
  /\ strict \in BOOLEAN /\ second \in BOOLEAN /\ remote \in BOOLEAN
  /\ phase = "ready" /\ queued = Event /\ frames = <<>>

\* Positive identifiers model successful fresh draws. The queued object is reused after a failed attempt.
Deliver ==
  /\ phase = "ready"
  /\ LET n == IF Mode = "reuse" THEN 1 ELSE Len(frames) + 1
         tagged == [queued EXCEPT !.trace = n, !.parent = n + 3]
         frame == IF Enabled \/ Mode = "leak" THEN tagged ELSE queued
     IN /\ frames' = Append(frames, frame)
        /\ queued' = IF Mode = "persist" THEN frame ELSE queued
  /\ phase' = "running"
  /\ UNCHANGED <<strict, second, remote>>

Complete ==
  /\ phase = "running"
  /\ phase' \in (IF Len(frames) < 3 THEN {"done", "ready"} ELSE {"done"})
  /\ UNCHANGED <<strict, second, remote, queued, frames>>

Next == Deliver \/ Complete \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

QueueUnchanged ==
  /\ queued = Event
  /\ \A i \in DOMAIN frames : frames[i].id = Event.id /\ frames[i].data = Event.data
TraceScope ==
  \A i \in DOMAIN frames :
    IF Enabled THEN frames[i].trace > 0 /\ frames[i].parent > 0 ELSE frames[i] = Event
TraceFresh ==
  Enabled => \A i, j \in DOMAIN frames : i < j =>
    (frames[i].trace # frames[j].trace /\ frames[i].parent # frames[j].parent)
=============================================================================
