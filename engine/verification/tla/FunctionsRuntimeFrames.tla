------------------------ MODULE FunctionsRuntimeFrames ------------------------
EXTENDS Naturals, Sequences

(* Each positive write consumes a prefix. An enqueue during backpressure must keep exactly the remaining suffix. *)
CONSTANT Overwrite
VARIABLES queued, buffer, cursor, delivered
vars == <<queued, buffer, cursor, delivered>>

Frames == << <<2, 101, 102>>, <<1, 201>>, <<3, 301, 302, 303>> >>
Expected == Frames[1] \o Frames[2] \o Frames[3]
Pending == SubSeq(buffer, cursor + 1, Len(buffer))

Init == queued = 0 /\ buffer = <<>> /\ cursor = 0 /\ delivered = <<>>

Enqueue ==
  /\ queued < Len(Frames)
  /\ queued' = queued + 1
  /\ buffer' = (IF Overwrite /\ cursor > 0 THEN <<>> ELSE Pending) \o Frames[queued']
  /\ cursor' = 0
  /\ UNCHANGED delivered

Write ==
  /\ cursor < Len(buffer)
  /\ \E n \in 1..Len(Pending):
       /\ delivered' = delivered \o SubSeq(Pending, 1, n)
       /\ cursor' = cursor + n
  /\ UNCHANGED <<queued, buffer>>

Done == queued = Len(Frames) /\ cursor = Len(buffer) /\ UNCHANGED vars
Spec == Init /\ [][Enqueue \/ Write \/ Done]_vars
ExactPrefix ==
  /\ cursor <= Len(buffer)
  /\ delivered \o Pending = SubSeq(Expected, 1, <<0, 3, 5, 9>>[queued + 1])
==============================================================================
