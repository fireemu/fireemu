----------------------------- MODULE GsonReader -----------------------------
EXTENDS Naturals, Sequences

\* At a value boundary the next input may be a scalar, a container or an absent array element. Suppress the bytes consumed by comments and extra whitespace, since they cost no output.
CONSTANT Fault
Limit == 7
VARIABLES phase, stack, pos, output, prior
vars == <<phase, stack, pos, output, prior>>
Frame(scope) == [kind |-> scope, started |-> FALSE]
Depth == Len(stack)
Top == stack[Depth]
Fresh == Depth > 1 /\ ~Top.started
Rank == 2 * (Limit - pos) + (IF Fresh THEN 1 ELSE 0)

Init ==
  /\ phase = "active"
  /\ stack = <<Frame("document")>>
  /\ pos = 0
  /\ output = 0
  /\ prior = 2 * Limit + 1

\* An object entry has a name and a colon. Count one input byte at maximal expansion for the name and include both quotes. A prior entry also needs a comma.
Value(token) ==
  LET comma == IF Top.started THEN 1 ELSE 0
      member == Top.kind = "object"
      opening == token \in {"array", "object"}
      implicit == token = "implicit"
      marked == [stack EXCEPT ![Depth].started = TRUE]
      cost == comma + (IF member THEN 2 ELSE 0)
      spelled == IF opening THEN 1 ELSE IF implicit THEN 4 ELSE IF Fault = "growth" THEN 12 ELSE 6
  IN /\ phase = "active"
     /\ pos + cost < Limit
     /\ implicit => Top.kind = "array"
     /\ stack' = IF opening THEN Append(marked, Frame(token)) ELSE IF implicit /\ Fault = "stall" THEN stack ELSE marked
     /\ pos' = pos + cost + (IF implicit THEN 0 ELSE 1)
     /\ output' = output + comma + (IF member THEN 9 ELSE 0) + spelled
     /\ phase' = IF Depth = 1 /\ ~opening THEN "done" ELSE "active"
     /\ prior' = Rank

Close ==
  /\ phase = "active" /\ Depth > 1 /\ pos < Limit
  /\ pos' = pos + 1 /\ output' = output + 1
  /\ stack' = SubSeq(stack, 1, Depth - 1)
  /\ phase' = IF Depth = 2 THEN "done" ELSE "active"
  /\ prior' = Rank

Empty ==
  /\ phase = "active" /\ Depth = 1
  /\ phase' = "done" /\ output' = 4
  /\ UNCHANGED <<stack, pos, prior>>

Reject ==
  /\ phase = "active"
  /\ phase' = "failed"
  /\ UNCHANGED <<stack, pos, output, prior>>

Next ==
  IF phase = "active" THEN Reject \/ Empty \/ Close \/ (\E token \in {"scalar", "implicit", "array", "object"} : Value(token))
  ELSE UNCHANGED vars

Progress == phase = "active" => Rank < prior
Capacity == output <= 6 * pos + 4 /\ (Fresh => output + 1 <= 6 * pos)
Frames ==
  /\ pos <= Limit /\ Depth >= 1 /\ Depth <= pos + 1
  /\ stack[1].kind = "document"
  /\ \A d \in 2..Depth : stack[d].kind \in {"array", "object"} /\ stack[d - 1].started
  /\ phase = "done" => Depth = 1

Spec == Init /\ [][Next]_vars
=============================================================================
