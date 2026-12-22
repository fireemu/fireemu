------------------------- MODULE FunctionsRuntimeStream -------------------------
EXTENDS Naturals, FiniteSets

(* Read the fixed body "2\r\nab\r\n1\r\nc\r\n0\r\n\r\n" in any segmentation. Offsets are relative to the end of the HTTP head. *)
CONSTANT CommitPartial
VARIABLES wire, offset, decoded, seen, closed
vars == <<wire, offset, decoded, seen, closed>>

Payload == {4, 5, 11}
End == 18
Bytes(lo, hi) == Cardinality(Payload \cap ((lo + 1)..hi))
Boundary(n) == IF n >= 13 THEN 13 ELSE IF n >= 7 THEN 7 ELSE 0

Init ==
  /\ wire = 0
  /\ offset = 0
  /\ decoded = 0
  /\ seen = 0
  /\ closed = FALSE

Read(n) ==
  LET whole == Boundary(n)
      complete == decoded + Bytes(offset, whole)
      partial == Bytes(whole, n)
  IN /\ ~closed
     /\ wire < n
     /\ wire' = n
     /\ seen' = complete + partial
     /\ closed' = (n = End)
     /\ offset' = IF closed' THEN offset ELSE whole
     /\ decoded' = IF closed' THEN decoded ELSE complete + (IF CommitPartial THEN partial ELSE 0)

Next == (\E n \in 1..End : Read(n)) \/ (closed /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

ExactProgress ==
  /\ offset <= wire
  /\ offset \in {0, 7, 13}
  /\ decoded = Bytes(0, offset)
  /\ seen = Bytes(0, wire)
  /\ closed = (wire = End)
===============================================================================
