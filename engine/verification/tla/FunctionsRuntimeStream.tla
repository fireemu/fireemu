------------------------- MODULE FunctionsRuntimeStream -------------------------
EXTENDS Naturals, FiniteSets

(* Read the fixed body "2\r\nab\r\n1\r\nc\r\n0\r\n\r\n" in any segmentation. Offsets are relative to the end of the HTTP head. *)
CONSTANTS CommitPartial, SendEarly, WrongEOF
VARIABLES wire, offset, decoded, seen, closed, sent, outcome
vars == <<wire, offset, decoded, seen, closed, sent, outcome>>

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
  /\ sent = FALSE
  /\ outcome = "pending"

Read(n) ==
  LET whole == Boundary(n)
      complete == decoded + Bytes(offset, whole)
      partial == Bytes(whole, n)
  IN /\ ~closed
     /\ wire < n
     /\ UNCHANGED outcome
     /\ wire' = n
     /\ sent' = (sent \/ SendEarly \/ whole > 0)
     /\ seen' = complete + partial
     /\ closed' = (n = End)
     /\ offset' = IF closed' THEN offset ELSE whole
     /\ decoded' = IF closed' THEN decoded ELSE complete + (IF CommitPartial THEN partial ELSE 0)

UpstreamEOF ==
  /\ ~closed
  /\ closed' = TRUE
  /\ outcome' = IF sent # WrongEOF THEN "close" ELSE "502-reuse"
  /\ UNCHANGED <<wire, offset, decoded, seen, sent>>

EOFResponse ==
  outcome # "pending" => outcome = (IF wire < 7 THEN "502-reuse" ELSE "close")

Next == UpstreamEOF \/ (\E n \in 1..End : Read(n)) \/ (closed /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

FirstChunk == sent = (wire >= 7)

ExactProgress ==
  /\ offset <= wire
  /\ offset \in {0, 7, 13}
  /\ decoded = Bytes(0, offset)
  /\ seen = Bytes(0, wire)
  /\ closed = (wire = End \/ outcome # "pending")
===============================================================================
