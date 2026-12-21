--------------------------- MODULE FirestoreCommitDepth ---------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES depths, vectors, extra, phase, row, visible
vars == <<depths, vectors, extra, phase, row, visible>>

Rows == 1..2
Limit == 20
Depth(i) == 6 + 3 * depths[i] + (IF vectors[i] THEN 6 ELSE 0)
ParseLimit == IF Fault = "generic" THEN 64 ELSE IF Fault = "scalar" THEN 69 ELSE 6 + 3 * (Limit + 1 + 2)
Fits == \A i \in Rows : Depth(i) <= ParseLimit
Valid == \A i \in Rows : depths[i] <= Limit /\ ~extra[i]

Init ==
  /\ depths \in [Rows -> {0, 19, 20, 21}]
  /\ vectors \in [Rows -> BOOLEAN]
  /\ extra \in [Rows -> BOOLEAN]
  /\ phase = "parse"
  /\ row = 1
  /\ visible = {}

Parse ==
  /\ phase = "parse"
  /\ phase' = IF Fits THEN "validate" ELSE "reject"
  /\ UNCHANGED <<row, depths, vectors, extra, visible>>

Validate ==
  /\ phase = "validate"
  /\ phase' = IF depths[row] > Limit \/ (extra[row] /\ Fault # "keys") THEN "reject"
              ELSE IF row = 2 THEN "publish" ELSE "validate"
  /\ visible' = IF Fault = "partial" /\ depths[row] <= Limit THEN visible \cup {row} ELSE visible
  /\ row' = row + 1
  /\ UNCHANGED <<depths, vectors, extra>>

Publish ==
  /\ phase = "publish"
  /\ phase' = "done"
  /\ visible' = Rows
  /\ UNCHANGED <<depths, vectors, extra, row>>

Ended == phase \in {"done", "reject"}
Move == Parse \/ Validate \/ Publish
Next == Move \/ (Ended /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Move)
AllOrNothing == visible = IF phase = "done" THEN Rows ELSE {}
Acceptance == Ended => ((phase = "done") <=> Valid)
DiagnosticReachable == phase = "parse" => Fits
Completes == <>Ended
=============================================================================
