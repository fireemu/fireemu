--------------------------- MODULE FirestoreCommitDepth ---------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES depths, phase, row, visible
vars == <<depths, phase, row, visible>>

Rows == 1..2
Limit == 20
ParseLimit == IF Fault = "generic" THEN 64 ELSE 6 + 3 * (Limit + 1)
Fits == \A i \in Rows : 6 + 3 * depths[i] <= ParseLimit
Valid == \A i \in Rows : depths[i] <= Limit

Init ==
  /\ depths \in [Rows -> {0, 19, 20, 21}]
  /\ phase = "parse"
  /\ row = 1
  /\ visible = {}

Parse ==
  /\ phase = "parse"
  /\ phase' = IF Fits THEN "validate" ELSE "reject"
  /\ UNCHANGED <<row, depths, visible>>

Validate ==
  /\ phase = "validate"
  /\ phase' = IF depths[row] > Limit THEN "reject"
              ELSE IF row = 2 THEN "publish" ELSE "validate"
  /\ visible' = IF Fault = "partial" /\ depths[row] <= Limit THEN visible \cup {row} ELSE visible
  /\ row' = row + 1
  /\ UNCHANGED depths

Publish ==
  /\ phase = "publish"
  /\ phase' = "done"
  /\ visible' = Rows
  /\ UNCHANGED <<depths, row>>

Ended == phase \in {"done", "reject"}
Move == Parse \/ Validate \/ Publish
Next == Move \/ (Ended /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Move)
AllOrNothing == visible = IF phase = "done" THEN Rows ELSE {}
Acceptance == Ended => ((phase = "done") <=> Valid)
Completes == <>Ended
=============================================================================
