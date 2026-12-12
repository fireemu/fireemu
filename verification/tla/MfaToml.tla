---------------------------- MODULE MfaToml ----------------------------
EXTENDS Naturals, Sequences
CONSTANT ReuseFirst
VARIABLES rows, expected, child
vars == <<rows, expected, child>>
Init == rows = <<>> /\ expected = <<>> /\ child = 0
AppendRow ==
    /\ Len(rows) < 3
    /\ rows' = Append(rows, 0)
    /\ expected' = Append(expected, 0)
    /\ child' = 0
OpenChild ==
    /\ Len(rows) > 0 /\ child = 0
    /\ expected[Len(rows)] = 0
    /\ child' = IF ReuseFirst THEN 1 ELSE Len(rows)
    /\ UNCHANGED <<rows, expected>>
Write ==
    /\ child > 0
    /\ \E v \in {1, 10} :
       /\ rows' = [rows EXCEPT ![child] = v]
       /\ expected' = [expected EXCEPT ![Len(rows)] = v]
    /\ child' = 0
Done == Len(rows) = 3 /\ child = 0 /\ expected[3] # 0 /\ UNCHANGED vars
Next == AppendRow \/ OpenChild \/ Write \/ Done
Spec == Init /\ [][Next]_vars
LatestRow == rows = expected
========================================================================
