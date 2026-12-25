------------------------- MODULE FirestorePipelineSort -------------------------
EXTENDS Naturals, Sequences
CONSTANT Fault
VARIABLES left, right, result
vars == <<left, right, result>>
Init == /\ left \in 0..2 /\ right \in 0..2 /\ result = <<>>
Sort == /\ result = <<>>
        /\ result' = IF left < right \/ (left = right /\ ~Fault)
                       THEN <<1, 2>> ELSE <<2, 1>>
        /\ UNCHANGED <<left, right>>
Done == result # <<>> /\ UNCHANGED vars
Spec == Init /\ [][Sort \/ Done]_vars
Sorted == result = <<>> \/ IF result = <<1, 2>> THEN left <= right ELSE right <= left
Stable == result = <<>> \/ left # right \/ result = <<1, 2>>
=============================================================================
