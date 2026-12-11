----------------------- MODULE FirestorePipelineLimit -----------------------
EXTENDS Naturals, Sequences, FiniteSets
CONSTANT Fault
VARIABLES input, output, position, limit
vars == <<input, output, position, limit>>
Init == /\ input \in UNION { [1..n -> {1, 2, 3}] : n \in 0..3 }
        /\ output = <<>> /\ position = 1 /\ limit \in 0..2
Next == /\ position <= Len(input)
        /\ output' = IF Len(output) < limit \/ Fault THEN Append(output, input[position]) ELSE output
        /\ position' = position + 1
        /\ UNCHANGED <<input, limit>>
Done == position > Len(input) /\ UNCHANGED vars
Spec == Init /\ [][Next \/ Done]_vars
Prefix == output = SubSeq(input, 1, Len(output))
Bound == Len(output) <= limit
=============================================================================
