----------------------- MODULE FirestorePipelineBatch -----------------------
EXTENDS Naturals, Sequences
CONSTANT Fault
VARIABLES input, position, used, held, sizes, counts
vars == <<input, position, used, held, sizes, counts>>
Init == /\ input \in UNION { [1..n -> 1..4] : n \in 0..3 }
        /\ position = 1 /\ used = 0 /\ held = 0 /\ sizes = <<>> /\ counts = <<>>
Next == /\ position <= Len(input)
        /\ LET cut == held > 0 /\ used + input[position] > 3 /\ ~Fault IN
           /\ used' = IF cut THEN input[position] ELSE used + input[position]
           /\ held' = IF cut THEN 1 ELSE held + 1
           /\ sizes' = IF cut THEN Append(sizes, used) ELSE sizes
           /\ counts' = IF cut THEN Append(counts, held) ELSE counts
        /\ position' = position + 1
        /\ UNCHANGED input
Done == position > Len(input) /\ UNCHANGED vars
Spec == Init /\ [][Next \/ Done]_vars
Bound == /\ (used <= 3 \/ held = 1)
         /\ \A i \in 1..Len(sizes): sizes[i] <= 3 \/ counts[i] = 1
=============================================================================
