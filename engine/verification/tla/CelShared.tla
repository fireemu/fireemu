---- MODULE CelShared ----
EXTENDS Naturals, FiniteSets
CONSTANTS SkipRetain, ShareCounts
VARIABLES owners, refs, counts, expected, cloned
vars == <<owners, refs, counts, expected, cloned>>
Init == /\ owners = {1} /\ refs = 1 /\ cloned = FALSE
        /\ counts = [i \in 1..2 |-> 0] /\ expected = counts

Clone == /\ ~cloned /\ 1 \in owners
         /\ owners' = {1, 2} /\ cloned' = TRUE
         /\ refs' = IF SkipRetain THEN refs ELSE refs + 1
         /\ UNCHANGED <<counts, expected>>

Observe(i, n) ==
    /\ counts' = IF ShareCounts THEN [j \in 1..2 |-> n] ELSE [counts EXCEPT ![i] = n]
    /\ expected' = [expected EXCEPT ![i] = n]
    /\ UNCHANGED <<owners, refs, cloned>>

Drop(i) == /\ owners' = owners \ {i} /\ refs' = refs - 1
           /\ UNCHANGED <<counts, expected, cloned>>

Done == owners = {} /\ UNCHANGED vars

Next == Done \/ Clone \/ (\E i \in owners : Drop(i) \/ Observe(i, 0)
                                    \/ (expected[i] < 2 /\ Observe(i, expected[i] + 1)))
Lifetime == refs = Cardinality(owners)
Isolated == \A i \in owners : counts[i] = expected[i]
====
