-------------------------- MODULE StorageMarkerPages --------------------------
EXTENDS Naturals, Sequences, FiniteSets
CONSTANTS N, RepeatPrefix
VARIABLES cursor, seen, prefixCount
vars == <<cursor, seen, prefixCount>>
Init == /\ cursor = 1 /\ seen = {} /\ prefixCount = 0
Next == /\ cursor <= N
        /\ seen' = seen \cup {cursor}
        /\ prefixCount' = prefixCount + IF cursor = 1 \/ RepeatPrefix THEN 1 ELSE 0
        /\ cursor' = cursor + 1
Done == /\ cursor = N + 1 /\ UNCHANGED vars
Spec == Init /\ [][Next \/ Done]_vars
TypeOK == /\ cursor \in 1..(N+1) /\ seen \subseteq 1..N /\ prefixCount \in 0..1
NoRepeat == /\ Cardinality(seen) = cursor - 1 /\ prefixCount = IF cursor = 1 THEN 0 ELSE 1
=============================================================================
