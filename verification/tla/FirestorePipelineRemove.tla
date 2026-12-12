-------------------- MODULE FirestorePipelineRemove --------------------
EXTENDS Naturals, Sequences
CONSTANT DelayThroughSort
VARIABLES eager, deferred, pending, depth, sorted
vars == <<eager, deferred, pending, depth, sorted>>
Fields == {"name", "value"}
Source == <<[id |-> 2, fields |-> Fields], [id |-> 1, fields |-> Fields]>>
Drop(rows, keys) == [i \in 1..Len(rows) |-> [rows[i] EXCEPT !.fields = @ \ keys]]
Order(rows, key) == IF Len(rows) = 2 /\ key \in rows[1].fields /\ rows[1].id > rows[2].id
                    THEN <<rows[2], rows[1]>> ELSE rows
Init == /\ eager = Source /\ deferred = Source /\ pending = {} /\ depth = 0 /\ sorted = FALSE
Remove == /\ \E k \in Fields : /\ eager' = Drop(eager, {k})
                              /\ pending' = pending \cup {k}
          /\ UNCHANGED <<deferred, sorted>>
MinIndex(a, b) == IF a < b THEN a ELSE b
Window == /\ \E indexes \in {<<1, 1>>, <<2, 2>>, <<2, 1>>} :
               /\ eager' = SubSeq(eager, indexes[1], MinIndex(indexes[2], Len(eager)))
               /\ deferred' = SubSeq(deferred, indexes[1], MinIndex(indexes[2], Len(deferred)))
          /\ UNCHANGED <<pending, sorted>>
Sort == /\ ~sorted
        /\ \E k \in Fields :
             /\ eager' = Order(eager, k)
             /\ deferred' = IF DelayThroughSort THEN Order(deferred, k) ELSE Order(Drop(deferred, pending), k)
        /\ pending' = IF DelayThroughSort THEN pending ELSE {}
        /\ sorted' = TRUE
Step == depth < 3 /\ depth' = depth + 1 /\ (Remove \/ Window \/ Sort)
Done == depth = 3 /\ UNCHANGED vars
Spec == Init /\ [][Step \/ Done]_vars
Equivalent == eager = Drop(deferred, pending)
========================================================================
