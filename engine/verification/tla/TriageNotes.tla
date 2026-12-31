----------------------------- MODULE TriageNotes -----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Atomic, AtomicCount
VARIABLES counted, pending, done, noted, prints, snapshot, total
vars == <<counted, pending, done, noted, prints, snapshot, total>>
Worlds == {"root", "child1", "child2"}
Init == /\ snapshot = [w \in Worlds |-> 0]
        /\ counted = {} /\ pending = {} /\ done = {}
        /\ noted = FALSE /\ prints = 0 /\ total = 0
Read(w) == /\ ~AtomicCount /\ w \notin counted /\ snapshot[w] = 0
           /\ snapshot' = [snapshot EXCEPT ![w] = total + 1]
           /\ UNCHANGED <<counted, pending, done, noted, prints, total>>
Count(w) == /\ (AtomicCount \/ snapshot[w] > 0)
            /\ w \notin counted
            /\ counted' = counted \cup {w} /\ total' = IF AtomicCount THEN total + 1 ELSE snapshot[w]
            /\ UNCHANGED <<pending, done, noted, prints, snapshot>>
Claim(w) == /\ w \in counted \ (pending \cup done)
            /\ pending' = IF noted THEN pending ELSE pending \cup {w}
            /\ done' = IF noted THEN done \cup {w} ELSE done
            /\ noted' = (noted \/ Atomic)
            /\ UNCHANGED <<prints, counted, snapshot, total>>
Print(w) == /\ w \in pending /\ pending' = pending \ {w}
            /\ done' = done \cup {w} /\ prints' = prints + 1
            /\ noted' = TRUE /\ UNCHANGED <<counted, snapshot, total>>
Next == (\E w \in Worlds : Read(w) \/ Count(w) \/ Claim(w) \/ Print(w)) \/ (done = Worlds /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Rollup == total = Cardinality(counted)
Once == prints <= 1 /\ (done = Worlds => prints = 1)
=============================================================================
