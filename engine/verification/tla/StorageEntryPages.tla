-------------------------- MODULE StorageEntryPages --------------------------
EXTENDS Naturals, Sequences, FiniteSets
CONSTANT Early
VARIABLES names, cursor, seen
vars == <<names, cursor, seen>>
\* 1 and 2 fold to a shared prefix, 3 has an empty segment, 4 is a visible sibling.
Visible == {i \in names : i # 3 /\ (~Early \/ i # 1)}
Entries == {IF i <= 2 THEN 1 ELSE i : i \in Visible}
Expected == (IF names \cap {1,2} = {} THEN {} ELSE {1}) \cup (names \cap {4})
Pending == {i \in Entries : i > cursor}
Init == /\ names \in SUBSET (1..4) /\ cursor = 0 /\ seen = <<>>
Page == /\ Pending # {}
        /\ cursor' = CHOOSE i \in Pending : \A j \in Pending : i <= j
        /\ seen' = Append(seen, cursor')
        /\ UNCHANGED names
Done == /\ Pending = {} /\ UNCHANGED vars
Spec == Init /\ [][Page \/ Done]_vars
Correct == /\ {seen[i] : i \in 1..Len(seen)} = {j \in Expected : j <= cursor}
           /\ Len(seen) + Cardinality(Pending) = Cardinality(Expected)
           /\ \A i \in 1..(Len(seen)-1) : seen[i] < seen[i+1]
=============================================================================
