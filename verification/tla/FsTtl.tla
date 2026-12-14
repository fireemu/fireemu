---- MODULE FsTtl ----
EXTENDS FiniteSets, Naturals
VARIABLES policies, docs, deleted
Groups == {"a","b","c"}
Protected == {"future","equal","text","otherProject"}
Init == /\ policies = {}
        /\ docs = Groups \cup Protected
        /\ deleted = {}
Next == \/ /\ \E g \in Groups : policies' = policies \ {g} \/ (Cardinality(policies) < 2 /\ policies' = policies \cup {g})
           /\ UNCHANGED <<docs,deleted>>
        \/ /\ docs' = docs \ policies
           /\ deleted' = deleted \cup (docs \cap policies)
           /\ UNCHANGED policies
Safe == /\ Cardinality(policies) <= 2
        /\ Protected \subseteq docs
        /\ docs \cap deleted = {}
        /\ docs \cup deleted = Groups \cup Protected
====
