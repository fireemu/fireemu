---- MODULE RtdbCoverage ----
EXTENDS Naturals
VARIABLES source, hits, history
Namespaces == {1,2}
Init == /\ source = [i \in Namespaces |-> 0]
        /\ hits = [i \in Namespaces |-> 0]
        /\ history = [i \in Namespaces |-> {}]
Next == \E i \in Namespaces, s \in 0..2 :
    \/ /\ s # 0
       /\ source' = [source EXCEPT ![i] = s]
       /\ hits' = [hits EXCEPT ![i] = IF source[i] = s THEN @ ELSE 0]
       /\ history' = [history EXCEPT ![i] = {x \in @ : x = s}]
    \/ /\ source[i] # 0
       /\ hits' = [hits EXCEPT ![i] = IF @ < 2 THEN @ + 1 ELSE @]
       /\ history' = [history EXCEPT ![i] = @ \cup {source[i]}]
       /\ UNCHANGED source
    \/ UNCHANGED <<source,hits,history>>
Scoped == \A i \in Namespaces : history[i] = (IF hits[i] = 0 THEN {} ELSE {source[i]})
====
