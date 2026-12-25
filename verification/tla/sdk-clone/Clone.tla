---- MODULE Clone ----
EXTENDS Naturals
CONSTANT Guard
VARIABLES value, deletes
Init == /\ value = [i \in 0..2 |-> 0]
        /\ deletes = [i \in 1..2 |-> 0]
Write(i) == /\ deletes[i] = 0
            /\ value' = [value EXCEPT ![i] = i]
            /\ UNCHANGED deletes
Close(i) == /\ deletes' = [deletes EXCEPT ![i] = IF Guard /\ @ > 0 THEN @ ELSE @ + 1]
            /\ UNCHANGED value
Next == \E i \in 1..2 : Write(i) \/ Close(i)
Isolated == value[0] = 0 /\ \A i \in 1..2 : value[i] \in {0,i} /\ deletes[i] <= 1
====
