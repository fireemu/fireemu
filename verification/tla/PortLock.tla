---- MODULE PortLock ----
EXTENDS Naturals
VARIABLE depth
Clients == {1, 2}
Init == depth = [i \in Clients |-> 0]
Enter(i) == /\ depth[i] < 2
            /\ (depth[i] > 0 \/ (\A j \in Clients : depth[j] = 0))
            /\ depth' = [depth EXCEPT ![i] = @ + 1]
Leave(i) == /\ depth[i] > 0
            /\ depth' = [depth EXCEPT ![i] = @ - 1]
Next == \E i \in Clients : Enter(i) \/ Leave(i)
Exclusive == depth[1] = 0 \/ depth[2] = 0
Reentrant == \A i \in Clients : depth[i] = 1 => ENABLED Enter(i)
====
