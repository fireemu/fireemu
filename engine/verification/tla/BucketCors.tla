-------------------------- MODULE BucketCors --------------------------
EXTENDS Naturals
CONSTANT RestorePolicy
VARIABLES store, saved, effective
vars == <<store, saved, effective>>
Buckets == {1, 2}
Static == [b \in Buckets |-> IF b = 1 THEN "first" ELSE "second"]
Default == [b \in Buckets |-> "inherit"]
Read(s) == [b \in Buckets |-> IF s[b] = "inherit" THEN Static[b] ELSE s[b]]
Init == /\ store = Default /\ saved = Default /\ effective = Static
Update == \E b \in Buckets, v \in {"clear", "allow"} :
            /\ store' = [store EXCEPT ![b] = v]
            /\ effective' = [effective EXCEPT ![b] = v]
            /\ UNCHANGED saved
Snapshot == /\ saved' = store /\ UNCHANGED <<store, effective>>
Restore == /\ store' = saved /\ UNCHANGED saved
           /\ effective' = IF RestorePolicy THEN Read(saved) ELSE effective
Reset == /\ store' = Default /\ effective' = Static /\ UNCHANGED saved
Next == Update \/ Snapshot \/ Restore \/ Reset
Spec == Init /\ [][Next]_vars
Consistent == effective = Read(store)
=======================================================================
