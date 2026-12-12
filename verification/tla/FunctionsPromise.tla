---- MODULE FunctionsPromise ----
EXTENDS Naturals
CONSTANT Leak
VARIABLES active, queued, repeat, ready
Init == /\ active = TRUE /\ queued = TRUE /\ repeat \in BOOLEAN /\ ready = 0
Fire == /\ active /\ queued /\ ready < 2 /\ ready' = ready + 1
        /\ queued' = repeat /\ UNCHANGED <<active, repeat>>
Consume == /\ active /\ ready > 0 /\ ready' = ready - 1
           /\ active' = repeat /\ UNCHANGED <<queued, repeat>>
Close == /\ active' = FALSE /\ ready' = 0 /\ queued' = (Leak /\ queued) /\ UNCHANGED repeat
Next == Fire \/ Consume \/ Close
Released == ~active => (~queued /\ ready = 0)
Waiting == (active /\ ready = 0) => queued
====
