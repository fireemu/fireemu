-------------------- MODULE PictReceiptPublication --------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Workers, Keys
VARIABLES current, jobs, receipts, proven, lastHit

vars == <<current, jobs, receipts, proven, lastHit>>

Empty == [key |-> 0, phase |-> "idle"]
Init ==
    /\ current \in Keys
    /\ jobs = [w \in Workers |-> Empty]
    /\ receipts = {}
    /\ proven = {}
    /\ lastHit = {}

Change ==
    /\ current' \in Keys
    /\ lastHit' = {}
    /\ UNCHANGED <<jobs, receipts, proven>>

Start(w) ==
    /\ jobs[w] = Empty
    /\ jobs' = [jobs EXCEPT ![w] = [key |-> current, phase |-> "running"]]
    /\ UNCHANGED <<current, receipts, proven, lastHit>>

Verify(w) ==
    /\ jobs[w].phase = "running"
    /\ jobs[w].key = current
    /\ jobs' = [jobs EXCEPT ![w].phase = "passed"]
    /\ proven' = proven \cup {current}
    /\ UNCHANGED <<current, receipts, lastHit>>

Abort(w) ==
    /\ jobs[w] # Empty
    /\ jobs' = [jobs EXCEPT ![w] = Empty]
    /\ UNCHANGED <<current, receipts, proven, lastHit>>

Publish(w) ==
    /\ jobs[w].phase = "passed"
    /\ jobs[w].key = current
    /\ receipts' = receipts \cup {jobs[w].key}
    /\ jobs' = [jobs EXCEPT ![w] = Empty]
    /\ UNCHANGED <<current, proven, lastHit>>

LoseReceipt ==
    /\ \E k \in receipts : receipts' = receipts \ {k}
    /\ UNCHANGED <<current, jobs, proven, lastHit>>

Hit ==
    /\ current \in receipts
    /\ lastHit' = {current}
    /\ UNCHANGED <<current, jobs, receipts, proven>>

Next ==
    \/ Change
    \/ LoseReceipt
    \/ Hit
    \/ \E w \in Workers : Start(w) \/ Verify(w) \/ Abort(w) \/ Publish(w)

Safe == /\ receipts \subseteq proven
        /\ lastHit \subseteq {current} \cap proven

Spec == Init /\ [][Next]_vars
=====================================================================
