---------------------------- MODULE ListenFilter ----------------------------
CONSTANT Fault
VARIABLES data, target, view, before, changes, exits, deletes
vars == <<data, target, view, before, changes, exits, deletes>>

Docs == {"a", "b"}
Values == {"absent", "missingField", "other", "same", "sameUpdated"}
Targets == {"equal", "closed"}
Matches(t, v) == t = "equal" /\ v \in {"same", "sameUpdated"}
Included(t, v) ==
    IF Fault = "widen" THEN t = "equal" /\ v # "absent" ELSE Matches(t, v)
Live(snapshot) == {d \in Docs : snapshot[d] # "absent"}

Init ==
    /\ data \in [Docs -> Values]
    /\ target = "closed"
    /\ view = {} /\ before = [d \in {} |-> data[d]] /\ changes = {} /\ exits = {} /\ deletes = {}

Snapshot(t, next) ==
    /\ target' = t /\ data' = next
    /\ before' = [d \in view |-> data[d]]
    /\ view' = {d \in Docs : Included(t, next[d])}
    /\ changes' = {d \in view' : d \notin view \/ data[d] # next[d]}
    /\ exits' = (view \ view') \cap Live(next)
    /\ deletes' = view \ Live(next)

Add == /\ target = "closed"
       /\ Snapshot("equal", data)
Write == \E d \in Docs, v \in Values : Snapshot(target, [data EXCEPT ![d] = v])
Remove ==
    /\ target = "equal"
    /\ target' = "closed" /\ UNCHANGED data
    /\ view' = {} /\ before' = [d \in {} |-> data[d]] /\ changes' = {} /\ exits' = {} /\ deletes' = {}

Next == Add \/ Write \/ Remove
Spec == Init /\ [][Next]_vars
Matching == target \in Targets /\ view = {d \in Docs : Matches(target, data[d])}
Delivery == /\ changes = {d \in view : IF d \in DOMAIN before THEN data[d] # before[d] ELSE TRUE}
            /\ exits \cup deletes = (DOMAIN before) \ view
            /\ exits \subseteq Live(data) /\ deletes \cap Live(data) = {}
            /\ (target = "closed" => changes \cup exits \cup deletes = {})
=============================================================================
