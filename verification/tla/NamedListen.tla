-------------------------- MODULE NamedListen --------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES closed, generation, delivered, version, seen, replay, transactions, token
vars == <<closed, generation, delivered, version, seen, replay, transactions, token>>
Projects == {"owned", "sibling"}
Zeros == [p \in Projects |-> 0]

Init ==
    /\ closed = {}
    /\ generation = Zeros /\ delivered = Zeros /\ replay = {}
    /\ version = Zeros /\ seen = Zeros /\ token = Zeros
    /\ transactions = Projects

Replace(p) ==
    /\ closed = {} /\ generation[p] < 2
    /\ generation' = [generation EXCEPT ![p] = @ + 1]
    /\ \E v \in 0..1 : version' = [version EXCEPT ![p] = v]
    /\ replay' = replay \cup {p}
    /\ transactions' = IF Fault = "clear" THEN {} ELSE transactions \ {p}
    /\ UNCHANGED <<delivered, closed, seen, token>>

Drain(p) ==
    /\ closed = {} /\ p \in replay
    /\ delivered' = [delivered EXCEPT ![p] = generation[p]]
    /\ seen' = [seen EXCEPT ![p] = version[p]]
    /\ token' = IF Fault = "stale" THEN token ELSE [token EXCEPT ![p] = generation[p]]
    /\ replay' = replay \ {p}
    /\ UNCHANGED <<generation, closed, version, transactions>>

Default ==
    /\ closed = {} /\ closed' = Projects /\ replay' = {} /\ transactions' = {}
    /\ UNCHANGED <<generation, delivered, version, seen, token>>

Next == (\E p \in Projects : Replace(p) \/ Drain(p)) \/ Default \/ (closed = Projects /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ (\A p \in Projects : WF_vars(Drain(p)))
Isolation == transactions = {p \in Projects : p \notin closed /\ generation[p] = 0}
Pending == replay = {p \in Projects : p \notin closed /\ generation[p] # delivered[p]}
Resumable == \A p \in Projects \ (closed \cup replay) : token[p] = generation[p] /\ seen[p] = version[p]
EventuallyCurrent == \A p \in Projects : (p \in replay) ~> (p \notin replay)
=============================================================================
