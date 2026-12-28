------------------------- MODULE FsAssertionIsolation -------------------------
EXTENDS Naturals, FiniteSets

CONSTANT SharedBypass
Ports == {"main", "assertion", "worker"}
Requests == {"query", "write", "transaction", "explain"}
VARIABLES active, shared, recorded, refused, served
vars == <<active, shared, recorded, refused, served>>

Init == /\ active = [p \in Ports |-> "idle"]
        /\ shared = FALSE
        /\ recorded = {}
        /\ refused = {}
        /\ served = {}

\* A request may start on any listener while other requests are in flight.
Begin(p, r) ==
    /\ active[p] = "idle"
    /\ active' = [active EXCEPT ![p] = r]
    /\ shared' = IF SharedBypass THEN p = "assertion" ELSE shared
    /\ UNCHANGED <<recorded, refused, served>>

\* Each query needs a missing composite index under strict/refuse. Keep a record
\* of the observed decisions, including decisions from earlier dispatches.
Finish(p) ==
    LET r == active[p]
        bypass == IF SharedBypass THEN shared ELSE p = "assertion"
        missing == r = "query" /\ ~bypass
        reject == missing \/ (p = "assertion" /\ r # "query")
    IN /\ r # "idle"
       /\ active' = [active EXCEPT ![p] = "idle"]
       /\ recorded' = IF missing THEN recorded \cup {p} ELSE recorded
       /\ refused' = IF reject THEN refused \cup {<<p,r>>} ELSE refused
       /\ served' = IF reject THEN served ELSE served \cup {<<p,r>>}
       /\ UNCHANGED shared

Next == \E p \in Ports : (\E r \in Requests : Begin(p,r)) \/ Finish(p)
Spec == Init /\ [][Next]_vars
Isolation ==
    /\ recorded \subseteq {"main","worker"}
    /\ \A p \in Ports : (p \in recorded) <=> (<<p,"query">> \in refused)
    /\ \A p \in {"main","worker"} : <<p,"query">> \notin served
    /\ << "assertion", "query" >> \notin refused
    /\ \A r \in Requests \ {"query"} : <<"assertion",r>> \notin served
=============================================================================
