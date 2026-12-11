---- MODULE AppCheckDebugManagement ----
EXTENDS Naturals, Sequences, FiniteSets

CONSTANT Fault
Apps == {1, 2}
Cap == 2
Ids == 1..5

VARIABLES nextId, attempts, rows, copied, snapNext, issued, reused
vars == <<nextId, attempts, rows, copied, snapNext, issued, reused>>

Init ==
    /\ nextId = 1
    /\ attempts = 0
    /\ rows = [app \in Apps |-> <<>>]
    /\ copied = rows
    /\ snapNext = nextId
    /\ issued = {}
    /\ reused = FALSE

Register(app) ==
    LET full == Len(rows[app]) = Cap
        id == IF Fault = "per_app" THEN Len(rows[app]) + 1 ELSE nextId
    IN /\ nextId \in Ids
       /\ attempts' = attempts + 1
       /\ nextId' = IF full /\ Fault = "no_full_reservation" THEN nextId ELSE nextId + 1
       /\ rows' = IF full THEN rows ELSE [rows EXCEPT ![app] = Append(@, id)]
       /\ issued' = IF full THEN issued ELSE issued \cup {id}
       /\ reused' = (reused \/ (~full /\ id \in issued))
       /\ UNCHANGED <<copied, snapNext>>

Delete(app) ==
    /\ Len(rows[app]) > 0
    /\ rows' = [rows EXCEPT ![app] = Tail(@)]
    /\ UNCHANGED <<nextId, attempts, copied, snapNext, issued, reused>>

Capture ==
    /\ copied' = rows
    /\ snapNext' = nextId
    /\ UNCHANGED <<nextId, attempts, rows, issued, reused>>

Restore ==
    /\ rows' = copied
    /\ nextId' = IF Fault = "rewind" THEN snapNext ELSE nextId
    /\ UNCHANGED <<attempts, copied, snapNext, issued, reused>>

Next ==
    \/ attempts < 5 /\ \E app \in Apps : Register(app)
    \/ \E app \in Apps : Delete(app)
    \/ Capture
    \/ Restore

CounterExact == nextId = attempts + 1
Capacity == \A app \in Apps : Len(rows[app]) <= Cap
NeverReuse == ~reused
Published == \A app \in Apps : \A i \in 1..Len(rows[app]) : rows[app][i] \in issued

====
