-------------------------- MODULE FunctionsWorkerLogs ---------------------------
EXTENDS Naturals, Sequences

CONSTANT KeepPriorScope
VARIABLES runner, cursor, entries

vars == <<runner, cursor, entries>>
Capacity == 2
Init == runner = 1 /\ cursor = 0 /\ entries = <<>>

RecordLine ==
    /\ cursor < 4
    /\ cursor' = cursor + 1
    /\ UNCHANGED runner
    /\ LET record == [scope |-> runner, position |-> cursor] IN
       entries' = Append(IF Len(entries) = Capacity THEN Tail(entries) ELSE entries, record)

Restart ==
    /\ runner < 3
    /\ runner' = runner + 1
    /\ cursor' = 0
    /\ entries' = IF KeepPriorScope THEN entries ELSE <<>>

BoundReached == runner = 3 /\ cursor = 4 /\ UNCHANGED vars
Spec == Init /\ [][RecordLine \/ Restart \/ BoundReached]_vars
CurrentScope == \A i \in 1..Len(entries): entries[i].scope = runner
Bounded == Len(entries) <= Capacity /\ Len(entries) <= cursor
Contiguous == \A i \in 1..Len(entries): entries[i].position = cursor - Len(entries) + i - 1
=============================================================================
