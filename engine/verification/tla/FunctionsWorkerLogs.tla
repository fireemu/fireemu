-------------------------- MODULE FunctionsWorkerLogs ---------------------------
EXTENDS Naturals, Sequences

CONSTANTS KeepPriorScope, PublishOnSpawn
VARIABLES runner, cursor, entries, candidate, staged

vars == <<runner, cursor, entries, candidate, staged>>
Capacity == 2
Init ==
    /\ runner = 1 /\ cursor = 0 /\ entries = <<>>
    /\ candidate = FALSE /\ staged = <<>>

RecordLine ==
    /\ ~candidate
    /\ cursor < 4
    /\ cursor' = cursor + 1
    /\ UNCHANGED <<runner, candidate, staged>>
    /\ LET record == [scope |-> runner, position |-> cursor] IN
       entries' = Append(IF Len(entries) = Capacity THEN Tail(entries) ELSE entries, record)

Spawn ==
    /\ ~candidate /\ runner < 3
    /\ candidate' = TRUE /\ staged' = <<>>
    /\ runner' = IF PublishOnSpawn THEN runner + 1 ELSE runner
    /\ UNCHANGED <<cursor, entries>>

RecordCandidate ==
    /\ candidate /\ Len(staged) < Capacity
    /\ staged' = Append(staged, [scope |-> runner + 1, position |-> Len(staged)])
    /\ UNCHANGED <<runner, cursor, entries, candidate>>

Reject ==
    /\ candidate
    /\ candidate' = FALSE /\ staged' = <<>>
    /\ UNCHANGED <<runner, cursor, entries>>

Accept ==
    /\ candidate /\ runner < 3
    /\ runner' = runner + 1
    /\ cursor' = Len(staged)
    /\ entries' = IF KeepPriorScope THEN entries ELSE staged
    /\ candidate' = FALSE /\ staged' = <<>>

BoundReached == runner = 3 /\ cursor = 4 /\ UNCHANGED vars
Spec == Init /\ [][RecordLine \/ Spawn \/ RecordCandidate \/ Reject \/ Accept \/ BoundReached]_vars
CurrentScope == \A i \in 1..Len(entries): entries[i].scope = runner
Bounded == Len(entries) <= Capacity /\ Len(entries) <= cursor
Contiguous == \A i \in 1..Len(entries): entries[i].position = cursor - Len(entries) + i - 1
=============================================================================
