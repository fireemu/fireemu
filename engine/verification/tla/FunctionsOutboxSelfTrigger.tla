---- MODULE FunctionsOutboxSelfTrigger ----
EXTENDS Naturals
CONSTANTS Capacity, Reserve
VARIABLES pending, worker, remaining
vars == <<pending, worker, remaining>>

\* One worker, one write-back per original event. The generated events are terminal.
\* A running event holds its admission slot until the handler returns.
Init == /\ pending = Capacity /\ worker = "idle" /\ remaining = Capacity

Dispatch == /\ worker = "idle" /\ pending > 0
            /\ pending' = pending - 1
            /\ worker' = IF remaining > 0 THEN "writing" ELSE "returning"
            /\ UNCHANGED remaining

WriteBack == /\ worker = "writing"
             /\ pending + 1 < Capacity + Reserve
             /\ pending' = pending + 1
             /\ remaining' = remaining - 1
             /\ worker' = "returning"

Complete == /\ worker = "returning"
            /\ worker' = "idle"
            /\ UNCHANGED <<pending, remaining>>

Drained == pending = 0 /\ worker = "idle"
Work == Dispatch \/ WriteBack \/ Complete
Next == Work \/ (Drained /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Work)
NoDeadlock == Drained \/ ENABLED Work
CapacityBound == pending + (IF worker = "idle" THEN 0 ELSE 1) <= Capacity + Reserve
EventualDrain == <>Drained
====
