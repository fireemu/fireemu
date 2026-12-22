---- MODULE HostingProxyFin ----
EXTENDS Naturals
VARIABLES stage, fin, closed
Init == stage = 0 /\ fin = FALSE /\ closed = FALSE
\* Header flush, body enqueue, then resume. Each flush may drain immediately.
Paused == stage < 2
Next == \/ /\ ~fin /\ fin' = TRUE /\ UNCHANGED <<stage, closed>>
        \/ /\ stage < 3 /\ ~closed /\ stage' = stage + 1
           /\ closed' = (fin /\ ~Paused) /\ UNCHANGED fin
        \/ /\ stage = 3 /\ closed' = fin /\ UNCHANGED <<stage, fin>>
Safety == closed => stage >= 2
====
