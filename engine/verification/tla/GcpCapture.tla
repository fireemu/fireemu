---- MODULE GcpCapture ----
EXTENDS Naturals
CONSTANT Reap
VARIABLES phase, ticks, child, loaded, partial, existing, publish
vars == <<phase, ticks, child, loaded, partial, existing, publish>>
Init == /\ phase = "poll" /\ ticks = 2 /\ child = TRUE /\ publish = FALSE
        /\ loaded \in BOOLEAN /\ partial \in BOOLEAN /\ existing \in BOOLEAN
Next == /\ UNCHANGED <<loaded, existing>>
        /\ \/ /\ phase = "poll" /\ ticks > 0
              /\ ticks' = ticks - 1 /\ phase' \in {"poll", "exit"}
              /\ UNCHANGED <<partial, child, publish>>
           \/ /\ phase = "poll" /\ ticks = 0
              /\ phase' = "exit" /\ partial' = TRUE
              /\ UNCHANGED <<ticks, child, publish>>
           \/ /\ phase = "exit" /\ phase' = "done" /\ child' = ~Reap
              /\ publish' = (loaded /\ ~(existing /\ partial))
              /\ UNCHANGED <<ticks, partial>>
           \/ /\ phase = "done" /\ UNCHANGED vars
Safe == /\ (phase = "done" => ~child)
        /\ (publish => (loaded /\ ~(partial /\ existing)))
====
