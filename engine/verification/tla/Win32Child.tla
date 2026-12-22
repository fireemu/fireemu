---------------------------- MODULE Win32Child ----------------------------
EXTENDS TLC
VARIABLES stage, job, process, descendants
vars == <<stage, job, process, descendants>>
Init == /\ stage = "new" /\ job = FALSE /\ process = FALSE /\ descendants = FALSE
Start == /\ stage = "new" /\ stage' = "suspended" /\ job' = TRUE /\ process' = TRUE /\ descendants' = FALSE
Assign == /\ stage = "suspended" /\ stage' = "assigned" /\ UNCHANGED <<job, process, descendants>>
Resume == /\ stage = "assigned" /\ stage' = "running" /\ descendants' \in BOOLEAN /\ UNCHANGED <<job, process>>
Exit == /\ stage = "running" /\ stage' = "exited" /\ UNCHANGED <<job, process, descendants>>
Terminate == /\ stage = "running" /\ stage' = "exited" /\ descendants' = FALSE /\ UNCHANGED <<job, process>>
Release == /\ stage \in {"new", "suspended", "assigned", "exited"}
           /\ stage' = "closed" /\ job' = FALSE /\ process' = FALSE /\ descendants' = FALSE
Next == Start \/ Assign \/ Resume \/ Exit \/ Terminate \/ Release \/ (stage = "closed" /\ UNCHANGED vars)
Safe == /\ (descendants => job /\ stage \in {"running", "exited"})
        /\ (stage = "running" => job /\ process)
        /\ (stage = "closed" => ~job /\ ~process /\ ~descendants)
=============================================================================
