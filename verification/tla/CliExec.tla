---- MODULE CliExec ----
VARIABLES phase, owner, child
Init == /\ phase = "wait" /\ owner = TRUE /\ child = FALSE
Next == \/ /\ phase = "wait" /\ phase' = "run" /\ child' = TRUE /\ UNCHANGED owner
        \/ /\ phase \in {"wait", "run"} /\ phase' = "stop" /\ child' = FALSE /\ UNCHANGED owner
        \/ /\ phase = "run" /\ phase' = "forward" /\ UNCHANGED <<child, owner>>
        \/ /\ phase = "forward" /\ phase' = "stop" /\ child' = FALSE /\ UNCHANGED owner
        \/ /\ phase = "stop" /\ phase' = "reap" /\ owner' = FALSE /\ UNCHANGED child
        \/ /\ phase = "reap" /\ phase' = "done" /\ UNCHANGED <<child, owner>>
        \/ /\ phase = "done" /\ UNCHANGED <<phase, child, owner>>
Safe == (child => owner) /\ (phase = "done" => ~owner /\ ~child)
====
