---- MODULE WorkerFailure ----
CONSTANT Guard
VARIABLES phase, reason, serving
Init == phase = "running" /\ reason = "pending" /\ serving \in {FALSE, TRUE}
Next == \/ /\ phase = "running"
           /\ phase' = "exited"
           /\ reason' = IF Guard /\ ~serving THEN reason ELSE "generic"
           /\ UNCHANGED serving
        \/ /\ phase \in {"running", "exited"}
           /\ ~serving
           /\ phase' = "drained"
           /\ reason' = IF reason = "pending" THEN "detail" ELSE reason
           /\ UNCHANGED serving
        \/ /\ phase \in {"exited", "drained"}
           /\ phase' = "closed"
           /\ reason' = IF reason = "pending" THEN "generic" ELSE reason
           /\ UNCHANGED serving
        \/ /\ phase = "exited"
           /\ ~serving
           /\ phase' = "timed_out"
           /\ reason' = IF reason = "pending" THEN "generic" ELSE reason
           /\ UNCHANGED serving
        \/ /\ phase \in {"closed", "timed_out"}
           /\ UNCHANGED <<phase, reason, serving>>
DetailWins == phase = "drained" => reason = "detail"
NoDeadServing == (serving /\ phase = "exited") => reason # "pending"
====
