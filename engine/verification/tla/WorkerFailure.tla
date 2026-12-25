---- MODULE WorkerFailure ----
CONSTANT Guard
VARIABLES phase, reason
Init == phase = "running" /\ reason = "pending"
Next == \/ /\ phase = "running"
           /\ phase' = "exited"
           /\ reason' = IF Guard THEN reason ELSE "generic"
        \/ /\ phase \in {"running", "exited"}
           /\ phase' = "drained"
           /\ reason' = IF reason = "pending" THEN "detail" ELSE reason
        \/ /\ phase \in {"exited", "drained"}
           /\ phase' = "closed"
           /\ reason' = IF reason = "pending" THEN "generic" ELSE reason
        \/ /\ phase = "closed"
           /\ UNCHANGED <<phase, reason>>
DetailWins == phase = "drained" => reason = "detail"
====
