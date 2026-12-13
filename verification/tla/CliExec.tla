---- MODULE CliExec ----
VARIABLES phase, owner, child, signal, forced
vars == <<phase, owner, child, signal, forced>>
Init == /\ phase = "wait" /\ owner = TRUE /\ child = FALSE
        /\ signal = "none" /\ forced = FALSE

Graceful == \/ /\ phase = "wait" /\ phase' = "run" /\ child' = TRUE /\ UNCHANGED owner
            \/ /\ phase \in {"wait", "run", "forward"} /\ phase' = "stop" /\ child' = FALSE /\ UNCHANGED owner
            \/ /\ phase = "run" /\ phase' = "forward" /\ UNCHANGED <<child, owner>>
            \/ /\ phase = "stop" /\ phase' = "reap" /\ owner' = FALSE /\ UNCHANGED child
            \/ /\ phase = "reap" /\ phase' = "done" /\ UNCHANGED <<child, owner>>

First == /\ signal = "none" /\ signal' = "recent" /\ phase # "done"
         /\ phase' = CASE phase = "wait" -> "stop" [] phase = "run" -> "forward" [] OTHER -> phase
         /\ UNCHANGED <<child, owner, forced>>
WindowElapsed == /\ signal = "recent" /\ signal' = "elapsed" /\ phase # "done"
                 /\ UNCHANGED <<phase, child, owner, forced>>
Repeat == /\ signal = "elapsed" /\ phase \in {"forward", "stop", "reap"}
          /\ forced' = TRUE /\ phase' = "done" /\ child' = FALSE /\ owner' = FALSE
          /\ UNCHANGED signal
Next == \/ /\ Graceful /\ UNCHANGED <<signal, forced>>
        \/ First \/ WindowElapsed \/ Repeat
        \/ /\ phase = "done" \/ signal = "recent"
           /\ UNCHANGED vars
Safe == /\ (child => owner) /\ (phase = "done" => ~owner /\ ~child)
        /\ (forced => phase = "done" /\ signal = "elapsed")
        /\ (signal # "none" => phase \notin {"wait", "run"})
====
