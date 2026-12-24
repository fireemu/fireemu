---- MODULE CliExec ----
CONSTANT Watchdog
VARIABLES phase, owner, child, signal, forced
vars == <<phase, owner, child, signal, forced>>
Init == /\ phase = "wait" /\ owner = TRUE /\ child = FALSE
        /\ signal = "none" /\ forced = FALSE

Graceful == \/ /\ phase = "wait" /\ phase' = "run" /\ child' = TRUE /\ UNCHANGED owner
            \/ /\ phase \in {"wait", "run", "forward"} /\ phase' = "stop" /\ child' = FALSE /\ UNCHANGED owner
            \/ /\ phase = "run" /\ phase' = "forward" /\ UNCHANGED <<child, owner>>
            \/ /\ phase = "stop" /\ phase' = "reap" /\ owner' = FALSE /\ UNCHANGED child
            \/ /\ phase = "reap" /\ phase' = "done" /\ UNCHANGED <<child, owner>>

First == /\ signal = "none" /\ signal' = "recent" /\ phase \notin {"done", "eof"}
         /\ phase' = CASE phase = "wait" -> "stop" [] phase = "run" -> "forward" [] OTHER -> phase
         /\ UNCHANGED <<child, owner, forced>>
WindowElapsed == /\ signal = "recent" /\ signal' = "elapsed" /\ phase \notin {"done", "eof"}
                 /\ UNCHANGED <<phase, child, owner, forced>>
Repeat == /\ signal = "elapsed" /\ phase \in {"forward", "stop", "reap"}
          /\ forced' = TRUE /\ phase' = "done" /\ child' = FALSE /\ owner' = FALSE
          /\ UNCHANGED signal
\* The command cannot pass its gate before the guard joins its group.
\* Losing the supervisor closes both owner pipes. Only the guard can
\* still signal a running command after that point.
ParentDeath == /\ phase \in {"wait", "run", "forward"}
               /\ phase' = "eof" /\ owner' = FALSE
               /\ UNCHANGED <<signal, forced, child>>
Drain == /\ phase = "eof" /\ phase' = "done"
         /\ child' = (child /\ ~Watchdog)
         /\ UNCHANGED <<signal, forced, owner>>
Next == \/ /\ Graceful /\ UNCHANGED <<signal, forced>>
        \/ First \/ WindowElapsed \/ Repeat \/ ParentDeath \/ Drain
        \/ /\ phase = "done" \/ (signal = "recent" /\ phase # "eof")
           /\ UNCHANGED vars
Safe == /\ (child => owner \/ phase = "eof") /\ (phase = "done" => ~owner /\ ~child)
        /\ (forced => phase = "done" /\ signal = "elapsed")
        /\ (signal # "none" => phase \notin {"wait", "run"})
====
