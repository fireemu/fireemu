---- MODULE DaemonHub ----
VARIABLES running, file, enabled, stage, target, trusted
vars == <<running, file, enabled, stage, target, trusted>>
Init == /\ running = TRUE /\ file \in {"own", "other", "none", "corrupt"} /\ enabled = TRUE
        /\ stage = "none" /\ target = "old" /\ trusted \in BOOLEAN
Serve == /\ running /\ UNCHANGED <<stage, target, trusted>>
         /\ \/ enabled' \in BOOLEAN /\ UNCHANGED <<running, file>>
            \/ file' = "other" /\ UNCHANGED <<running, enabled>>
            \/ file = "corrupt" /\ file' = "own" /\ UNCHANGED <<running, enabled>>
            \/ stage = "none" /\ running' = FALSE /\ file' = (IF file = "own" THEN "none" ELSE file) /\ UNCHANGED enabled
Publish == /\ running /\ UNCHANGED <<running, file, enabled>>
           /\ \/ trusted /\ stage = "none" /\ stage' = "writing" /\ UNCHANGED <<target, trusted>>
              \/ stage = "writing" /\ stage' = "complete" /\ UNCHANGED <<target, trusted>>
              \/ stage # "none" /\ stage' = "none" /\ UNCHANGED <<target, trusted>>
              \/ stage = "complete" /\ trusted /\ target = "old" /\ target' = "new" /\ stage' = "none" /\ UNCHANGED trusted
              \/ target' = "replacement" /\ UNCHANGED <<stage, trusted>>
              \/ trusted' = FALSE /\ UNCHANGED <<stage, target>>
Next == Serve \/ Publish \/ (~running /\ UNCHANGED vars)
Clean == ~running => file # "own" /\ stage = "none"
Preserve == [][file = "other" => file' = "other"]_vars
SafeExchange == [][(target # "new" /\ target' = "new") => (target = "old" /\ trusted /\ stage = "complete")]_vars
====
