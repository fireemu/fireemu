---- MODULE DaemonHub ----
VARIABLES running, file, enabled
vars == <<running, file, enabled>>
Init == running = TRUE /\ file \in {"own", "other", "none"} /\ enabled = TRUE
Next == \/ running /\ enabled' \in BOOLEAN /\ UNCHANGED <<running, file>>
        \/ running /\ file' = "other" /\ UNCHANGED <<running, enabled>>
        \/ running /\ running' = FALSE /\ file' = (IF file = "own" THEN "none" ELSE file) /\ UNCHANGED enabled
        \/ ~running /\ UNCHANGED vars
Clean == ~running => file # "own"
Preserve == [][file = "other" => file' = "other"]_vars
====
