---- MODULE CliSeed ----
VARIABLES phase, seeded, published, requested
vars == <<phase, seeded, published, requested>>
Init == /\ phase = "start" /\ seeded = FALSE /\ published = FALSE /\ requested \in BOOLEAN
Next == /\ UNCHANGED requested
        /\ \/ /\ phase = "start" /\ phase' = "seed" /\ UNCHANGED <<seeded, published>>
           \/ /\ phase = "seed" /\ phase' = "publish" /\ seeded' = TRUE /\ UNCHANGED published
           \/ /\ phase = "publish" /\ phase' = "run" /\ published' = requested /\ UNCHANGED seeded
           \/ /\ phase' = "done" /\ published' = FALSE /\ UNCHANGED seeded
Safe == /\ (phase = "run" => seeded /\ published = requested)
        /\ (published => seeded /\ requested /\ phase = "run")
        /\ (phase = "done" => ~published)
====
