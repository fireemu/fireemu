---- MODULE RtdbPreparation ----
VARIABLES kind, local, owner, valid, phase, published
inputs == <<kind, local, owner, valid>>
Allowed == kind = "import" \/ (local /\ owner)
Init == /\ kind \in {"rules", "import"}
        /\ local \in BOOLEAN /\ owner \in BOOLEAN /\ valid \in BOOLEAN
        /\ phase = "start" /\ published = FALSE
Next == /\ UNCHANGED inputs
        /\ CASE phase = "start" -> /\ phase' = IF Allowed THEN "prepare" ELSE "refused"
                                   /\ UNCHANGED published
             [] phase = "prepare" -> /\ phase' = IF valid THEN "install" ELSE "refused"
                                     /\ UNCHANGED published
             [] phase = "install" -> /\ phase' = "done" /\ published' = TRUE
             [] OTHER -> UNCHANGED <<phase, published>>
Safe == /\ (phase \in {"prepare", "install", "done"} => Allowed)
        /\ (phase \in {"install", "done"} => valid)
        /\ (published <=> phase = "done")
        /\ (phase = "refused" => ~(Allowed /\ valid))
====
