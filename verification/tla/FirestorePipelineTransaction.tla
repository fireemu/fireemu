-------------------- MODULE FirestorePipelineTransaction --------------------
EXTENDS Naturals
CONSTANT Leak
VARIABLES phase, fresh, auto, active, token, pinned, now, answer
vars == <<phase, fresh, auto, active, token, pinned, now, answer>>

Init == /\ phase = "validate"
        /\ fresh \in BOOLEAN /\ auto \in BOOLEAN
        /\ active = ~fresh /\ token = FALSE
        /\ now = 1 /\ pinned \in 0..1 /\ answer = 2
Validate == /\ phase = "validate" /\ phase' \in {"read", "refused"}
            /\ UNCHANGED <<fresh, auto, active, token, pinned, now, answer>>
Read == /\ phase = "read" /\ phase' = "evaluate" /\ active' = TRUE
        /\ UNCHANGED <<fresh, auto, token, pinned, now, answer>>
Write == /\ phase = "evaluate" /\ now = 1 /\ now' = 2
         /\ UNCHANGED <<phase, fresh, auto, active, token, pinned, answer>>
Fail == /\ phase \in {"evaluate", "commit"} /\ phase' = "failed"
        /\ active' = (~fresh \/ Leak)
        /\ UNCHANGED <<fresh, auto, token, pinned, now, answer>>
Evaluate == /\ phase = "evaluate" /\ phase' = IF auto THEN "commit" ELSE "sent"
            /\ token' = (fresh /\ ~auto) /\ answer' = pinned
            /\ UNCHANGED <<fresh, auto, active, pinned, now>>
Commit == /\ phase = "commit" /\ phase' = "sent" /\ active' = FALSE
          /\ UNCHANGED <<fresh, auto, token, pinned, now, answer>>
Rollback == /\ phase = "sent" /\ active /\ phase' = "closed" /\ active' = FALSE /\ token' = FALSE
            /\ UNCHANGED <<fresh, auto, pinned, now, answer>>
Done == /\ phase \in {"sent", "closed", "refused", "failed"} /\ UNCHANGED vars
Next == Validate \/ Read \/ Write \/ Fail \/ Evaluate \/ Commit \/ Rollback \/ Done
Spec == Init /\ [][Next]_vars
Ownership == /\ (phase \in {"refused", "failed"} => (active = ~fresh /\ ~token))
             /\ (phase = "sent" => (active = ~auto /\ token = (fresh /\ ~auto) /\ answer = pinned))
             /\ (phase = "closed" => (~active /\ ~token))
=============================================================================
