-------------------------- MODULE CalendarDuration --------------------------
EXTENDS Integers
VARIABLES now, rewinds, phase, target, allow, before, prior, valid, forward, preview, exists
vars == <<now, rewinds, phase, target, allow, before, prior, valid, forward, preview, exists>>
Times == 1..3
Init == /\ now = 2 /\ rewinds = 0 /\ phase = "ready"
        /\ target = now /\ before = now /\ prior = 0
        /\ allow = FALSE /\ valid = TRUE /\ forward = FALSE /\ preview = FALSE /\ exists = TRUE
Plan == /\ phase = "ready"
        /\ target' \in 0..4 /\ allow' \in BOOLEAN /\ valid' \in BOOLEAN /\ forward' \in BOOLEAN /\ preview' \in BOOLEAN /\ exists' \in BOOLEAN
        /\ before' = now /\ prior' = rewinds /\ phase' = "trial"
        /\ UNCHANGED <<now, rewinds>>
Accept == valid /\ target \in Times /\ (target >= before \/ (allow /\ ~forward))
Commit == exists /\ Accept /\ ~preview
Publish == /\ phase = "trial" /\ phase' = "done"
           /\ now' = IF Commit THEN target ELSE now
           /\ rewinds' = IF Commit /\ target < now THEN rewinds + 1 ELSE rewinds
           /\ UNCHANGED <<target, before, prior, valid, forward, preview, exists, allow>>
Continue == /\ phase = "done" /\ rewinds < 2 /\ phase' = "ready"
            /\ UNCHANGED <<now, rewinds, target, before, prior, valid, forward, preview, exists, allow>>
Next == Plan \/ Publish \/ Continue \/ (phase = "done" /\ rewinds = 2 /\ UNCHANGED vars)
Safe == /\ now \in Times /\ rewinds \in 0..2
        /\ phase = "trial" => (now = before /\ rewinds = prior)
        /\ phase = "done" => /\ (~valid \/ target \notin Times \/ ((~allow \/ forward) /\ target < before)) => now = before
                             /\ Commit => now = target
                             /\ (preview \/ ~exists) => (now = before /\ rewinds = prior)
                             /\ (now < before) => (allow /\ valid /\ ~forward)
                             /\ rewinds = prior + (IF now < before THEN 1 ELSE 0)
=============================================================================
