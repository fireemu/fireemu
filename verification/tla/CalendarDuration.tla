-------------------------- MODULE CalendarDuration --------------------------
EXTENDS Integers
VARIABLES now, rewinds, phase, target, allow, before, prior, valid
vars == <<now, rewinds, phase, target, allow, before, prior, valid>>
Times == 1..3
Init == /\ now = 2 /\ rewinds = 0 /\ phase = "ready"
        /\ target = now /\ before = now /\ prior = 0
        /\ allow = FALSE /\ valid = TRUE
Plan == /\ phase = "ready"
        /\ target' \in 0..4 /\ allow' \in BOOLEAN /\ valid' \in BOOLEAN
        /\ before' = now /\ prior' = rewinds /\ phase' = "trial"
        /\ UNCHANGED <<now, rewinds>>
Accept == valid /\ target \in Times /\ (target >= before \/ allow)
Publish == /\ phase = "trial" /\ phase' = "done"
           /\ now' = IF Accept THEN target ELSE now
           /\ rewinds' = IF Accept /\ target < now THEN rewinds + 1 ELSE rewinds
           /\ UNCHANGED <<target, before, prior, valid, allow>>
Continue == /\ phase = "done" /\ rewinds < 2 /\ phase' = "ready"
            /\ UNCHANGED <<now, rewinds, target, before, prior, valid, allow>>
Next == Plan \/ Publish \/ Continue \/ (phase = "done" /\ rewinds = 2 /\ UNCHANGED vars)
Safe == /\ now \in Times /\ rewinds \in 0..2
        /\ phase = "trial" => (now = before /\ rewinds = prior)
        /\ phase = "done" => /\ (~valid \/ target \notin Times \/ (~allow /\ target < before)) => now = before
                             /\ Accept => now = target
                             /\ (now < before) => (allow /\ valid)
                             /\ rewinds = prior + (IF now < before THEN 1 ELSE 0)
=============================================================================
