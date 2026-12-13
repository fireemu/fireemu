-------------------- MODULE FirestorePipelineStream --------------------
EXTENDS Naturals
CONSTANT Early
VARIABLES fresh, auto, phase, active, announcements, frames
vars == <<fresh, auto, phase, active, announcements, frames>>
Init == /\ fresh \in BOOLEAN /\ auto \in BOOLEAN /\ phase = "pending"
        /\ active = ~auto /\ announcements = 0 /\ frames = 0
Pull == /\ phase # "closed" /\ frames < 2
        /\ frames' = frames + 1 /\ phase' = "polled"
        /\ announcements' = IF frames = 0 /\ fresh /\ ~auto THEN 1 ELSE announcements
        /\ UNCHANGED <<fresh, auto, active>>
Drop == /\ phase # "closed" /\ phase' = "closed"
        /\ active' = (active /\ (~fresh \/ frames > 0 \/ Early))
        /\ UNCHANGED <<fresh, auto, announcements, frames>>
Next == Pull \/ Drop \/ (phase = "closed" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Ownership == /\ announcements = (IF fresh /\ ~auto /\ frames > 0 THEN 1 ELSE 0)
             /\ (phase = "closed" => active = (~auto /\ (~fresh \/ frames > 0)))
             /\ (phase # "closed" => active = ~auto)
========================================================================
