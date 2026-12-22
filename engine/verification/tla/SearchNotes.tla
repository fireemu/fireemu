----------------------------- MODULE SearchNotes -----------------------------
EXTENDS Naturals
VARIABLES info, pending, notes, event, loaded
vars == <<info, pending, notes, event, loaded>>
Init == /\ info \in BOOLEAN /\ pending = info /\ notes = 0
        /\ event = "startup" /\ loaded \in BOOLEAN
Next == /\ event' \in {"reload", "failure", "search"}
        /\ info' = info
        /\ IF event' = "reload" THEN loaded' \in BOOLEAN ELSE loaded' = loaded
        /\ IF event' = "search" /\ loaded /\ pending
           THEN /\ notes' = notes + 1 /\ pending' = FALSE
           ELSE UNCHANGED <<notes, pending>>
Spec == Init /\ [][Next]_vars
Once == notes + (IF pending THEN 1 ELSE 0) = (IF info THEN 1 ELSE 0)
Timing == [] [(notes' # notes <=> event' = "search" /\ loaded /\ info /\ notes = 0)]_vars
=============================================================================
