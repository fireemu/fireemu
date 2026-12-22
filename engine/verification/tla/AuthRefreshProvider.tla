---- MODULE AuthRefreshProvider ----
EXTENDS Naturals
CONSTANT Recompute
VARIABLES sessions, selected, provider
vars == <<sessions, selected, provider>>
Init == /\ sessions = {"password"}
        /\ selected = "password"
        /\ provider = "password"
Link == /\ sessions = {"password"}
        /\ sessions' = sessions \cup {"google.com"}
        /\ selected' = "google.com"
        /\ provider' = selected'
Refresh == /\ selected' \in sessions
           /\ provider' = IF Recompute THEN "password" ELSE selected'
           /\ UNCHANGED sessions
Spec == Init /\ [][Link \/ Refresh]_vars
Preserved == provider = selected
====
