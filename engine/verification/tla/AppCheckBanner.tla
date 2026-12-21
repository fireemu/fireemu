---- MODULE AppCheckBanner ----
VARIABLES implicit, phase, key, snapshot, display
vars == <<implicit, phase, key, snapshot, display>>
Init == /\ implicit \in BOOLEAN
        /\ phase = "init"
        /\ key = "empty" /\ snapshot = "none" /\ display = "none"
Start == /\ phase = "init"
         /\ key' = IF implicit THEN "pending" ELSE "ready"
         /\ phase' = "blocking"
         /\ UNCHANGED <<implicit, snapshot, display>>
Warm == /\ key = "pending"
        /\ key' = "ready"
        /\ UNCHANGED <<implicit, phase, snapshot, display>>
Signed == /\ phase = "blocking"
          /\ phase' = "publish"
          /\ UNCHANGED <<implicit, key, snapshot, display>>
Publish == /\ phase = "publish"
           /\ snapshot' = key
           /\ display' = IF key = "ready" THEN "kid" ELSE "background"
           /\ phase' = "running"
           /\ UNCHANGED <<implicit, key>>
Next == Start \/ Warm \/ Signed \/ Publish \/ (phase = "running" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Started == phase # "init" => (key = "ready" \/ (implicit /\ key = "pending"))
Banner == phase = "running" =>
          ((snapshot = "ready" /\ display = "kid" /\ key = "ready") \/
           (implicit /\ snapshot = "pending" /\ display = "background"))
====
