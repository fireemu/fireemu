---- MODULE UiReplace ----
EXTENDS Naturals
CONSTANT Guard
VARIABLES server, tree, phase, approved
vars == <<server, tree, phase, approved>>
Init == /\ server = 0 /\ tree = 0 /\ phase = "editing" /\ approved = FALSE
External == /\ server < 2 /\ server' = server + 1 /\ UNCHANGED <<tree, phase, approved>>
Refresh == /\ tree' = server /\ UNCHANGED <<server, phase, approved>>
Check == /\ phase = "editing"
         /\ phase' = IF server = (IF Guard THEN 0 ELSE tree) THEN "accepted" ELSE "warning"
         /\ UNCHANGED <<server, tree, approved>>
Resolve == /\ phase = "warning"
           /\ phase' \in {"accepted", "reloaded"}
           /\ approved' = (phase' = "accepted")
           /\ UNCHANGED <<server, tree>>
Next == \/ /\ phase \in {"editing", "warning"} /\ (External \/ Refresh \/ Check \/ Resolve)
        \/ /\ phase \in {"accepted", "reloaded"} /\ UNCHANGED vars
NoSilentReplace == phase = "accepted" => (server = 0 \/ approved)
====
