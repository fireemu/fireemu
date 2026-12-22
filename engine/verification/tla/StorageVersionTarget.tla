------------------- MODULE StorageVersionTarget -------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES live, archived, choice, stage
vars == <<live, archived, choice, stage>>
Init == /\ live = 1 /\ archived = 1 /\ choice \in {"old","current"}
        /\ stage = 0
Update == /\ stage = 0 /\ stage' = 1 /\ UNCHANGED choice
          /\ live' = IF choice = "current" \/ Fault THEN 2 ELSE live
          /\ archived' = IF choice = "old" THEN 2 ELSE archived
Next == Update \/ (stage = 1 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Update)
Isolated == stage = 1 => (IF choice = "old" THEN live = 1 /\ archived = 2 ELSE live = 2 /\ archived = 1)
===================================================================
