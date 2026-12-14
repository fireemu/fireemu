---- MODULE RulesReport ----
EXTENDS Naturals
VARIABLES hits, traces, enabled
vars == <<hits, traces, enabled>>
Init == hits = 0 /\ traces = 0 /\ enabled = FALSE
Record == /\ hits < 4 /\ hits' = hits + 1 /\ UNCHANGED enabled
          /\ traces' = IF enabled /\ traces < 2 THEN traces + 1 ELSE traces
Inspect == enabled' = TRUE /\ UNCHANGED <<hits,traces>>
Replay == UNCHANGED vars
Reload == hits' = 0 /\ traces' = 0 /\ enabled' = FALSE
Next == Record \/ Inspect \/ Replay \/ Reload
Spec == Init /\ [][Next]_vars
Bounded == traces <= hits /\ traces <= 2 /\ (traces > 0 => enabled)
====
