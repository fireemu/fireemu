---- MODULE FunctionsCorsNote ----
EXTENDS Naturals
CONSTANT Guard
VARIABLE notes
Init == notes = 0
Refusal == notes' = IF Guard /\ notes > 0 THEN notes ELSE notes + 1
Spec == Init /\ [][Refusal]_notes
Once == notes <= 1
====
