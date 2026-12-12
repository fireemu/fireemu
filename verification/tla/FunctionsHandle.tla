---- MODULE FunctionsHandle ----
EXTENDS Naturals
CONSTANT Revive
VARIABLES queued, cancelled, repeat, fired
Init == /\ queued = TRUE /\ cancelled = FALSE /\ repeat \in BOOLEAN /\ fired = FALSE
Cancel == /\ cancelled' = TRUE /\ queued' = FALSE /\ UNCHANGED <<repeat, fired>>
Refresh == /\ queued' = (~cancelled \/ Revive) /\ fired' = FALSE /\ UNCHANGED <<repeat, cancelled>>
Run == /\ queued /\ queued' = repeat /\ fired' = TRUE /\ UNCHANGED <<repeat, cancelled>>
Next == Cancel \/ Refresh \/ Run
NoRevival == cancelled => ~queued
OneShot == (fired /\ ~repeat) => ~queued
====
