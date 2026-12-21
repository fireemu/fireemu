------------------------ MODULE FunctionsJsonBatch ------------------------
EXTENDS Naturals
CONSTANT Partial
VARIABLES size, ready, visible, phase
vars == <<size, ready, visible, phase>>
Init == /\ size \in 1..3 /\ ready = 0 /\ visible = 0 /\ phase = "prepare"
Prepare == /\ phase = "prepare" /\ ready < size
           /\ ready' = ready + 1
           /\ visible' = IF Partial THEN ready' ELSE visible
           /\ UNCHANGED <<size, phase>>
Abort == /\ phase = "prepare" /\ phase' = "failed"
         /\ UNCHANGED <<size, ready, visible>>
Commit == /\ phase = "prepare" /\ ready = size
          /\ visible' = size /\ phase' = "done"
          /\ UNCHANGED <<size, ready>>
Finish == /\ phase # "prepare" /\ UNCHANGED vars
Spec == Init /\ [][Prepare \/ Abort \/ Commit \/ Finish]_vars
Atomic == visible = (IF phase = "done" THEN size ELSE 0)
=============================================================================
