--------------------------- MODULE AuthMfaBatch ---------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES at, old, badName, duplicate, malformed, staged, live, refusal, status
vars == <<at, old, badName, duplicate, malformed, staged, live, refusal, status>>
Initial == [i \in 1..3 |-> IF i = 2 /\ old THEN "previous" ELSE "absent"]
Init == /\ at = 1 /\ old \in BOOLEAN /\ badName \in BOOLEAN /\ duplicate \in BOOLEAN /\ malformed \in BOOLEAN
        /\ staged = Initial /\ live = Initial /\ refusal = "none" /\ status = "running"

Expected == CASE malformed -> "shape" [] duplicate -> "id" [] badName -> "name" [] OTHER -> "none"
Read == /\ status = "running" /\ at <= 3
        /\ LET reason == IF at = 2 THEN
                              IF Fault = "priority" /\ duplicate /\ badName /\ ~malformed THEN "name" ELSE Expected
                         ELSE "none"
           IN /\ staged' = IF reason = "none" \/ Fault = "overwrite" THEN [staged EXCEPT ![at] = "new"] ELSE staged
              /\ refusal' = IF at = 2 THEN reason ELSE refusal
        /\ at' = at + 1 /\ UNCHANGED <<old, badName, duplicate, malformed, live, status>>
Publish == /\ status = "running" /\ at = 4 /\ live' = staged /\ status' = "done"
           /\ UNCHANGED <<old, badName, duplicate, malformed, at, staged, refusal>>
Abort == /\ status = "running" /\ status' = "failed"
         /\ UNCHANGED <<old, badName, duplicate, malformed, at, staged, live, refusal>>
Progress == Read \/ Publish \/ Abort
Next == Progress \/ (status # "running" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)
Priority == refusal = IF at > 2 THEN Expected ELSE "none"
Retained == Expected # "none" => staged[2] = Initial[2] /\ live[2] = Initial[2]
Published == IF status = "done" THEN
                live = [i \in 1..3 |-> IF i = 2 /\ Expected # "none" THEN Initial[2] ELSE "new"]
             ELSE live = Initial
Finished == <> (status # "running")
==========================================================================
