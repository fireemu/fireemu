---------------------------- MODULE RunnerDrain ----------------------------
EXTENDS Naturals
CONSTANTS RejectBusy, PropagateFailure
VARIABLES active, request, due
vars == <<active, request, due>>

\* The wakeup has consumed its budget. One more timer may become due before it returns.
Init == active = "auto" /\ request = "new" /\ due \in 0..1
Submit == /\ request = "new"
          /\ request' = IF RejectBusy /\ active = "auto" THEN "rejected" ELSE "waiting"
          /\ UNCHANGED <<active, due>>
FinishAuto == /\ active = "auto" /\ active' = "idle" /\ UNCHANGED <<request, due>>
FailAuto == /\ active = "auto" /\ active' = "idle" /\ UNCHANGED due
            /\ request' = IF PropagateFailure /\ request = "waiting" THEN "rejected" ELSE request
Start == /\ active = "idle" /\ request = "waiting"
         /\ active' = "explicit" /\ request' = "running" /\ UNCHANGED due
Finish == /\ active = "explicit" /\ request' = "done" /\ active' = "idle" /\ due' = 0
Stop == /\ active = "idle" /\ request \in {"done", "rejected"} /\ UNCHANGED vars
Next == Submit \/ FinishAuto \/ FailAuto \/ Start \/ Finish \/ Stop
Spec == Init /\ [][Next]_vars
NoBusyFailure == request # "rejected" /\ (request = "done" => due = 0)
=============================================================================
