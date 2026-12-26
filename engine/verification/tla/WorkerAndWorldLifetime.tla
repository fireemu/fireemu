-------------------- MODULE WorkerAndWorldLifetime --------------------
CONSTANT Fault
VARIABLES world, teardown, retired, tick, pending
vars == <<world, teardown, retired, tick, pending>>

Init == /\ world = "starting" /\ teardown = "idle"
        /\ retired = FALSE /\ tick = "initial" /\ pending = TRUE

Start == /\ world = "starting"
         /\ world' = IF teardown = "waiting" THEN "unexposed" ELSE "injected"
         /\ UNCHANGED <<teardown, retired, tick, pending>>

Close == /\ teardown = "idle"
         /\ teardown' = IF world = "starting" /\ Fault = "early" THEN "done" ELSE "waiting"
         /\ UNCHANGED <<world, retired, tick, pending>>

Dispose == /\ teardown = "waiting" /\ world \in {"injected", "unexposed"}
           /\ world' = "restored" /\ teardown' = "done"
           /\ UNCHANGED <<retired, tick, pending>>

Reload == /\ ~retired /\ retired' = TRUE
          /\ UNCHANGED <<world, teardown, tick, pending>>

SetClock == /\ tick = "initial"
            /\ tick' = IF retired /\ Fault = "skipSet" THEN "missed" ELSE "advanced"
            /\ UNCHANGED <<world, teardown, retired, pending>>

RunDue == /\ tick \in {"advanced", "missed"}
          /\ tick' = "ran"
          /\ pending' = (tick = "missed" \/ (retired /\ Fault = "skipDue"))
          /\ UNCHANGED <<world, teardown, retired>>

Next == Start \/ Close \/ Dispose \/ Reload \/ SetClock \/ RunDue
        \/ (teardown = "done" /\ retired /\ tick = "ran" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Released == teardown = "done" => world # "injected"
TimerDelivered == tick = "ran" => ~pending
=============================================================================
