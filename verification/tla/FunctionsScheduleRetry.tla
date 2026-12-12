---------------------- MODULE FunctionsScheduleRetry ----------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES phase, elapsed, attempt, count, window, deadline
vars == <<phase, elapsed, attempt, count, window, deadline>>
Init == /\ phase = "run" /\ elapsed \in 0..2 /\ attempt = 1
        /\ count \in 0..3 /\ window \in 0..6 /\ deadline = 0
Delay == IF attempt = 1 THEN 2 ELSE 4
Fits == IF Fault THEN elapsed + Delay < window ELSE elapsed + Delay <= window
Fail == /\ phase = "run" /\ UNCHANGED <<elapsed, attempt, count, window>>
        /\ IF attempt <= count \/ Fits
           THEN /\ phase' = "waiting" /\ deadline' = elapsed + Delay
           ELSE /\ phase' = "dead" /\ deadline' = deadline
Wait == /\ phase = "waiting" /\ elapsed < deadline
        /\ elapsed' = elapsed + 1 /\ UNCHANGED <<attempt, count, window, deadline, phase>>
Start == /\ phase = "waiting" /\ elapsed = deadline
         /\ attempt' = attempt + 1 /\ phase' = "run"
         /\ UNCHANGED <<elapsed, count, window, deadline>>
Done == phase = "dead" /\ UNCHANGED vars
Next == Fail \/ Wait \/ Start \/ Done
Spec == Init /\ [][Next]_vars
Limits == /\ (phase = "dead" => attempt > count /\ elapsed + Delay > window)
          /\ (phase = "waiting" => elapsed <= deadline /\ (attempt <= count \/ deadline <= window))
          /\ (phase = "run" /\ attempt > 1 => elapsed = deadline)
===========================================================================
