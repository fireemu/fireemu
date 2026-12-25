---- MODULE FunctionsInterval ----
EXTENDS Naturals
CONSTANT SkipMissed
VARIABLES now, deadline, calls, budget
Init == /\ now = 0 /\ deadline = 1 /\ calls = 0 /\ budget = 0
Advance == /\ now < 5 /\ now' \in (now+1)..5 /\ UNCHANGED <<calls, budget, deadline>>
Begin == /\ budget = 0 /\ budget' \in 1..3 /\ UNCHANGED <<now, deadline, calls>>
Fire == /\ budget > 0 /\ deadline <= now
        /\ deadline' = (IF SkipMissed THEN now ELSE deadline) + 1
        /\ calls' = calls + 1 /\ budget' = budget - 1 /\ UNCHANGED now
Finish == /\ budget > 0 /\ deadline > now /\ budget' = 0 /\ UNCHANGED <<now, deadline, calls>>
Next == Advance \/ Begin \/ Fire \/ Finish
Cadence == deadline = calls + 1 /\ calls <= now
====
