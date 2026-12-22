---- MODULE FunctionsRetryGaps ----
EXTENDS Naturals
CONSTANT Early
VARIABLES production, declared, attempt, now, due
vars == <<production, declared, attempt, now, due>>
Init == /\ production \in BOOLEAN
        /\ declared \in {1, 4, 8, 30}
        /\ attempt = 0 /\ now = 0 /\ due = 0
Floor(n) == CASE n < 12 -> 0 [] n < 15 -> 4 [] n < 17 -> 8 [] OTHER -> 10
Fail == /\ attempt < 18
        /\ attempt' = attempt + 1
        /\ now' = due
        /\ LET minimum == IF production THEN Floor(attempt' + (IF Early THEN 1 ELSE 0)) ELSE 0
           IN due' = now' + (IF declared > minimum THEN declared ELSE minimum)
        /\ UNCHANGED <<production, declared>>
Next == Fail \/ (attempt = 18 /\ UNCHANGED vars)
Schedule == attempt = 0 \/
            LET delay == due - now
                minimum == IF ~production THEN 0 ELSE IF attempt >= 17 THEN 10 ELSE IF attempt >= 15 THEN 8 ELSE IF attempt >= 12 THEN 4 ELSE 0
            IN delay >= declared /\ delay >= minimum /\ delay \in {declared, minimum}
====
