---- MODULE FsTtlTurn ----
EXTENDS Naturals
CONSTANT SinglePass
VARIABLES pending, batches, phase
Init == /\ pending \in {0, 1023, 1024, 2500, 4096, 4097, 8193}
        /\ batches = 0
        /\ phase = "due"
Next == \/ /\ phase = "due"
           /\ batches' = batches + 1
           /\ pending' = IF pending < 1024 THEN 0 ELSE pending - 1024
           /\ phase' = IF SinglePass \/ pending < 1024 THEN "scheduled"
                        ELSE IF batches' = 4 THEN "yield" ELSE "due"
        \/ /\ phase = "yield"
           /\ batches' = 0
           /\ phase' = "due"
           /\ UNCHANGED pending
        \/ /\ phase = "scheduled"
           /\ UNCHANGED <<pending, batches, phase>>
vars == <<pending, batches, phase>>
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Drained == phase = "scheduled" => pending = 0
Bounded == batches <= 4
Completes == <>(phase = "scheduled")
====
