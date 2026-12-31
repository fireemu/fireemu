--------------------------- MODULE RunnerBudget ---------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Leak
VARIABLES active, bytes, closed
vars == <<active, bytes, closed>>
Ids == {1, 2, 3, 4}
Weight(s) == Cardinality(s) + Cardinality(s \cap {3, 4})
Init == active = {} /\ bytes = 0 /\ closed = FALSE
Invoke(i) ==
  IF i \in active THEN closed' = TRUE /\ UNCHANGED <<active, bytes>>
  ELSE IF Cardinality(active) = 2 \/ bytes + Weight({i}) > 3
       THEN UNCHANGED vars
       ELSE active' = active \cup {i} /\ bytes' = bytes + Weight({i}) /\ UNCHANGED closed
Finish(i) == active' = active \ {i} /\ UNCHANGED closed
             /\ bytes' = (IF Leak THEN bytes ELSE bytes - Weight({i}))
Next == IF closed THEN UNCHANGED vars
        ELSE (\E i \in Ids : Invoke(i)) \/ (\E i \in active : Finish(i))
Spec == Init /\ [][Next]_vars
Accounting == bytes = Weight(active) /\ bytes <= 3 /\ Cardinality(active) <= 2
=============================================================================
