------------------------- MODULE FunctionsTaskRate -------------------------
EXTENDS Naturals
CONSTANT Shared
VARIABLES credits, spent
Queues == 1..2
Cap == 2
vars == <<credits, spent>>
Init == /\ credits = [q \in Queues |-> 0]
        /\ spent = TRUE
Refill(q) ==
  /\ credits[q] < Cap
  /\ credits' = [credits EXCEPT ![q] = @ + 1]
  /\ spent' = TRUE
Spend(q) ==
  /\ credits[q] > 0
  /\ LET target == IF Shared THEN 3-q ELSE q IN
     /\ credits' = [credits EXCEPT ![target] = IF @ > 0 THEN @ - 1 ELSE 0]
     /\ spent' = (credits'[q] + 1 = credits[q])
Reset ==
  /\ credits' = [q \in Queues |-> 0]
  /\ spent' = TRUE
Next == (\E q \in Queues : Refill(q) \/ Spend(q)) \/ Reset \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
CapacityBound == \A q \in Queues : credits[q] <= Cap
DebitOwnQueue == spent
=============================================================================
