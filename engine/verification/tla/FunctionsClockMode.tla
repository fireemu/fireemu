---- MODULE FunctionsClockMode ----
EXTENDS Naturals, FiniteSets
CONSTANT IgnoreBudget
VARIABLES now, pending, ran, budget, draining
vars == <<now, pending, ran, budget, draining>>
Ready == {i \in pending : i <= now}
Init == /\ now = 0 /\ pending = 1..3 /\ ran = {} /\ budget = 0 /\ draining = FALSE
Advance == /\ ~draining /\ now < 3 /\ now' = now + 1
           /\ UNCHANGED <<pending, ran, budget, draining>>
Cancel == /\ ~draining /\ \E i \in pending : pending' = pending \ {i}
          /\ UNCHANGED <<now, ran, budget, draining>>
Begin == /\ ~draining /\ budget' \in 1..3 /\ ran' = {} /\ draining' = TRUE
         /\ UNCHANGED <<now, pending>>
Fire == /\ draining /\ (IgnoreBudget \/ Cardinality(ran) < budget)
        /\ \E i \in Ready : /\ \A j \in Ready : i <= j
                           /\ pending' = pending \ {i}
                           /\ ran' = ran \cup {i}
        /\ UNCHANGED <<now, budget, draining>>
End == /\ draining /\ (Cardinality(ran) = budget \/ Ready = {})
       /\ draining' = FALSE /\ UNCHANGED <<now, pending, ran, budget>>
Next == Advance \/ Cancel \/ Begin \/ Fire \/ End
Bounded == Cardinality(ran) <= budget /\ ran \subseteq 1..now /\ pending \cap ran = {}
====
