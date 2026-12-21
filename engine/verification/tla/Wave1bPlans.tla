---- MODULE Wave1bPlans ----
EXTENDS Naturals
VARIABLES plans, expected
Sessions == {"default", "named"}
Values == {"empty", "first", "second"}
Init == /\ plans = [s \in Sessions |-> "empty"]
        /\ expected = {}
Update(s, value) ==
    /\ plans' = [plans EXCEPT ![s] = value]
    /\ expected' = {pair \in expected : pair[1] # s} \cup
                   (IF value = "empty" THEN {} ELSE {<<s, value>>})
Next == \E s \in Sessions, value \in Values : Update(s, value)
Isolation == /\ plans \in [Sessions -> Values]
             /\ expected = {<<s, plans[s]>> : s \in {t \in Sessions : plans[t] # "empty"}}
====
