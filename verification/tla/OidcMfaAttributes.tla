-------------------------- MODULE OidcMfaAttributes --------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANT Handles, Values
VARIABLES pending, issued, original
vars == <<pending, issued, original>>
Init == /\ pending = [h \in Handles |-> "absent"]
        /\ issued = [h \in Handles |-> "absent"]
        /\ original = [h \in Handles |-> "absent"]
Begin(h, v) == /\ pending[h] = "absent"
               /\ pending' = [pending EXCEPT ![h] = v]
               /\ original' = [original EXCEPT ![h] = v]
               /\ UNCHANGED issued
Finish(h) == /\ pending[h] # "absent"
             /\ issued' = [issued EXCEPT ![h] = pending[h]]
             /\ pending' = [pending EXCEPT ![h] = "used"]
             /\ UNCHANGED original
Expire(h) == /\ pending[h] \in Values
             /\ pending' = [pending EXCEPT ![h] = "used"]
             /\ UNCHANGED <<issued, original>>
Next == (\E h \in Handles, v \in Values: Begin(h, v))
        \/ (\E h \in Handles: /\ pending[h] \in Values /\ Finish(h))
        \/ (\E h \in Handles: Expire(h))
        \/ UNCHANGED vars
TypeOK == /\ pending \in [Handles -> Values \cup {"absent", "used"}]
          /\ issued \in [Handles -> Values \cup {"absent"}]
NoUnconsumedIssue == \A h \in Handles: issued[h] # "absent" => pending[h] = "used"
ExactSession == \A h \in Handles: issued[h] # "absent" => issued[h] = original[h]
Spec == Init /\ [][Next]_vars
=============================================================================
