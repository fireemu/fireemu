-------------------------- MODULE OidcMfaAttributes --------------------------
EXTENDS Naturals, FiniteSets, TLC
CONSTANT Handles, Values, Scopes
None == "absent"
Used == "used"
Empty == [h \in Handles |-> None]
VARIABLES pending, original, issued, captured, capturedOriginal
vars == <<pending, original, issued, captured, capturedOriginal>>
Init == /\ pending = [s \in Scopes |-> Empty]
        /\ original = [s \in Scopes |-> Empty]
        /\ issued = [s \in Scopes |-> Empty]
        /\ captured = [s \in Scopes |-> Empty]
        /\ capturedOriginal = [s \in Scopes |-> Empty]
Begin(s, h, v) == /\ pending[s][h] = None
                  /\ pending' = [pending EXCEPT ![s][h] = v]
                  /\ original' = [original EXCEPT ![s][h] = v]
                  /\ UNCHANGED <<issued, captured, capturedOriginal>>
Finish(s, h) == /\ pending[s][h] \in Values
                /\ issued' = [issued EXCEPT ![s][h] = pending[s][h]]
                /\ pending' = [pending EXCEPT ![s][h] = Used]
                /\ UNCHANGED <<original, captured, capturedOriginal>>
Expire(s, h) == /\ pending[s][h] \in Values
                /\ pending' = [pending EXCEPT ![s][h] = Used]
                /\ UNCHANGED <<original, issued, captured, capturedOriginal>>
Capture(s) == /\ captured' = [captured EXCEPT ![s] = pending[s]]
              /\ capturedOriginal' = [capturedOriginal EXCEPT ![s] = original[s]]
              /\ UNCHANGED <<pending, original, issued>>
Restore(s) == /\ pending' = [pending EXCEPT ![s] = captured[s]]
              /\ original' = [original EXCEPT ![s] = capturedOriginal[s]]
              /\ issued' = [issued EXCEPT ![s] = Empty]
              /\ UNCHANGED <<captured, capturedOriginal>>
Reset(s) == /\ pending' = [pending EXCEPT ![s] = Empty]
            /\ original' = [original EXCEPT ![s] = Empty]
            /\ issued' = [issued EXCEPT ![s] = Empty]
            /\ UNCHANGED <<captured, capturedOriginal>>
\* An allocation, capacity or blocking-hook failure does not publish any part of the candidate.
FailedStage == UNCHANGED vars
Next == (\E s \in Scopes, h \in Handles, v \in Values: Begin(s, h, v))
        \/ (\E s \in Scopes, h \in Handles: Finish(s, h) \/ Expire(s, h))
        \/ (\E s \in Scopes: Capture(s) \/ Restore(s) \/ Reset(s))
        \/ FailedStage
TypeOK == /\ pending \in [Scopes -> [Handles -> Values \cup {None, Used}]]
          /\ issued \in [Scopes -> [Handles -> Values \cup {None}]]
ExactSession == \A s \in Scopes, h \in Handles: issued[s][h] # None => issued[s][h] = original[s][h]
NoUnconsumedIssue == \A s \in Scopes, h \in Handles: issued[s][h] # None => pending[s][h] = Used
Spec == Init /\ [][Next]_vars
=============================================================================
