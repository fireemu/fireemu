------------------------------ MODULE RtdbPatchRules ------------------------------
(* REST PATCH checks both paths against the original tree and the complete trial. The
   tree algorithm's partial writes are covered by RtdbMultiPathUpdate. Here an
   absent namespace also stays absent when a request fails, including when its
   rendered response exceeds the configured size limit. *)
CONSTANT UseFinal, CheckLimitBeforePublication

VARIABLES live, before, trial, wanted, policy, failure, phase
vars == <<live, before, trial, wanted, policy, failure, phase>>

Leaves == {"a", "b"}
Values == {0, 1}
Trees == [Leaves -> Values]
Empty == [key \in Leaves |-> 0]
Namespace == [exists: BOOLEAN, tree: Trees]
Policies == [oldA: Values, newA: Values, newB: Values]
Failures == {"none", "trial", "rule", "echo", "limit", "namespace"}
Phases == {"idle", "trial", "rules", "echo", "response", "publish", "failed", "done"}

Allows(old, new, rule) ==
  /\ old["a"] = rule.oldA
  /\ new["a"] = rule.newA
  /\ new["b"] = rule.newB

TypeOK ==
  /\ live \in Namespace /\ before \in Namespace
  /\ trial \in Trees /\ wanted \in Trees
  /\ policy \in Policies /\ failure \in Failures /\ phase \in Phases

Init ==
  /\ live \in Namespace
  /\ ~live.exists => live.tree = Empty
  /\ before = live /\ trial = live.tree /\ wanted = Empty
  /\ policy = [oldA |-> 0, newA |-> 0, newB |-> 0]
  /\ failure = "none" /\ phase = "idle"

Start ==
  /\ phase = "idle"
  /\ \E next \in Trees, rule \in Policies, fault \in Failures:
      /\ wanted' = next /\ policy' = rule /\ failure' = fault
  /\ before' = live /\ phase' = "trial"
  /\ UNCHANGED <<live, trial>>

Trial ==
  /\ phase = "trial"
  /\ IF failure = "trial"
       THEN /\ phase' = "failed" /\ UNCHANGED trial
       ELSE /\ trial' = wanted /\ phase' = "rules"
  /\ UNCHANGED <<live, before, wanted, policy, failure>>

CheckRules ==
  /\ phase = "rules"
  /\ phase' = IF failure # "rule" /\ Allows(before.tree, IF UseFinal THEN trial ELSE before.tree, policy)
                 THEN "echo" ELSE "failed"
  /\ UNCHANGED <<live, before, trial, wanted, policy, failure>>

PrepareEcho ==
  /\ phase = "echo"
  /\ phase' = IF failure = "echo" THEN "failed" ELSE "response"
  /\ UNCHANGED <<live, before, trial, wanted, policy, failure>>

CheckResponseLimit ==
  /\ phase = "response"
  /\ phase' = IF CheckLimitBeforePublication /\ failure = "limit" THEN "failed" ELSE "publish"
  /\ UNCHANGED <<live, before, trial, wanted, policy, failure>>

Publish ==
  /\ phase = "publish"
  /\ IF ~before.exists /\ failure = "namespace"
       THEN /\ phase' = "failed" /\ UNCHANGED live
       ELSE /\ live' = [exists |-> TRUE, tree |-> trial]
            /\ phase' = IF failure = "limit" THEN "failed" ELSE "done"
  /\ UNCHANGED <<before, trial, wanted, policy, failure>>

Finish ==
  /\ phase \in {"failed", "done"}
  /\ phase' = "idle"
  /\ UNCHANGED <<live, before, trial, wanted, policy, failure>>

Next == Start \/ Trial \/ CheckRules \/ PrepareEcho \/ CheckResponseLimit \/ Publish \/ Finish
Spec == Init /\ [][Next]_vars

UnpublishedUnchanged == phase \in {"trial", "rules", "echo", "response", "publish", "failed"} => live = before
AuthorizedPublication == phase = "done" => Allows(before.tree, live.tree, policy)
CompletePublication == phase = "done" => live.exists /\ live.tree = wanted
=============================================================================
