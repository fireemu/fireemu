--------------------- MODULE FirestoreRestWritePrecondition ---------------------
EXTENDS Naturals

CONSTANT Fault
Documents == {1, 2}
VARIABLES failAt, denyAt, nextWrite, staged, published, heldTarget, result, target
vars == <<failAt, denyAt, nextWrite, staged, published, heldTarget, result, target>>

Init ==
  /\ failAt \in 0..2
  /\ denyAt \in 0..2
  /\ nextWrite = 1
  /\ staged = {}
  /\ published = {}
  /\ heldTarget = 0
  /\ result = "pending"
  /\ target = 0

Stage ==
  /\ result = "pending"
  /\ nextWrite \in Documents
  /\ nextWrite # denyAt
  /\ staged' = staged \cup {nextWrite}
  /\ heldTarget' = IF nextWrite = failAt THEN nextWrite ELSE heldTarget
  /\ nextWrite' = nextWrite + 1
  /\ UNCHANGED <<failAt, denyAt, published, result, target>>

Deny ==
  /\ result = "pending"
  /\ nextWrite \in Documents
  /\ nextWrite = denyAt
  /\ result' = IF Fault = "expose-held" /\ heldTarget # 0 THEN "precondition" ELSE "permission"
  /\ target' = IF result' = "precondition" THEN heldTarget ELSE 0
  /\ UNCHANGED <<failAt, denyAt, nextWrite, staged, published, heldTarget>>

Release ==
  /\ result = "pending"
  /\ nextWrite = 3
  /\ IF heldTarget = 0
     THEN /\ result' = "ok"
          /\ published' = staged
          /\ target' = 0
     ELSE /\ result' = "precondition"
          /\ published' = IF Fault = "publish-refused" THEN {1} ELSE published
          /\ target' = IF Fault = "wrong-target" THEN 3 - heldTarget ELSE heldTarget
  /\ UNCHANGED <<failAt, denyAt, nextWrite, staged, heldTarget>>

Done == result # "pending" /\ UNCHANGED vars
Next == Stage \/ Deny \/ Release \/ Done
Spec == Init /\ [][Next]_vars

RefusedLeavesStore == result # "ok" => published = {}
FailureNamesTarget == result = "precondition" => target = failAt /\ target \in Documents
DenialHidesPrecondition == result # "pending" /\ denyAt # 0 => result = "permission" /\ target = 0
SuccessPublishesBatch == result = "ok" => published = Documents
=============================================================================
