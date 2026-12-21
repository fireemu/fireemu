------------------------ MODULE FirestoreGrpcAppCheck ------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES rpc, resource, phase, decision, observations, attempts, reason, trailer
vars == <<rpc, resource, phase, decision, observations, attempts, reason, trailer>>

Methods == {"GetDocument", "UpdateDocument", "Listen", "Write", "Unknown"}
Projects == {"default", "second", ""}
Init ==
  /\ rpc \in Methods /\ resource \in Projects
  /\ phase = "headers" /\ decision = "pending" /\ observations = <<>> /\ attempts = 0 /\ reason = "" /\ trailer = ""

PublicReasons == {"APP_CHECK_REQUIRED", "APP_CHECK_INVALID"}

Observe ==
  [operation |-> rpc, project |-> IF Fault = "default" THEN "default" ELSE resource]
AppendObservation == IF resource = "" THEN observations ELSE Append(observations, Observe)

Open ==
  /\ phase = "headers"
  /\ phase' = IF rpc = "Unknown" THEN "closed" ELSE "waiting"
  /\ observations' = IF Fault = "early" THEN AppendObservation ELSE observations
  /\ UNCHANGED <<rpc, resource, decision, attempts, reason, trailer>>

CloseWithoutRequest ==
  /\ phase = "waiting" /\ phase' = "closed"
  /\ UNCHANGED <<rpc, resource, observations, decision, attempts, reason, trailer>>

Admit ==
  /\ phase = "waiting"
  /\ decision' \in {"allowed", "denied"}
  /\ phase' = IF decision' = "allowed" THEN "active" ELSE "refused"
  /\ reason' \in IF decision' = "allowed" THEN {""} ELSE PublicReasons
  /\ UNCHANGED trailer
  /\ observations' = AppendObservation
  /\ attempts' = 1 /\ UNCHANGED <<rpc, resource>>

Continue ==
  /\ phase = "active" /\ attempts < 3
  /\ attempts' = attempts + 1
  /\ observations' = IF Fault = "repeat" THEN AppendObservation ELSE observations
  /\ UNCHANGED <<rpc, resource, decision, phase, reason, trailer>>

End ==
  /\ phase \in {"closed", "active"} /\ phase' = "closed"
  /\ UNCHANGED <<rpc, resource, decision, observations, attempts, reason, trailer>>

EmitDenial ==
  /\ phase = "refused" /\ phase' = "closed"
  /\ trailer' = IF Fault = "omit" THEN "" ELSE reason
  /\ UNCHANGED <<rpc, resource, observations, decision, attempts, reason>>

Next == Open \/ CloseWithoutRequest \/ Admit \/ Continue \/ EmitDenial \/ End
Spec == Init /\ [][Next]_vars
Once == Len(observations) = IF attempts = 0 \/ resource = "" THEN 0 ELSE 1
Context == \A i \in 1..Len(observations) : observations[i] = [operation |-> rpc, project |-> resource]
DenialMetadata == trailer = (IF phase = "closed" /\ decision = "denied" THEN reason ELSE "")
AfterDecision == phase = "active" => decision = "allowed" /\ attempts > 0
=============================================================================
