------------------------ MODULE FirestoreGrpcAppCheck ------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES rpc, resource, phase, decision, observations, attempts
vars == <<rpc, resource, phase, decision, observations, attempts>>

Methods == {"GetDocument", "UpdateDocument", "Listen", "Write", "Unknown"}
Projects == {"default", "second", ""}
Init ==
  /\ rpc \in Methods /\ resource \in Projects
  /\ phase = "headers" /\ decision = "pending" /\ observations = <<>> /\ attempts = 0

Observe ==
  [operation |-> rpc, project |-> IF Fault = "default" THEN "default" ELSE resource]
AppendObservation == IF resource = "" THEN observations ELSE Append(observations, Observe)

Open ==
  /\ phase = "headers"
  /\ phase' = IF rpc = "Unknown" THEN "closed" ELSE "waiting"
  /\ observations' = IF Fault = "early" THEN AppendObservation ELSE observations
  /\ UNCHANGED <<rpc, resource, decision, attempts>>

CloseWithoutRequest ==
  /\ phase = "waiting" /\ phase' = "closed"
  /\ UNCHANGED <<rpc, resource, observations, decision, attempts>>

Admit ==
  /\ phase = "waiting"
  /\ decision' \in {"allowed", "denied"}
  /\ phase' = IF decision' = "allowed" THEN "active" ELSE "closed"
  /\ observations' = AppendObservation
  /\ attempts' = 1 /\ UNCHANGED <<rpc, resource>>

Continue ==
  /\ phase = "active" /\ attempts < 3
  /\ attempts' = attempts + 1
  /\ observations' = IF Fault = "repeat" THEN AppendObservation ELSE observations
  /\ UNCHANGED <<rpc, resource, decision, phase>>

End ==
  /\ phase \in {"closed", "active"} /\ phase' = "closed"
  /\ UNCHANGED <<rpc, resource, decision, observations, attempts>>

Next == Open \/ CloseWithoutRequest \/ Admit \/ Continue \/ End
Spec == Init /\ [][Next]_vars
Once == Len(observations) = IF attempts = 0 \/ resource = "" THEN 0 ELSE 1
Context == \A i \in 1..Len(observations) : observations[i] = [operation |-> rpc, project |-> resource]
AfterDecision == phase = "active" => decision = "allowed" /\ attempts > 0
=============================================================================
