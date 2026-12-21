------------------------ MODULE NamedSessionClockAdvance ------------------------
EXTENDS Integers

CONSTANT Fault
Projects == {"default", "issuer", "sibling"}
VARIABLES registered, delta, canPublish, phase, published, notifications, data
vars == <<registered, delta, canPublish, phase, published, notifications, data>>

Init ==
  /\ registered \in BOOLEAN
  /\ delta \in {-1, 0, 1, 2}
  /\ canPublish \in BOOLEAN
  /\ phase = "received"
  /\ published = [p \in Projects |-> 0]
  /\ notifications = 0
  /\ data = [p \in Projects |-> p]

Admit ==
  /\ phase = "received"
  /\ phase' = IF registered /\ delta >= 0 /\ canPublish THEN "admitted" ELSE "refused"
  /\ published' = IF Fault = "early" /\ ~registered THEN [p \in Projects |-> 1] ELSE published
  /\ UNCHANGED <<registered, delta, canPublish, notifications, data>>

Publish ==
  /\ phase = "admitted"
  /\ phase' = "published"
  /\ published' = [p \in Projects |-> IF Fault = "local" /\ p # "issuer" THEN 0 ELSE delta]
  /\ notifications' = 1
  /\ UNCHANGED <<registered, delta, canPublish, data>>

Done == phase \in {"published", "refused"} /\ UNCHANGED vars
Next == Admit \/ Publish \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Admit) /\ WF_vars(Publish)

RejectedMovesPreserveClock ==
  IF phase = "published" THEN registered /\ delta >= 0 /\ canPublish
  ELSE (\A p \in Projects : published[p] = 0) /\ notifications = 0

SharedClockPublication ==
  phase = "published" => notifications = 1 /\ (\A p \in Projects : published[p] = delta)

ProjectDataPreserved == \A p \in Projects : data[p] = p
Completes == <>(phase \in {"published", "refused"})
=============================================================================
