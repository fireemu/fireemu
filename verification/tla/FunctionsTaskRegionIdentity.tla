---------------------- MODULE FunctionsTaskRegionIdentity ----------------------
CONSTANT Rebind
VARIABLES active, worker, registered, delivered, tomb
vars == <<active, worker, registered, delivered, tomb>>

Init ==
  /\ active = "pending"
  /\ worker = "original"
  /\ registered = "original"
  /\ delivered = FALSE
  /\ tomb = "none"

Restart ==
  /\ worker = "original"
  /\ worker' = "replacement"
  /\ registered' = IF Rebind THEN worker' ELSE registered
  /\ UNCHANGED <<active, delivered, tomb>>

Retire ==
  /\ active = "pending"
  /\ active' = "done"
  /\ delivered' = (worker = registered)
  /\ tomb' = registered
  /\ UNCHANGED <<worker, registered>>

Idle == UNCHANGED vars
Spec == Init /\ [][Restart \/ Retire \/ Idle]_vars
OriginalQueueOwnsTask == registered = "original" /\ (active = "done" => tomb = "original")
=============================================================================
